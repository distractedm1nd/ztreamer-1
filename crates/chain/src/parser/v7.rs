//! Selective parser for ZIP 248 v7 transaction bundle maps.
//!
//! A v7 transaction carries three length-framed maps keyed by `(bundleType, bundleVariant)`:
//! `mValuePoolDeltas`, `mEffectBundles`, and `mAuthBundles`. This parser checks ZIP 248's
//! structural map rules, extracts the shielded wallet-scanning fields from the Sapling `(2, 0)`,
//! Orchard `(3, 0)`, and Ironwood `(4, 0)` effecting bundles, and extracts the explicit fee delta
//! from the fee bundle `(5, 0)` for non-coinbase transactions.
//!
//! Unknown variants of those three shielded pools or the fee bundle fail closed so a future
//! variant cannot silently drop commitments, corrupt pool tree sizes, or misreport fees.
//! Transparent bundles (including post-quantum transparent inputs and outputs, whether in bundle
//! `(7, 0)` or inside `(0, 0)`), coinbase `(1, 0)`, and other unrecognised bundle types are
//! skipped by their declared lengths.
//!
//! This parser assumes upstream consensus validation for bundle-level semantics it does not inspect
//! (such as value balance, shielded deltas without effects, authorizing payload contents, Orchard
//! flag bits, and coinbase spend rules). The bundle-local rules enforced on understood shielded
//! bundles (`require_auth` and non-empty effects) track Zakura's v7 codec.

use crate::{
    Digest,
    epk_shift::shifted_ephemeral_key,
    types::{
        CompactSaplingOutput, CompactShieldedAction, CompactTransaction, IronwoodTxPayloads,
        IRONWOOD_OPAQUE_PAYLOAD_BYTES, v7_compact_fee,
    },
};

use super::{
    COMPACT_CIPHERTEXT_BYTES, MAX_TRANSACTION_BYTES, TransactionParseError, reader::Reader,
};

pub(crate) const BUNDLE_TYPE_TRANSPARENT: u32 = 0;
pub(crate) const BUNDLE_TYPE_COINBASE: u32 = 1;
pub(crate) const BUNDLE_TYPE_SAPLING: u32 = 2;
pub(crate) const BUNDLE_TYPE_ORCHARD: u32 = 3;
pub(crate) const BUNDLE_TYPE_IRONWOOD: u32 = 4;
pub(crate) const BUNDLE_TYPE_FEE: u32 = 5;
pub(crate) const BUNDLE_VARIANT_0: u32 = 0;
pub(crate) const BUNDLE_VARIANT_2: u32 = 2;

/// Minimum encoded bytes per `mValuePoolDeltas` entry: type (1) + variant (1) + i64 delta (8).
const MIN_DELTA_ENTRY_BYTES: usize = 10;
/// Minimum encoded bytes per `mEffectBundles` / `mAuthBundles` entry: type (1) + variant (1) + len (1).
const MIN_BUNDLE_ENTRY_BYTES: usize = 3;

type BundleId = (u32, u32);
type DeltaEntry = (BundleId, usize);

struct BundleEntry<'a> {
    bundle: BundleId,
    payload: &'a [u8],
    offset: usize,
    payload_offset: usize,
}

/// Parses the three ZIP 248 bundle maps of a v7 transaction and fills `compact` with any Sapling,
/// Orchard, or Ironwood scanning data present in `mEffectBundles`.
///
/// For Ironwood delivery variant `(4, 2)`, returns the transaction's opaque payload entry so the
/// caller can store it outside `sealed_ranges` / `mutable_blocks`.
pub(crate) fn parse_v7_bundles(
    reader: &mut Reader<'_>,
    compact: &mut CompactTransaction,
) -> Result<Option<IronwoodTxPayloads>, TransactionParseError> {
    let (deltas, fee_delta) = read_delta_map(reader)?;
    let effects = read_bundle_map(reader)?;
    let auths = read_bundle_map(reader)?;

    check_variant_consistency(&deltas, &effects, &auths)?;
    check_auth_requires_effect(&effects, &auths)?;

    let is_coinbase = effects.binary_search_by_key(&BUNDLE_TYPE_COINBASE, |e| e.bundle.0).is_ok();
    compact.fee = fee_delta.map_or(0, |delta| v7_compact_fee(delta, is_coinbase));
    let mut ironwood_payloads = None;

    for entry in &effects {
        match entry.bundle {
            (BUNDLE_TYPE_SAPLING, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                (compact.sapling_spends, compact.sapling_outputs) =
                    parse_v7_sapling_effects(entry.payload, entry.offset, entry.payload_offset)?;
            }
            (BUNDLE_TYPE_ORCHARD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                compact.orchard_actions =
                    parse_v7_orchard_effects(entry.payload, entry.offset, entry.payload_offset)?;
            }
            (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                compact.ironwood_actions =
                    parse_v7_orchard_effects(entry.payload, entry.offset, entry.payload_offset)?;
            }
            (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_2) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                let (actions, payloads) = parse_v7_ironwood_delivery_effects(
                    compact.index,
                    entry.payload,
                    entry.offset,
                    entry.payload_offset,
                )?;
                compact.ironwood_actions = actions;
                compact.ironwood_bundle_variant = BUNDLE_VARIANT_2;
                ironwood_payloads = Some(payloads);
            }
            (BUNDLE_TYPE_IRONWOOD, 3) => {
                if effects.len() != 1 || auths.len() != 1 || auths[0].payload.is_empty() {
                    return Err(TransactionParseError::InvalidV7Bundle {
                        offset: entry.offset,
                        reason: "expected standalone recovery with a proof",
                    });
                }
                compact.ironwood_actions = parse_recovery(entry)?;
            }
            (BUNDLE_TYPE_SAPLING | BUNDLE_TYPE_ORCHARD | BUNDLE_TYPE_IRONWOOD, _) => {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset: entry.offset,
                    reason: "unsupported v7 shielded bundle variant",
                });
            }
            _ => {}
        }
    }

    Ok(ironwood_payloads)
}

/// Fast structural scan returning `true` when `tx_bytes` is a v7 transaction whose
/// `mEffectBundles` (or `mValuePoolDeltas`) contains `(BUNDLE_TYPE_IRONWOOD, 2)`.
pub(crate) fn has_v7_ironwood_delivery(tx_bytes: &[u8]) -> bool {
    let Some(header) = tx_bytes.get(..4) else {
        return false;
    };
    if header != super::V7_HEADER_LE {
        return false;
    }
    let mut reader = Reader::new(tx_bytes);
    if reader.skip(16).is_err() {
        return false;
    }
    let Ok((deltas, _)) = read_delta_map(&mut reader) else {
        return false;
    };
    if deltas.iter().any(|&(bundle, _)| bundle == (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_2)) {
        return true;
    }
    let Ok(effects) = read_bundle_map(&mut reader) else {
        return false;
    };
    effects.iter().any(|entry| entry.bundle == (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_2))
}

fn read_bundle_id(reader: &mut Reader<'_>) -> Result<BundleId, TransactionParseError> {
    // ZIP 248 encodes bundle type and variant as CompactSize u32 values (Zakura's codec caps them
    // further via CompactSizeMessage at 2 MiB; u32::MAX is strictly more permissive without risk).
    let bundle_type =
        u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
    let bundle_variant =
        u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
    Ok((bundle_type, bundle_variant))
}

fn read_delta_map(
    reader: &mut Reader<'_>,
) -> Result<(Vec<DeltaEntry>, Option<i64>), TransactionParseError> {
    let count = reader.count()?;
    reader.ensure_items(count, MIN_DELTA_ENTRY_BYTES)?;
    let mut previous_type: Option<u32> = None;
    let mut fee_delta = None;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = reader.offset();
        let bundle = read_bundle_id(reader)?;
        ensure_increasing_type(previous_type, bundle.0, offset)?;
        previous_type = Some(bundle.0);
        let value = reader.i64()?;
        if value == 0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "a zero value pool delta must be omitted",
            });
        }
        if bundle.0 == BUNDLE_TYPE_FEE {
            if bundle.1 != BUNDLE_VARIANT_0 {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset,
                    reason: "unsupported v7 fee bundle variant",
                });
            }
            fee_delta = Some(value);
        }
        entries.push((bundle, offset));
    }
    Ok((entries, fee_delta))
}

fn read_bundle_map<'a>(
    reader: &mut Reader<'a>,
) -> Result<Vec<BundleEntry<'a>>, TransactionParseError> {
    let count = reader.count()?;
    reader.ensure_items(count, MIN_BUNDLE_ENTRY_BYTES)?;
    let mut previous_type: Option<u32> = None;
    (0..count)
        .map(|_| {
            let offset = reader.offset();
            let bundle = read_bundle_id(reader)?;
            ensure_increasing_type(previous_type, bundle.0, offset)?;
            previous_type = Some(bundle.0);
            let len = reader.compact_size(MAX_TRANSACTION_BYTES)?;
            let payload_offset = reader.offset();
            let payload = reader.take(len)?;
            Ok(BundleEntry { bundle, payload, offset, payload_offset })
        })
        .collect()
}

const fn ensure_increasing_type(
    previous: Option<u32>,
    current: u32,
    offset: usize,
) -> Result<(), TransactionParseError> {
    if let Some(previous) = previous
        && current <= previous
    {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 map entries must be in strictly increasing bundle type order",
        });
    }
    Ok(())
}

fn check_variant_consistency(
    deltas: &[DeltaEntry],
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    let mut all: Vec<DeltaEntry> = deltas
        .iter()
        .copied()
        .chain(effects.iter().map(|entry| (entry.bundle, entry.offset)))
        .chain(auths.iter().map(|entry| (entry.bundle, entry.offset)))
        .collect();
    all.sort_unstable_by_key(|&(bundle, _)| bundle);
    for pair in all.windows(2) {
        if pair[0].0.0 == pair[1].0.0 && pair[0].0.1 != pair[1].0.1 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: pair[1].1,
                reason: "v7 entries for one bundle type must use the same variant",
            });
        }
    }
    Ok(())
}

fn check_auth_requires_effect(
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    auths.iter().try_for_each(|auth| {
        effects.binary_search_by_key(&auth.bundle.0, |effect| effect.bundle.0).map(|_| ()).map_err(
            |_| TransactionParseError::InvalidV7Bundle {
                offset: auth.offset,
                reason: "v7 authorizing data needs effecting data",
            },
        )
    })
}

fn require_auth(
    auths: &[BundleEntry<'_>],
    bundle: BundleId,
    offset: usize,
) -> Result<(), TransactionParseError> {
    auths.binary_search_by_key(&bundle.0, |auth| auth.bundle.0).map(|_| ()).map_err(|_| {
        TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 shielded bundle needs authorizing data",
        }
    })
}

fn parse_v7_sapling_effects(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<(Vec<Digest>, Vec<CompactSaplingOutput>), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let (spends, outputs) = sub.sapling_prefixes()?;
    sub.finish()?;
    if spends.is_empty() && outputs.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Sapling bundle must be omitted",
        });
    }
    Ok((spends, outputs))
}

fn parse_v7_orchard_effects(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let actions = sub.action_prefixes()?;
    if actions.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Orchard-protocol bundle must be omitted",
        });
    }
    // Single-byte flags field follows the action descriptions in ZIP 248.
    sub.skip(1)?;
    sub.finish()?;
    Ok(actions)
}

/// Extracts legacy and post-quantum transparent inputs and outputs from a v7 transaction's
/// three ZIP 248 bundle maps, skipping `(4, 2)` Ironwood opaque-payload bundles cleanly.
pub(crate) fn parse_v7_transparent(
    reader: &mut Reader<'_>,
) -> Result<crate::types::ParsedTransparentIo, TransactionParseError> {
    let (deltas, fee_delta) = read_delta_map(reader)?;
    let effects = read_bundle_map(reader)?;
    let auths = read_bundle_map(reader)?;

    check_variant_consistency(&deltas, &effects, &auths)?;
    check_auth_requires_effect(&effects, &auths)?;

    let is_coinbase = effects.binary_search_by_key(&BUNDLE_TYPE_COINBASE, |e| e.bundle.0).is_ok();
    let mut io = crate::types::ParsedTransparentIo {
        fee: fee_delta.map_or(0, |delta| v7_compact_fee(delta, is_coinbase)),
        ..Default::default()
    };

    if let Some(entry) =
        effects.iter().find(|entry| entry.bundle == (BUNDLE_TYPE_TRANSPARENT, BUNDLE_VARIANT_0))
    {
        parse_v7_transparent_effects(entry.payload, entry.payload_offset, &mut io)?;
    }

    Ok(io)
}

fn parse_v7_transparent_effects(
    payload: &[u8],
    payload_offset: usize,
    io: &mut crate::types::ParsedTransparentIo,
) -> Result<(), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let legacy_inputs = sub.count()?;
    // In ZIP 248 v7 effecting bundle `(0, 0)`, legacy inputs have no `scriptSig` (scripts live
    // in `mAuthBundles`), so each input is exact 40 bytes: outpoint (36) + sequence (4).
    for _ in 0..legacy_inputs {
        let prevout_txid: Digest = sub.array()?;
        let prevout_index = sub.u32()?;
        sub.skip(4)?; // sequence
        if prevout_txid != [0u8; 32] || prevout_index != u32::MAX {
            io.vin.push(crate::types::CompactTransparentIn { prevout_txid, prevout_index });
        }
    }

    let legacy_outputs = sub.count()?;
    for _ in 0..legacy_outputs {
        let value = sub.u64()?;
        let script_len = sub.compact_size(MAX_TRANSACTION_BYTES)?;
        let script_pub_key = sub.take(script_len)?.to_vec();
        io.vout.push(crate::types::CompactLegacyTxOut { value, script_pub_key });
    }

    let pq_inputs = sub.count()?;
    for _ in 0..pq_inputs {
        let prevout_txid: Digest = sub.array()?;
        let prevout_index = sub.u32()?;
        sub.skip(4)?; // sequence
        io.pq_vin.push(crate::types::CompactTransparentIn { prevout_txid, prevout_index });
    }

    let pq_outputs = sub.count()?;
    for offset in 0..pq_outputs {
        let val_offset = sub.offset();
        let value_i64 = sub.i64()?;
        super::reader::validate_value_balance(value_i64, val_offset)?;
        if value_i64 < 0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: val_offset,
                reason: "negative PQ output value",
            });
        }
        let value = value_i64 as u64;
        let format = sub.array::<1>()?[0];
        let scheme = sub.array::<1>()?[0];
        let commitment: Digest = sub.array()?;
        let index = legacy_outputs
            .checked_add(offset)
            .and_then(|idx| u32::try_from(idx).ok())
            .ok_or(TransactionParseError::LengthLimit { offset: val_offset })?;
        io.pq_vout.push(crate::types::CompactPqTxOutRaw {
            value,
            format,
            scheme,
            commitment,
            index,
        });
    }

    if legacy_inputs > 0 || pq_inputs > 0 {
        sub.skip(4)?; // lock_time
    }
    sub.finish()?;
    Ok(())
}

fn parse_v7_ironwood_delivery_effects(
    tx_index: u64,
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<(Vec<CompactShieldedAction>, IronwoodTxPayloads), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let actions = sub.action_prefixes()?;
    if actions.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Orchard-protocol bundle must be omitted",
        });
    }
    // Single-byte flags field follows the action descriptions in ZIP 248.
    sub.skip(1)?;
    let total_bytes = actions
        .len()
        .checked_mul(IRONWOOD_OPAQUE_PAYLOAD_BYTES)
        .ok_or(TransactionParseError::LengthLimit { offset })?;
    let raw_bytes = sub.take(total_bytes)?.to_vec();
    sub.finish()?;
    let action_count = u32::try_from(actions.len())
        .map_err(|_| TransactionParseError::LengthLimit { offset })?;
    let payload_len =
        u16::try_from(IRONWOOD_OPAQUE_PAYLOAD_BYTES).expect("1600 fits in u16");
    Ok((actions, IronwoodTxPayloads { tx_index, action_count, payload_len, raw_bytes }))
}

// The recovery proof pairs each nullifier with a new output, including padding.
// Unlike ordinary actions there is no value commitment or randomized key.
fn parse_recovery(
    entry: &BundleEntry<'_>,
) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
    let mut reader = Reader::with_base(entry.payload, entry.payload_offset);
    let [count] = reader.array()?;
    if !matches!(count, 2 | 5) {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset: entry.offset,
            reason: "unsupported recovery pair count",
        });
    }
    reader.skip(32)?;
    let mut actions = Vec::with_capacity(count.into());
    for _ in 0..count {
        let nullifier = reader.array()?;
        let commitment = reader.array()?;
        let ephemeral_key = reader.array()?;
        let ciphertext = reader.array()?;
        reader.skip(580 - COMPACT_CIPHERTEXT_BYTES + 80 + 1600)?;
        actions.push(CompactShieldedAction {
            nullifier,
            commitment,
            ephemeral_key_shifted: shifted_ephemeral_key(&ephemeral_key),
            ephemeral_key,
            ciphertext,
        });
    }
    reader.finish()?;
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_transaction;
    #[test]
    fn compact_recovery_preserves_pair_order() {
        let hash = zakura_chain::transaction::Hash([0; 32]);
        for (count, wire) in
            [(2, &include_bytes!("recovery-2.bin")[..]), (5, &include_bytes!("recovery-5.bin")[..])]
        {
            let tx = parse_transaction(wire, hash, 1).unwrap();
            assert_eq!(tx.ironwood_actions.len(), count);
            assert_eq!(tx.fee, 800);
            for (i, action) in tx.ironwood_actions.iter().enumerate() {
                let base = u8::try_from(i * 10).unwrap();
                assert_eq!(action.nullifier, [base + 1; 32]);
                assert_eq!(action.commitment, [base + 2; 32]);
                assert_eq!(action.ephemeral_key, [base + 3; 32]);
                assert_eq!(action.ephemeral_key_shifted, shifted_ephemeral_key(&[base + 3; 32]));
                assert_eq!(action.ciphertext, [base + 4; COMPACT_CIPHERTEXT_BYTES]);
            }
            for index in [18, 39, 43, wire.len() - 5] {
                let mut changed = wire.to_vec();
                changed[index] ^= 3;
                assert!(parse_transaction(&changed, hash, 1).is_err());
            }
        }
    }
}
