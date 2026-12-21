//! Raw-byte ZIP 248 v7 transaction validation and digest computation.
//!
//! Used for v7 transactions that carry the prototype Ironwood delivery bundle `(4, 2)`, which
//! `zakura-chain 17.2.0`'s `Transaction::zcash_deserialize` does not parse. Matches the formula
//! verified by `common-ironwood-delivery/scripts/zip248/oracle.py`.

use blake2b_simd::{Params, State};
use zakura_chain::transaction;

use crate::types::MAX_IRONWOOD_OPAQUE_PAYLOAD_BYTES;

use super::super::{
    MAX_TRANSACTION_BYTES, ORCHARD_ACTION_BYTES, SAPLING_OUTPUT_PREFIX_BYTES,
    SAPLING_SPEND_PREFIX_BYTES, TransactionParseError, V7_GROUP_ID,
    reader::{Reader, validate_orchard_flags, validate_value_balance},
    v7::{
        BUNDLE_TYPE_COINBASE, BUNDLE_TYPE_FEE, BUNDLE_TYPE_IRONWOOD, BUNDLE_TYPE_ORCHARD,
        BUNDLE_TYPE_SAPLING, BUNDLE_TYPE_TRANSPARENT, BUNDLE_VARIANT_0, BUNDLE_VARIANT_2,
    },
};

const ZCASH_V7_TX_PERSONALIZATION_PREFIX: &[u8; 12] = b"ZcashTxHash_";
const ZCASH_V7_AUTH_PERSONALIZATION_PREFIX: &[u8; 12] = b"ZTxAuthHash_";
const ZCASH_V7_HEADERS_HASH: &[u8; 16] = b"ZTxIdHeadersH_v7";
const ZCASH_V7_VP_DELTA_HASH: &[u8; 16] = b"ZTxIdVPDeltaHash";
const ZCASH_V7_EFF_BND_HASH: &[u8; 16] = b"ZTxIdEffBnd_Hash";
const ZCASH_V7_AUTH_BND_HASH: &[u8; 16] = b"ZTxAuthBnd__Hash";

const ZCASH_PREVOUTS_HASH: &[u8; 16] = b"ZTxIdPrevoutHash";
const ZCASH_SEQUENCE_HASH: &[u8; 16] = b"ZTxIdSequencHash";
const ZCASH_OUTPUTS_HASH: &[u8; 16] = b"ZTxIdOutputsHash";
const ZCASH_PQ_TRANSPARENT_HASH: &[u8; 16] = b"ZTxIdPqTrnspHash";
const ZCASH_V7_TRANSPARENT_HASH: &[u8; 16] = b"ZTxIdTranspaH_v7";
const ZCASH_V7_TRANSPARENT_AUTH_HASH: &[u8; 16] = b"ZTxAuthTransH_v7";
const ZCASH_V7_PQ_TRANSPARENT_AUTH_HASH: &[u8; 16] = b"ZTxAuthPqTrnHash";

const ZCASH_COINBASE_HASH: &[u8; 16] = b"ZTxIdCoinbasHash";

const ZCASH_SAPLING_SPENDS_HASH: &[u8; 16] = b"ZTxIdSSpendsHash";
const ZCASH_SAPLING_SPENDS_COMPACT_HASH: &[u8; 16] = b"ZTxIdSSpendCHash";
const ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH: &[u8; 16] = b"ZTxIdSSpendNH_v6";
const ZCASH_SAPLING_OUTPUTS_HASH: &[u8; 16] = b"ZTxIdSOutputHash";
const ZCASH_SAPLING_OUTPUTS_COMPACT_HASH: &[u8; 16] = b"ZTxIdSOutC__Hash";
const ZCASH_SAPLING_OUTPUTS_MEMOS_HASH: &[u8; 16] = b"ZTxIdSOutM__Hash";
const ZCASH_SAPLING_OUTPUTS_NONCOMPACT_HASH: &[u8; 16] = b"ZTxIdSOutN__Hash";
const ZCASH_V7_SAPLING_HASH: &[u8; 16] = b"ZTxIdSaplingH_v7";
const ZCASH_V7_SAPLING_AUTH_HASH: &[u8; 16] = b"ZTxAuthSapliH_v7";

const ZCASH_IRONWOOD_DELIVERY_ENTRY_HASH: &[u8; 16] = b"ZTxIdIrnPaylLeaf";
const ZCASH_IRONWOOD_DELIVERY_ROOT_HASH: &[u8; 16] = b"ZTxIdIrnPaylList";

const ORCHARD_V7_PERSONS: ActionPersons = ActionPersons {
    bundle: b"ZTxIdOrchardH_v7",
    compact: b"ZTxIdOrcActCHash",
    memos: b"ZTxIdOrcActMHash",
    noncompact: b"ZTxIdOrcActNHash",
    auth: b"ZTxAuthOrchaH_v7",
    allow_cross_address: false,
};

const IRONWOOD_V7_PERSONS: ActionPersons = ActionPersons {
    bundle: b"ZTxIdIronwd_Hash",
    compact: b"ZTxIdIrnActCH_v6",
    memos: b"ZTxIdIrnActMH_v6",
    noncompact: b"ZTxIdIrnActNH_v6",
    auth: b"ZTxAuthIrnwdHash",
    allow_cross_address: true,
};

const IRONWOOD_V7_OPAQUE_PERSONS: ActionPersons = ActionPersons {
    bundle: b"ZTxIdIrnV2Effect",
    compact: b"ZTxIdIrnActCH_v6",
    memos: b"ZTxIdIrnActMH_v6",
    noncompact: b"ZTxIdIrnActNH_v6",
    auth: b"ZTxAuthIrnwdHash",
    allow_cross_address: true,
};

#[derive(Clone, Copy)]
struct ActionPersons {
    bundle: &'static [u8; 16],
    compact: &'static [u8; 16],
    memos: &'static [u8; 16],
    noncompact: &'static [u8; 16],
    auth: &'static [u8; 16],
    allow_cross_address: bool,
}

#[derive(Clone, Copy)]
enum BundleCounts {
    Transparent { legacy_inputs: usize, pq_inputs: usize },
    Sapling { spends: usize, outputs: usize },
    Actions(usize),
}

type DeltaEntry = (u32, u32, usize);

struct BundleEntry<'a> {
    bundle_type: u32,
    bundle_variant: u32,
    payload: &'a [u8],
    offset: usize,
    payload_offset: usize,
}

/// Computes the `(txid, auth_digest)` of a complete serialized ZIP 248 v7 transaction slice.
pub(crate) fn hash_v7_slice(
    tx_bytes: &[u8],
) -> Result<(transaction::Hash, [u8; 32]), TransactionParseError> {
    if tx_bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(TransactionParseError::TooLarge);
    }
    let mut reader = Reader::new(tx_bytes);
    let result = hash_v7(&mut reader, tx_bytes, 0)?;
    reader.finish()?;
    Ok(result)
}

/// Reads the block height from a v7 coinbase transaction's `(1, 0)` effecting bundle.
pub(crate) fn v7_coinbase_height(tx_bytes: &[u8]) -> Result<u32, TransactionParseError> {
    let mut reader = Reader::new(tx_bytes);
    let header_raw = reader.u32()?;
    if (header_raw & 0x7fff_ffff) != 7 || (header_raw >> 31) == 0 {
        return Err(TransactionParseError::UnsupportedHeader { header: header_raw });
    }
    reader.version_group(V7_GROUP_ID)?;
    reader.skip(8)?; // branch_id + expiry
    let _ = read_and_hash_deltas(&mut reader)?;
    let effects = read_bundle_entries(&mut reader)?;
    let entry = effects
        .iter()
        .find(|entry| entry.bundle_type == BUNDLE_TYPE_COINBASE)
        .ok_or(TransactionParseError::InvalidV7Bundle {
            offset: 0,
            reason: "v7 coinbase bundle missing",
        })?;
    let mut sub = Reader::with_base(entry.payload, entry.payload_offset);
    sub.u32()
}

/// Validates and computes `(txid, auth_digest)` for a v7 transaction starting at `tx_start`
/// inside `full_bytes`, leaving `reader` positioned immediately after the transaction.
fn hash_v7(
    reader: &mut Reader<'_>,
    full_bytes: &[u8],
    tx_start: usize,
) -> Result<(transaction::Hash, [u8; 32]), TransactionParseError> {
    let header_raw = reader.u32()?;
    if (header_raw & 0x7fff_ffff) != 7 || (header_raw >> 31) == 0 {
        return Err(TransactionParseError::UnsupportedHeader { header: header_raw });
    }
    reader.version_group(V7_GROUP_ID)?;
    let branch_id: [u8; 4] = reader.array()?;
    let _expiry = reader.u32()?;
    let header_slice = &full_bytes[tx_start..tx_start + 16];
    let header_digest = blake2b_single(ZCASH_V7_HEADERS_HASH, header_slice);

    let (delta_entries, vpd_digest) = read_and_hash_deltas(reader)?;
    let effects = read_bundle_entries(reader)?;
    let auths = read_bundle_entries(reader)?;

    check_variant_consistency(&delta_entries, &effects, &auths)?;
    check_auth_requires_effect(&effects, &auths)?;

    let is_coinbase =
        effects.binary_search_by_key(&BUNDLE_TYPE_COINBASE, |entry| entry.bundle_type).is_ok();

    let mut eff_state = blake2b_state(ZCASH_V7_EFF_BND_HASH);
    let mut counts: Vec<(u32, BundleCounts)> = Vec::with_capacity(effects.len());
    for entry in &effects {
        let digest = match (entry.bundle_type, entry.bundle_variant) {
            (BUNDLE_TYPE_TRANSPARENT, BUNDLE_VARIANT_0) => {
                let (digest, legacy_inputs, pq_inputs) =
                    transparent_effects_digest(entry.payload, entry.offset, entry.payload_offset)?;
                counts.push((
                    BUNDLE_TYPE_TRANSPARENT,
                    BundleCounts::Transparent { legacy_inputs, pq_inputs },
                ));
                digest
            }
            (BUNDLE_TYPE_COINBASE, BUNDLE_VARIANT_0) => {
                coinbase_effects_digest(entry.payload, entry.payload_offset)?
            }
            (BUNDLE_TYPE_SAPLING, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle_type, entry.offset)?;
                let (digest, spends, outputs) =
                    sapling_effects_digest(entry.payload, entry.offset, entry.payload_offset)?;
                counts.push((BUNDLE_TYPE_SAPLING, BundleCounts::Sapling { spends, outputs }));
                digest
            }
            (BUNDLE_TYPE_ORCHARD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle_type, entry.offset)?;
                let (digest, n_actions) = action_effects_digest(
                    entry.payload,
                    entry.offset,
                    entry.payload_offset,
                    ORCHARD_V7_PERSONS,
                    false,
                )?;
                counts.push((BUNDLE_TYPE_ORCHARD, BundleCounts::Actions(n_actions)));
                digest
            }
            (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle_type, entry.offset)?;
                let (digest, n_actions) = action_effects_digest(
                    entry.payload,
                    entry.offset,
                    entry.payload_offset,
                    IRONWOOD_V7_PERSONS,
                    false,
                )?;
                counts.push((BUNDLE_TYPE_IRONWOOD, BundleCounts::Actions(n_actions)));
                digest
            }
            (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_2) => {
                if is_coinbase {
                    return Err(TransactionParseError::InvalidV7Bundle {
                        offset: entry.offset,
                        reason: "a coinbase transaction cannot contain Ironwood delivery variant 2",
                    });
                }
                require_auth(&auths, entry.bundle_type, entry.offset)?;
                let (digest, n_actions) = action_effects_digest(
                    entry.payload,
                    entry.offset,
                    entry.payload_offset,
                    IRONWOOD_V7_OPAQUE_PERSONS,
                    true,
                )?;
                counts.push((BUNDLE_TYPE_IRONWOOD, BundleCounts::Actions(n_actions)));
                digest
            }
            (
                BUNDLE_TYPE_TRANSPARENT
                | BUNDLE_TYPE_COINBASE
                | BUNDLE_TYPE_SAPLING
                | BUNDLE_TYPE_ORCHARD
                | BUNDLE_TYPE_IRONWOOD,
                _,
            ) => {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset: entry.offset,
                    reason: "unsupported v7 bundle variant",
                });
            }
            _ => {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset: entry.offset,
                    reason: "unsupported v7 bundle type for raw txid hashing",
                });
            }
        };
        write_compact_size(&mut eff_state, entry.bundle_type as usize);
        write_compact_size(&mut eff_state, entry.bundle_variant as usize);
        eff_state.update(&digest);
    }

    let mut tx_personal = [0u8; 16];
    tx_personal[..12].copy_from_slice(ZCASH_V7_TX_PERSONALIZATION_PREFIX);
    tx_personal[12..].copy_from_slice(&branch_id);
    let mut tx_state = blake2b_state(&tx_personal);
    tx_state.update(&header_digest);
    tx_state.update(&vpd_digest);
    tx_state.update(eff_state.finalize().as_bytes());
    let txid = transaction::Hash(finalize_blake2b(tx_state));

    let mut auth_state = blake2b_state(ZCASH_V7_AUTH_BND_HASH);
    for entry in &auths {
        let count = counts
            .binary_search_by_key(&entry.bundle_type, |(t, _)| *t)
            .ok()
            .map(|idx| counts[idx].1)
            .ok_or(TransactionParseError::InvalidV7Bundle {
                offset: entry.offset,
                reason: "v7 authorizing data needs effecting data",
            })?;
        let digest = match (entry.bundle_type, count) {
            (BUNDLE_TYPE_TRANSPARENT, BundleCounts::Transparent { legacy_inputs, pq_inputs }) => {
                transparent_auth_digest(
                    entry.payload,
                    entry.payload_offset,
                    legacy_inputs,
                    pq_inputs,
                )?
            }
            (BUNDLE_TYPE_SAPLING, BundleCounts::Sapling { spends, outputs }) => {
                sapling_auth_digest(entry.payload, entry.payload_offset, spends, outputs)?
            }
            (BUNDLE_TYPE_ORCHARD, BundleCounts::Actions(n_actions)) => action_auth_digest(
                entry.payload,
                entry.payload_offset,
                n_actions,
                ORCHARD_V7_PERSONS.auth,
            )?,
            (BUNDLE_TYPE_IRONWOOD, BundleCounts::Actions(n_actions)) => action_auth_digest(
                entry.payload,
                entry.payload_offset,
                n_actions,
                IRONWOOD_V7_PERSONS.auth,
            )?,
            _ => {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset: entry.offset,
                    reason: "unsupported v7 authorizing bundle",
                });
            }
        };
        write_compact_size(&mut auth_state, entry.bundle_type as usize);
        write_compact_size(&mut auth_state, entry.bundle_variant as usize);
        auth_state.update(&digest);
    }

    let mut auth_personal = [0u8; 16];
    auth_personal[..12].copy_from_slice(ZCASH_V7_AUTH_PERSONALIZATION_PREFIX);
    auth_personal[12..].copy_from_slice(&branch_id);
    let auth_digest =
        blake2b_single(&auth_personal, auth_state.finalize().as_bytes());

    Ok((txid, auth_digest))
}

fn read_and_hash_deltas(
    reader: &mut Reader<'_>,
) -> Result<(Vec<DeltaEntry>, [u8; 32]), TransactionParseError> {
    let count = reader.count()?;
    reader.ensure_items(count, 10)?;
    let mut previous_type: Option<u32> = None;
    let mut entries = Vec::with_capacity(count);
    let mut state = blake2b_state(ZCASH_V7_VP_DELTA_HASH);
    for _ in 0..count {
        let offset = reader.offset();
        let bundle_type =
            u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
        let bundle_variant =
            u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
        if previous_type.is_some_and(|prev| bundle_type <= prev) {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "v7 map entries must be in strictly increasing bundle type order",
            });
        }
        previous_type = Some(bundle_type);
        let value_bytes: [u8; 8] = reader.array()?;
        let value = i64::from_le_bytes(value_bytes);
        if value == 0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "a zero value pool delta must be omitted",
            });
        }
        if bundle_type == BUNDLE_TYPE_FEE && bundle_variant != BUNDLE_VARIANT_0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "unsupported v7 fee bundle variant",
            });
        }
        write_compact_size(&mut state, bundle_type as usize);
        write_compact_size(&mut state, bundle_variant as usize);
        state.update(&value_bytes);
        entries.push((bundle_type, bundle_variant, offset));
    }
    Ok((entries, finalize_blake2b(state)))
}

fn read_bundle_entries<'a>(
    reader: &mut Reader<'a>,
) -> Result<Vec<BundleEntry<'a>>, TransactionParseError> {
    let count = reader.count()?;
    reader.ensure_items(count, 3)?;
    let mut previous_type: Option<u32> = None;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = reader.offset();
        let bundle_type =
            u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
        let bundle_variant =
            u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
        if previous_type.is_some_and(|prev| bundle_type <= prev) {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "v7 map entries must be in strictly increasing bundle type order",
            });
        }
        previous_type = Some(bundle_type);
        let len = reader.compact_size(MAX_TRANSACTION_BYTES)?;
        let payload_offset = reader.offset();
        let payload = reader.take(len)?;
        entries.push(BundleEntry { bundle_type, bundle_variant, payload, offset, payload_offset });
    }
    Ok(entries)
}

fn check_variant_consistency(
    deltas: &[DeltaEntry],
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    let mut all: Vec<DeltaEntry> = deltas
        .iter()
        .copied()
        .chain(effects.iter().map(|e| (e.bundle_type, e.bundle_variant, e.offset)))
        .chain(auths.iter().map(|e| (e.bundle_type, e.bundle_variant, e.offset)))
        .collect();
    all.sort_unstable_by_key(|&(t, v, _)| (t, v));
    for pair in all.windows(2) {
        if pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: pair[1].2,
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
    for auth in auths {
        if effects.binary_search_by_key(&auth.bundle_type, |e| e.bundle_type).is_err() {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: auth.offset,
                reason: "v7 authorizing data needs effecting data",
            });
        }
    }
    Ok(())
}

fn require_auth(
    auths: &[BundleEntry<'_>],
    bundle_type: u32,
    offset: usize,
) -> Result<(), TransactionParseError> {
    if auths.binary_search_by_key(&bundle_type, |e| e.bundle_type).is_err() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 shielded bundle needs authorizing data",
        });
    }
    Ok(())
}

fn transparent_effects_digest(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<([u8; 32], usize, usize), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let legacy_inputs = sub.count()?;
    let mut prevouts = blake2b_state(ZCASH_PREVOUTS_HASH);
    let mut sequences = blake2b_state(ZCASH_SEQUENCE_HASH);
    for _ in 0..legacy_inputs {
        prevouts.update(sub.take(36)?);
        sequences.update(sub.take(4)?);
    }

    let legacy_outputs = sub.count()?;
    let mut outs = blake2b_state(ZCASH_OUTPUTS_HASH);
    for _ in 0..legacy_outputs {
        let start = sub.offset() - payload_offset;
        sub.skip(8)?;
        let script_len = sub.compact_size(MAX_TRANSACTION_BYTES)?;
        sub.skip(script_len)?;
        let end = sub.offset() - payload_offset;
        outs.update(&payload[start..end]);
    }

    let pq_start = sub.offset() - payload_offset;
    let pq_inputs = sub.count()?;
    sub.skip_items(pq_inputs, 36 + 4)?;
    let pq_outputs = sub.count()?;
    for _ in 0..pq_outputs {
        let val_offset = sub.offset();
        let value = sub.i64()?;
        validate_value_balance(value, val_offset)?;
        if value < 0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: val_offset,
                reason: "negative PQ output value",
            });
        }
        sub.skip(1 + 1 + 32)?;
    }
    let pq_end = sub.offset() - payload_offset;
    let pq_bytes = &payload[pq_start..pq_end];

    let lock_time = if legacy_inputs > 0 || pq_inputs > 0 { sub.take(4)? } else { &[] };
    sub.finish()?;
    if legacy_inputs == 0 && legacy_outputs == 0 && pq_inputs == 0 && pq_outputs == 0 {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 transparent bundle must be omitted",
        });
    }

    let mut state = blake2b_state(ZCASH_V7_TRANSPARENT_HASH);
    state.update(prevouts.finalize().as_bytes());
    state.update(sequences.finalize().as_bytes());
    state.update(outs.finalize().as_bytes());
    state.update(&blake2b_single(ZCASH_PQ_TRANSPARENT_HASH, pq_bytes));
    state.update(lock_time);
    Ok((finalize_blake2b(state), legacy_inputs, pq_inputs))
}

fn coinbase_effects_digest(
    payload: &[u8],
    payload_offset: usize,
) -> Result<[u8; 32], TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    sub.skip(4 + 8)?; // height + subsidy
    let deposits = sub.count()?;
    for _ in 0..deposits {
        let _id = sub.compact_size(u32::MAX as usize)?;
        sub.skip(8)?;
    }
    let data_len = sub.compact_size(MAX_TRANSACTION_BYTES)?;
    sub.skip(data_len)?;
    let signals = sub.count()?;
    sub.skip_items(signals, 2)?;
    if signals > 0 {
        sub.skip(16)?;
    }
    sub.finish()?;
    Ok(blake2b_single(ZCASH_COINBASE_HASH, payload))
}

fn sapling_effects_digest(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<([u8; 32], usize, usize), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let spend_count = sub.count()?;
    let spends_bytes = sub.take(
        spend_count
            .checked_mul(SAPLING_SPEND_PREFIX_BYTES)
            .ok_or(TransactionParseError::LengthLimit { offset: sub.offset() })?,
    )?;
    let output_count = sub.count()?;
    let outputs_bytes = sub.take(
        output_count
            .checked_mul(SAPLING_OUTPUT_PREFIX_BYTES)
            .ok_or(TransactionParseError::LengthLimit { offset: sub.offset() })?,
    )?;
    sub.finish()?;
    if spend_count == 0 && output_count == 0 {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Sapling bundle must be omitted",
        });
    }

    let spends_digest = if spend_count == 0 {
        blake2b_single(ZCASH_SAPLING_SPENDS_HASH, b"")
    } else {
        let mut ch = blake2b_state(ZCASH_SAPLING_SPENDS_COMPACT_HASH);
        let mut nh = blake2b_state(ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH);
        for spend in spends_bytes.as_chunks::<SAPLING_SPEND_PREFIX_BYTES>().0 {
            ch.update(&spend[32..64]);
            nh.update(&spend[0..32]);
            nh.update(&spend[64..96]);
        }
        let mut state = blake2b_state(ZCASH_SAPLING_SPENDS_HASH);
        state.update(ch.finalize().as_bytes());
        state.update(nh.finalize().as_bytes());
        finalize_blake2b(state)
    };

    let outputs_digest = if output_count == 0 {
        blake2b_single(ZCASH_SAPLING_OUTPUTS_HASH, b"")
    } else {
        let mut ch = blake2b_state(ZCASH_SAPLING_OUTPUTS_COMPACT_HASH);
        let mut mh = blake2b_state(ZCASH_SAPLING_OUTPUTS_MEMOS_HASH);
        let mut nh = blake2b_state(ZCASH_SAPLING_OUTPUTS_NONCOMPACT_HASH);
        for output in outputs_bytes.as_chunks::<SAPLING_OUTPUT_PREFIX_BYTES>().0 {
            ch.update(&output[32..148]);
            mh.update(&output[148..660]);
            nh.update(&output[0..32]);
            nh.update(&output[660..756]);
        }
        let mut state = blake2b_state(ZCASH_SAPLING_OUTPUTS_HASH);
        state.update(ch.finalize().as_bytes());
        state.update(mh.finalize().as_bytes());
        state.update(nh.finalize().as_bytes());
        finalize_blake2b(state)
    };

    let mut state = blake2b_state(ZCASH_V7_SAPLING_HASH);
    state.update(&spends_digest);
    state.update(&outputs_digest);
    Ok((finalize_blake2b(state), spend_count, output_count))
}

fn action_effects_digest(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
    persons: ActionPersons,
    has_delivery: bool,
) -> Result<([u8; 32], usize), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let count = sub.count()?;
    if count == 0 {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Orchard-protocol bundle must be omitted",
        });
    }
    let actions_bytes = sub.take(
        count
            .checked_mul(ORCHARD_ACTION_BYTES)
            .ok_or(TransactionParseError::LengthLimit { offset: sub.offset() })?,
    )?;
    let flags_offset = sub.offset();
    let flags: [u8; 1] = sub.array()?;
    validate_orchard_flags(flags[0], persons.allow_cross_address, flags_offset)?;

    let delivery_digest = if has_delivery {
        let len = sub.compact_size(MAX_IRONWOOD_OPAQUE_PAYLOAD_BYTES)?;
        let mut dlv = blake2b_state(ZCASH_IRONWOOD_DELIVERY_ROOT_HASH);
        write_compact_size(&mut dlv, len);
        for _ in 0..count {
            let entry = sub.take(len)?;
            dlv.update(&blake2b_single(ZCASH_IRONWOOD_DELIVERY_ENTRY_HASH, entry));
        }
        Some(finalize_blake2b(dlv))
    } else {
        None
    };
    sub.finish()?;

    let mut ch = blake2b_state(persons.compact);
    let mut mh = blake2b_state(persons.memos);
    let mut nh = blake2b_state(persons.noncompact);
    for action in actions_bytes.as_chunks::<ORCHARD_ACTION_BYTES>().0 {
        ch.update(&action[32..64]);
        ch.update(&action[96..212]);
        mh.update(&action[212..724]);
        nh.update(&action[0..32]);
        nh.update(&action[64..96]);
        nh.update(&action[724..820]);
    }

    let mut state = blake2b_state(persons.bundle);
    state.update(ch.finalize().as_bytes());
    state.update(mh.finalize().as_bytes());
    state.update(nh.finalize().as_bytes());
    state.update(&flags);
    if let Some(delivery) = &delivery_digest {
        state.update(delivery);
    }
    Ok((finalize_blake2b(state), count))
}

fn transparent_auth_digest(
    payload: &[u8],
    payload_offset: usize,
    legacy_inputs: usize,
    pq_inputs: usize,
) -> Result<[u8; 32], TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let mut state = blake2b_state(ZCASH_V7_TRANSPARENT_AUTH_HASH);
    for _ in 0..legacy_inputs {
        feed_sighash_info(&mut sub, &mut state)?;
        let script = read_len_bytes(&mut sub)?;
        write_compact_size(&mut state, script.len());
        state.update(script);
    }
    let mut pq_state = blake2b_state(ZCASH_V7_PQ_TRANSPARENT_AUTH_HASH);
    for _ in 0..pq_inputs {
        feed_sighash_info(&mut sub, &mut pq_state)?;
        let script = read_len_bytes(&mut sub)?;
        write_compact_size(&mut pq_state, script.len());
        pq_state.update(script);
    }
    sub.finish()?;
    state.update(pq_state.finalize().as_bytes());
    Ok(finalize_blake2b(state))
}

fn sapling_auth_digest(
    payload: &[u8],
    payload_offset: usize,
    spends: usize,
    outputs: usize,
) -> Result<[u8; 32], TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let mut state = blake2b_state(ZCASH_V7_SAPLING_AUTH_HASH);
    if spends > 0 {
        state.update(sub.take(32)?);
    }
    state.update(
        sub.take(
            spends
                .checked_mul(192)
                .ok_or(TransactionParseError::LengthLimit { offset: sub.offset() })?,
        )?,
    );
    for _ in 0..spends {
        feed_sighash_info(&mut sub, &mut state)?;
        state.update(sub.take(64)?);
    }
    state.update(
        sub.take(
            outputs
                .checked_mul(192)
                .ok_or(TransactionParseError::LengthLimit { offset: sub.offset() })?,
        )?,
    );
    feed_sighash_info(&mut sub, &mut state)?;
    state.update(sub.take(64)?);
    sub.finish()?;
    Ok(finalize_blake2b(state))
}

fn action_auth_digest(
    payload: &[u8],
    payload_offset: usize,
    n_actions: usize,
    person: &[u8; 16],
) -> Result<[u8; 32], TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let mut state = blake2b_state(person);
    state.update(sub.take(32)?); // anchor
    let proof = read_len_bytes(&mut sub)?;
    state.update(proof);
    for _ in 0..n_actions {
        feed_sighash_info(&mut sub, &mut state)?;
        state.update(sub.take(64)?);
    }
    feed_sighash_info(&mut sub, &mut state)?;
    state.update(sub.take(64)?);
    sub.finish()?;
    Ok(finalize_blake2b(state))
}

fn read_len_bytes<'a>(sub: &mut Reader<'a>) -> Result<&'a [u8], TransactionParseError> {
    let len = sub.compact_size(MAX_TRANSACTION_BYTES)?;
    sub.take(len)
}

fn feed_sighash_info(sub: &mut Reader<'_>, state: &mut State) -> Result<(), TransactionParseError> {
    let offset = sub.offset();
    let info = read_len_bytes(sub)?;
    if info.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "empty v7 sighashInfo",
        });
    }
    write_compact_size(state, info.len());
    state.update(info);
    Ok(())
}

fn write_compact_size(state: &mut State, value: usize) {
    let n = value as u64;
    if n < 253 {
        state.update(&[n as u8]);
    } else if n <= u16::MAX as u64 {
        state.update(&[253]);
        state.update(&(n as u16).to_le_bytes());
    } else if n <= u32::MAX as u64 {
        state.update(&[254]);
        state.update(&(n as u32).to_le_bytes());
    } else {
        state.update(&[255]);
        state.update(&n.to_le_bytes());
    }
}

fn blake2b_state(personal: &[u8; 16]) -> State {
    Params::new().hash_length(32).personal(personal).to_state()
}

fn blake2b_single(personal: &[u8; 16], data: &[u8]) -> [u8; 32] {
    let mut state = blake2b_state(personal);
    state.update(data);
    finalize_blake2b(state)
}

fn finalize_blake2b(state: State) -> [u8; 32] {
    state.finalize().as_bytes().try_into().expect("BLAKE2b-256 digest is 32 bytes")
}
