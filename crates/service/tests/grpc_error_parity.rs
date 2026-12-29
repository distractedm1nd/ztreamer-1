//! Conformance tests pinning `CompactTxStreamer` gRPC status codes and messages for
//! `lightwalletd` and wallet SDK parity.

use std::{collections::HashSet, num::NonZeroUsize, ops::RangeInclusive, time::Duration};

use sapling_crypto::Node as SaplingNode;
use tonic::{Code, Status};
use zakura_chain::{
    amount::{Amount, NonNegative},
    block, ironwood, orchard,
    parameters::Network,
    subtree::NoteCommitmentSubtreeIndex,
    transaction::{self, Transaction, UnminedTx},
};
use ztreamer_backend::{
    AddressUtxo, BackendError, BlockHandle, MinedTransaction, PqLock, Rejection, StandardFee,
    StateBackend, Submission, Subtrees, TransparentAddress, TreeState,
};
use ztreamer_chain::test_utils as chain_support;
use ztreamer_protocol::proto;
use ztreamer_service::{
    WorkLimits,
    test_utils::{Client, CountingMempool, EmptyChain, EphemeralService, LocalServer},
};

const LEGACY_MAINNET_ADDRESS: &str = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";
const MAX_ADDRESSES: usize = 10_000;
const MAX_RAW_TX_BYTES: usize = 2_000_000;
const MAX_EXCLUDE_SUFFIXES: usize = 20_000;

fn assert_status(status: &Status, expected_code: Code, expected_message: &str) {
    assert_eq!(
        status.code(),
        expected_code,
        "unexpected gRPC code (message: {:?})",
        status.message()
    );
    assert_eq!(status.message(), expected_message);
}

fn sample_pq_address() -> String {
    let lock = PqLock::new(0, 1, [0x42; 32]).unwrap();
    TransparentAddress::pq(&Network::Mainnet, lock).to_string()
}

#[derive(Clone, Debug, Default)]
struct ParityBackend {
    tip: Option<u32>,
    pq_enabled: bool,
    rejection: Option<(i32, &'static str)>,
}

#[tonic::async_trait]
impl StateBackend for ParityBackend {
    fn network(&self) -> Network {
        Network::Mainnet
    }

    fn supports_pq_transparent(&self) -> bool {
        self.pq_enabled
    }

    async fn tip_height(&self) -> Result<Option<block::Height>, BackendError> {
        Ok(self.tip.map(block::Height))
    }

    async fn block(&self, hash: block::Hash) -> Result<Option<BlockHandle>, BackendError> {
        EmptyChain.block(hash).await
    }

    async fn block_at_height(
        &self,
        height: block::Height,
    ) -> Result<Option<BlockHandle>, BackendError> {
        EmptyChain.block_at_height(height).await
    }

    async fn transaction(
        &self,
        hash: transaction::Hash,
    ) -> Result<Option<MinedTransaction>, BackendError> {
        EmptyChain.transaction(hash).await
    }

    async fn tree_state(&self, hash: block::Hash) -> Result<TreeState, BackendError> {
        EmptyChain.tree_state(hash).await
    }

    async fn sapling_subtrees(
        &self,
        start: NoteCommitmentSubtreeIndex,
        limit: Option<NoteCommitmentSubtreeIndex>,
    ) -> Result<Subtrees<SaplingNode>, BackendError> {
        EmptyChain.sapling_subtrees(start, limit).await
    }

    async fn orchard_subtrees(
        &self,
        start: NoteCommitmentSubtreeIndex,
        limit: Option<NoteCommitmentSubtreeIndex>,
    ) -> Result<Subtrees<orchard::tree::Node>, BackendError> {
        EmptyChain.orchard_subtrees(start, limit).await
    }

    async fn ironwood_subtrees(
        &self,
        start: NoteCommitmentSubtreeIndex,
        limit: Option<NoteCommitmentSubtreeIndex>,
    ) -> Result<Subtrees<ironwood::tree::Node>, BackendError> {
        EmptyChain.ironwood_subtrees(start, limit).await
    }

    async fn address_transaction_ids(
        &self,
        _address: TransparentAddress,
        _heights: RangeInclusive<block::Height>,
    ) -> Result<Vec<transaction::Hash>, BackendError> {
        Ok(Vec::new())
    }

    async fn address_balance(
        &self,
        addresses: HashSet<TransparentAddress>,
    ) -> Result<Amount<NonNegative>, BackendError> {
        EmptyChain.address_balance(addresses).await
    }

    async fn address_utxos(
        &self,
        addresses: HashSet<TransparentAddress>,
    ) -> Result<Vec<AddressUtxo>, BackendError> {
        EmptyChain.address_utxos(addresses).await
    }

    async fn mempool_transactions(&self) -> Result<Vec<UnminedTx>, BackendError> {
        Ok(Vec::new())
    }

    async fn submit_transaction(
        &self,
        transaction: Transaction,
    ) -> Result<Submission, BackendError> {
        EmptyChain.submit_transaction(transaction).await
    }

    async fn submit_raw_transaction(&self, bytes: &[u8]) -> Result<Submission, BackendError> {
        if let Some((code, message)) = self.rejection {
            return Ok(Submission::Rejected(Rejection::new(code, message)));
        }
        EmptyChain.submit_raw_transaction(bytes).await
    }

    async fn standard_fee(&self) -> Result<StandardFee, BackendError> {
        Err(BackendError::Unimplemented("getstandardfee is not supported".into()))
    }
}

async fn start_parity_server(
    backend: impl StateBackend,
) -> (LocalServer, Client, EphemeralService) {
    let records: Vec<_> = (0..=10).map(|h| chain_support::record(h, Vec::new())).collect();
    let ctx = EphemeralService::with_backend(&records, None, backend).await;
    let server = LocalServer::serve(ctx.service.clone()).await;
    let client = Client::connect(server.endpoint.clone()).await.unwrap();
    (server, client, ctx)
}

#[tokio::test]
async fn get_transaction_errors_match_lightwalletd_and_swift_tor_contract() {
    let (server, mut client, _dir) = start_parity_server(CountingMempool::new(Vec::new())).await;

    // Missing transaction: must return NOT_FOUND and contain exact-case "Transaction not found"
    // so zcash-swift-wallet-sdk's TorClient.swift recognizes txidNotRecognized over Tor.
    let status = client
        .get_transaction(proto::TxFilter { hash: vec![0; 32], ..Default::default() })
        .await
        .unwrap_err();
    assert_status(&status, Code::NotFound, "Transaction not found");
    assert!(
        status.message().contains("Transaction not found"),
        "Swift TorClient.swift requires case-sensitive 'Transaction not found', got {:?}",
        status.message()
    );

    // Missing txid (empty TxFilter).
    let status = client.get_transaction(proto::TxFilter::default()).await.unwrap_err();
    assert_status(&status, Code::InvalidArgument, "GetTransaction: specify a txid");

    // Block hash + index without txid.
    let status = client
        .get_transaction(proto::TxFilter {
            block: Some(proto::BlockId { height: 1, hash: vec![0xab; 32] }),
            index: 0,
            hash: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_status(
        &status,
        Code::InvalidArgument,
        "GetTransaction: specify a txid, not a blockhash+num",
    );

    // Non-empty hash with wrong byte length.
    for len in [1usize, 31, 33] {
        let status = client
            .get_transaction(proto::TxFilter { hash: vec![0xaa; len], ..Default::default() })
            .await
            .unwrap_err();
        assert_status(
            &status,
            Code::InvalidArgument,
            &format!("GetTransaction: transaction ID has invalid length: {len}"),
        );
    }

    drop(client);
    server.stop().await;
}

#[tokio::test]
#[allow(deprecated)] // Pin parity on legacy nullifier RPCs too.
async fn block_and_range_errors_match_lightwalletd_parity() {
    let (server, mut client, _dir) = start_parity_server(EmptyChain).await;

    // GetBlock / GetBlockNullifiers above tip -> OUT_OF_RANGE with lightwalletd message.
    let above_tip = proto::BlockId { height: 1_010, hash: Vec::new() };
    assert_status(
        &client.get_block(above_tip.clone()).await.unwrap_err(),
        Code::OutOfRange,
        "GetBlock: block 1010 is newer than the latest block",
    );
    assert_status(
        &client.get_block_nullifiers(above_tip).await.unwrap_err(),
        Code::OutOfRange,
        "GetBlock: block 1010 is newer than the latest block",
    );

    // GetBlock invalid hash length, height overflow, and unknown canonical hash.
    assert_status(
        &client.get_block(proto::BlockId { height: 0, hash: vec![1, 2] }).await.unwrap_err(),
        Code::InvalidArgument,
        "block hash must be 32 bytes",
    );
    assert_status(
        &client
            .get_block(proto::BlockId { height: u64::from(u32::MAX) + 1, hash: Vec::new() })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "block height exceeds u32",
    );
    assert_status(
        &client.get_block(proto::BlockId { height: 0, hash: vec![0xff; 32] }).await.unwrap_err(),
        Code::NotFound,
        "block is not in the indexed canonical chain",
    );

    // GetBlockRange / GetBlockRangeNullifiers missing endpoints.
    let missing_end = proto::BlockRange {
        start: Some(proto::BlockId { height: 1, hash: Vec::new() }),
        end: None,
        pool_types: Vec::new(),
    };
    let missing_start = proto::BlockRange {
        start: None,
        end: Some(proto::BlockId { height: 5, hash: Vec::new() }),
        pool_types: Vec::new(),
    };
    for req in [&missing_end, &missing_start] {
        assert_status(
            &client.get_block_range(req.clone()).await.unwrap_err(),
            Code::InvalidArgument,
            "GetBlockRange: must specify start and end heights",
        );
        assert_status(
            &client.get_block_range_nullifiers(req.clone()).await.unwrap_err(),
            Code::InvalidArgument,
            "GetBlockRangeNullifiers: must specify start and end heights",
        );
    }

    // PoolType::Invalid and unknown PoolType.
    let mut invalid_pool = proto::BlockRange {
        start: Some(proto::BlockId { height: 0, hash: Vec::new() }),
        end: Some(proto::BlockId { height: 1, hash: Vec::new() }),
        pool_types: vec![proto::PoolType::Invalid as i32],
    };
    assert_status(
        &client.get_block_range(invalid_pool.clone()).await.unwrap_err(),
        Code::InvalidArgument,
        "invalid pool type requested",
    );
    assert_status(
        &client.get_block_range_nullifiers(invalid_pool.clone()).await.unwrap_err(),
        Code::InvalidArgument,
        "invalid pool type requested",
    );

    invalid_pool.pool_types = vec![99];
    assert_status(
        &client.get_block_range(invalid_pool.clone()).await.unwrap_err(),
        Code::InvalidArgument,
        "unknown pool type 99 requested",
    );
    assert_status(
        &client.get_block_range_nullifiers(invalid_pool.clone()).await.unwrap_err(),
        Code::InvalidArgument,
        "unknown pool type 99 requested",
    );

    // PQ_TRANSPARENT unsupported when pq_compact_support is false.
    invalid_pool.pool_types = vec![proto::PoolType::PqTransparent as i32];
    assert_status(
        &client.get_block_range(invalid_pool).await.unwrap_err(),
        Code::Unimplemented,
        "GetBlockRange: post-quantum transparent pool is not supported by this server",
    );

    // Range above compact tip.
    let above_range = proto::BlockRange {
        start: Some(proto::BlockId { height: 0, hash: Vec::new() }),
        end: Some(proto::BlockId { height: 1_010, hash: Vec::new() }),
        pool_types: Vec::new(),
    };
    assert_status(
        &client.get_block_range(above_range).await.unwrap_err(),
        Code::OutOfRange,
        "range exceeds compact tip 10",
    );

    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn ping_tree_subtree_and_standard_fee_errors_match_parity() {
    let (server, mut client, _dir) = start_parity_server(ParityBackend::default()).await;

    // Ping disabled by default -> FAILED_PRECONDITION (matching lightwalletd).
    assert_status(
        &client.ping(proto::Duration { interval_us: 0 }).await.unwrap_err(),
        Code::FailedPrecondition,
        "Ping not enabled, start ztreamerd with --ping-very-insecure",
    );

    // GetSubtreeRoots invalid shielded protocol and index limits.
    assert_status(
        &client
            .get_subtree_roots(proto::GetSubtreeRootsArg {
                start_index: 0,
                shielded_protocol: 99,
                max_entries: 0,
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "GetSubtreeRoots: unrecognized shielded protocol: 99",
    );
    assert_status(
        &client
            .get_subtree_roots(proto::GetSubtreeRootsArg {
                start_index: u32::from(u16::MAX) + 1,
                shielded_protocol: proto::ShieldedProtocol::Sapling as i32,
                max_entries: 0,
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "subtree start index exceeds u16",
    );

    // GetTreeState: invalid hash length, above-tip height, unknown hash.
    assert_status(
        &client.get_tree_state(proto::BlockId { height: 0, hash: vec![1, 2] }).await.unwrap_err(),
        Code::InvalidArgument,
        "block hash must be 32 bytes",
    );
    assert_eq!(
        client
            .get_tree_state(proto::BlockId { height: 999, hash: Vec::new() })
            .await
            .unwrap_err()
            .code(),
        Code::OutOfRange,
    );
    assert_status(
        &client
            .get_tree_state(proto::BlockId { height: 0, hash: vec![0xee; 32] })
            .await
            .unwrap_err(),
        Code::NotFound,
        "block is not in the indexed canonical chain",
    );

    // GetStandardFee when backend has no estimator -> UNIMPLEMENTED.
    assert_eq!(
        client.get_standard_fee(proto::Empty {}).await.unwrap_err().code(),
        Code::Unimplemented
    );

    drop(client);
    server.stop().await;

    // Empty index: stale head fails with UNAVAILABLE, then fresh empty head fails with UNAVAILABLE.
    let ctx = EphemeralService::empty().await;
    let empty_server = LocalServer::serve(ctx.service.clone()).await;
    let mut empty_client = Client::connect(empty_server.endpoint.clone()).await.unwrap();
    assert_status(
        &empty_client.get_latest_block(proto::ChainSpec {}).await.unwrap_err(),
        Code::Unavailable,
        "canonical head source is stale",
    );
    assert_status(
        &empty_client.get_latest_tree_state(proto::Empty {}).await.unwrap_err(),
        Code::Unavailable,
        "canonical head source is stale",
    );
    ctx.follower.publish_head(ctx.state, Vec::new()).unwrap();
    assert_status(
        &empty_client.get_latest_block(proto::ChainSpec {}).await.unwrap_err(),
        Code::Unavailable,
        "compact index is empty",
    );
    assert_status(
        &empty_client.get_latest_tree_state(proto::Empty {}).await.unwrap_err(),
        Code::Unavailable,
        "compact index is empty",
    );
    drop(empty_client);
    empty_server.stop().await;
}

#[tokio::test]
async fn send_transaction_and_mempool_tx_errors_match_lightwalletd_parity() {
    let backend = ParityBackend {
        tip: Some(10),
        pq_enabled: false,
        rejection: Some((-25, "transaction already exists in mempool")),
    };
    let (server, mut client, _dir) = start_parity_server(backend).await;

    // SendTransaction: empty and oversized.
    assert_status(
        &client
            .send_transaction(proto::RawTransaction { data: Vec::new(), height: 0 })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "bad transaction data",
    );
    assert_status(
        &client
            .send_transaction(proto::RawTransaction {
                data: vec![0; MAX_RAW_TX_BYTES + 1],
                height: 0,
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        &format!(
            "SendTransaction: transaction is too large: {} bytes (limit {MAX_RAW_TX_BYTES})",
            MAX_RAW_TX_BYTES + 1
        ),
    );

    // SendTransaction duplicate refusal returns gRPC OK with SendResponse carrying node text
    // verbatim (preserves "already exists in mempool" for Zignal / Swift / Android).
    let reply = client
        .send_transaction(proto::RawTransaction { data: vec![1, 2, 3, 4], height: 0 })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.error_code, -25);
    assert_eq!(reply.error_message, "transaction already exists in mempool");

    // GetMempoolTx: exclude_txid_suffixes count limit and per-entry length limit.
    assert_status(
        &client
            .get_mempool_tx(proto::GetMempoolTxRequest {
                exclude_txid_suffixes: vec![vec![0]; MAX_EXCLUDE_SUFFIXES + 1],
                pool_types: Vec::new(),
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        &format!(
            "GetMempoolTx: too many exclude txid suffixes: {} (limit {MAX_EXCLUDE_SUFFIXES})",
            MAX_EXCLUDE_SUFFIXES + 1
        ),
    );
    assert_status(
        &client
            .get_mempool_tx(proto::GetMempoolTxRequest {
                exclude_txid_suffixes: vec![vec![0; 4], vec![0; 33]],
                pool_types: Vec::new(),
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "exclude txid 1 is larger than 32 bytes",
    );

    // GetMempoolTx: invalid/unknown/unsupported pool types.
    assert_status(
        &client
            .get_mempool_tx(proto::GetMempoolTxRequest {
                exclude_txid_suffixes: Vec::new(),
                pool_types: vec![proto::PoolType::Invalid as i32],
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "invalid pool type requested",
    );
    assert_status(
        &client
            .get_mempool_tx(proto::GetMempoolTxRequest {
                exclude_txid_suffixes: Vec::new(),
                pool_types: vec![99],
            })
            .await
            .unwrap_err(),
        Code::InvalidArgument,
        "unknown pool type 99 requested",
    );
    assert_status(
        &client
            .get_mempool_tx(proto::GetMempoolTxRequest {
                exclude_txid_suffixes: Vec::new(),
                pool_types: vec![proto::PoolType::PqTransparent as i32],
            })
            .await
            .unwrap_err(),
        Code::Unimplemented,
        "GetMempoolTx: post-quantum transparent pool is not supported by this server",
    );

    drop(client);
    server.stop().await;
}

#[tokio::test]
#[allow(deprecated)] // Pin parity on deprecated GetTaddressTxids alongside GetTaddressTransactions.
async fn transparent_address_errors_match_lightwalletd_parity() {
    let backend = ParityBackend { tip: Some(100), pq_enabled: true, rejection: None };
    let (server, mut client, _dir) = start_parity_server(backend).await;

    // GetTaddressTransactions / GetTaddressTxids: missing range, missing start, reversed range,
    // PQ hash endpoints, and start > tip with open end = 0 (empty stream, no error).
    let missing_range = proto::TransparentAddressBlockFilter {
        address: LEGACY_MAINNET_ADDRESS.into(),
        range: None,
    };
    assert_status(
        &client.get_taddress_transactions(missing_range.clone()).await.unwrap_err(),
        Code::InvalidArgument,
        "GetTaddressTransactions: must specify block range",
    );
    assert_status(
        &client.get_taddress_txids(missing_range).await.unwrap_err(),
        Code::InvalidArgument,
        "GetTaddressTransactions: must specify block range",
    );

    let missing_start = proto::TransparentAddressBlockFilter {
        address: LEGACY_MAINNET_ADDRESS.into(),
        range: Some(proto::BlockRange {
            start: None,
            end: Some(proto::BlockId { height: 50, hash: Vec::new() }),
            pool_types: Vec::new(),
        }),
    };
    assert_status(
        &client.get_taddress_transactions(missing_start).await.unwrap_err(),
        Code::InvalidArgument,
        "GetTaddressTransactions: must specify a start block height",
    );

    let reversed = proto::TransparentAddressBlockFilter {
        address: LEGACY_MAINNET_ADDRESS.into(),
        range: Some(proto::BlockRange {
            start: Some(proto::BlockId { height: 50, hash: Vec::new() }),
            end: Some(proto::BlockId { height: 10, hash: Vec::new() }),
            pool_types: Vec::new(),
        }),
    };
    assert_status(
        &client.get_taddress_transactions(reversed).await.unwrap_err(),
        Code::InvalidArgument,
        "GetTaddressTransactions: start height 50 exceeds end height 10",
    );

    let pq_with_hash = proto::TransparentAddressBlockFilter {
        address: sample_pq_address(),
        range: Some(proto::BlockRange {
            start: Some(proto::BlockId { height: 1, hash: vec![0xaa; 32] }),
            end: Some(proto::BlockId { height: 10, hash: Vec::new() }),
            pool_types: Vec::new(),
        }),
    };
    assert_status(
        &client.get_taddress_transactions(pq_with_hash).await.unwrap_err(),
        Code::InvalidArgument,
        "GetTaddressTransactions: PQ history requires heights, not hashes",
    );

    // Start above tip with end == 0 returns an empty stream rather than failing.
    let mut above_tip = client
        .get_taddress_transactions(proto::TransparentAddressBlockFilter {
            address: LEGACY_MAINNET_ADDRESS.into(),
            range: Some(proto::BlockRange {
                start: Some(proto::BlockId { height: 500, hash: Vec::new() }),
                end: Some(proto::BlockId { height: 0, hash: Vec::new() }),
                pool_types: Vec::new(),
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(above_tip.message().await.unwrap().is_none());

    // All four address-list/stream RPCs reject > 10,000 addresses with RESOURCE_EXHAUSTED.
    let too_many: Vec<String> = vec![LEGACY_MAINNET_ADDRESS.into(); MAX_ADDRESSES + 1];
    assert_status(
        &client
            .get_taddress_balance(proto::AddressList { addresses: too_many.clone() })
            .await
            .unwrap_err(),
        Code::ResourceExhausted,
        &format!("GetTaddressBalance: too many addresses (limit {MAX_ADDRESSES})"),
    );
    assert_status(
        &client
            .get_taddress_balance_stream(tokio_stream::iter(
                too_many.clone().into_iter().map(|address| proto::Address { address }),
            ))
            .await
            .unwrap_err(),
        Code::ResourceExhausted,
        &format!("GetTaddressBalanceStream: too many addresses (limit {MAX_ADDRESSES})"),
    );
    assert_status(
        &client
            .get_address_utxos(proto::GetAddressUtxosArg {
                addresses: too_many.clone(),
                start_height: 0,
                max_entries: 0,
            })
            .await
            .unwrap_err(),
        Code::ResourceExhausted,
        &format!("GetAddressUtxos: too many addresses (limit {MAX_ADDRESSES})"),
    );
    assert_status(
        &client
            .get_address_utxos_stream(proto::GetAddressUtxosArg {
                addresses: too_many,
                start_height: 0,
                max_entries: 0,
            })
            .await
            .unwrap_err(),
        Code::ResourceExhausted,
        &format!("GetAddressUtxos: too many addresses (limit {MAX_ADDRESSES})"),
    );

    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn range_admission_saturation_matches_lightwalletd_message() {
    let records = chain_support::mixed_records(2_000);
    let ctx = EphemeralService::with_records(&records, None).await;
    let service =
        ctx.service.with_work_limits(WorkLimits::default().with_ranges(NonZeroUsize::new(1)));
    let server = LocalServer::serve(service).await;
    let mut client_a = Client::connect(server.endpoint.clone()).await.unwrap();
    let client_b = Client::connect(server.endpoint.clone()).await.unwrap();
    let req = proto::BlockRange {
        start: Some(proto::BlockId { height: 0, hash: Vec::new() }),
        end: Some(proto::BlockId { height: 1_999, hash: Vec::new() }),
        pool_types: Vec::new(),
    };
    // Hold the single active slot while flooding past the 4-slot waiter queue; excess requests
    // fail immediately with UNAVAILABLE and the lightwalletd message.
    let mut active = client_a.get_block_range(req.clone()).await.unwrap().into_inner();
    let first = active.message().await.unwrap().expect("first block");
    assert_eq!(first.height, 0);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let mut c = client_b.clone();
        let r = req.clone();
        tasks.spawn(async move { c.get_block_range(r).await });
    }
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(res) = tasks.join_next().await {
            if let Err(status) = res.unwrap() {
                return status;
            }
        }
        panic!("expected at least one saturated request to fail");
    })
    .await
    .unwrap();
    assert_status(
        &status,
        Code::Unavailable,
        "too many concurrent block-range requests; retry shortly",
    );
    tasks.abort_all();
    drop(active);
    drop(client_a);
    drop(client_b);
    server.stop().await;
}
