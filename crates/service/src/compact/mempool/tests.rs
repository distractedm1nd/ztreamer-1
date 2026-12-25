use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use futures_util::StreamExt as _;
use serde_json::json;
use tokio::sync::watch;
use tracing::Instrument as _;
use zakura_chain::{
    block,
    parameters::Network,
    serialization::{ZcashDeserialize as _, ZcashSerialize as _},
    transaction::{self, Transaction},
};
use zakura_rpc::client::GetBlockchainInfoResponse;
use zakura_test::vectors::{BLOCK_MAINNET_949496_BYTES, BLOCK_TESTNET_1842421_BYTES};
use ztreamer_chain::test_utils::{capture_spans, closed_spans, closed_spans_under};
use ztreamer_index::index::{BlockId, Index};
use ztreamer_protocol::proto;
use ztreamer_remote::{
    RemoteBackend, RpcClient, ZakuraClient,
    test_utils::{MockNode, Reply},
};
use ztreamer_sync::head::ServingSnapshot;

use super::{
    MAX_RAW_TRANSACTION_BYTES,
    cache::{MEMPOOL_REFRESH_INTERVAL, MEMPOOL_SNAPSHOT_TTL},
};
use crate::{
    CompactService, WorkLimits, compact::work_limit::WorkClass, test_utils::CountingMempool,
};

/// A service over an empty index and a remote node with an empty mempool, and the sender of
/// its snapshots. Its head is fresh.
async fn remote_service()
-> (CompactService, watch::Sender<ServingSnapshot>, MockNode, tempfile::TempDir) {
    let mock = MockNode::start(|_, seen| match seen.body["method"].as_str().unwrap() {
        "getblockchaininfo" => {
            Reply::Result(serde_json::to_value(GetBlockchainInfoResponse::default()).unwrap())
        }
        "getblockhash" => Reply::Result(json!(Network::Mainnet.genesis_hash().to_string())),
        "getaddressbalance" => Reply::Result(json!({"balance": 0, "received": 0})),
        _ => Reply::Result(json!([])),
    })
    .await;
    let node = ZakuraClient::new(RpcClient::new(mock.config()).unwrap());
    let backend = RemoteBackend::connect(node, Network::Mainnet).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let index =
        Arc::new(Index::open(dir.path(), 10 << 20, "Mainnet", block::Hash([9; 32])).unwrap());
    let state = index.state().unwrap();
    let (snapshots, receiver) = watch::channel(ServingSnapshot::from(state));
    let service = CompactService::with_backend(index, receiver, "main", backend);
    snapshots.send_modify(|snapshot| snapshot.tip_fresh = true);
    (service, snapshots, mock, dir)
}

/// A service backed by a controllable [`CountingMempool`] with a fresh head.
fn counting_service(
    backend: CountingMempool,
) -> (CompactService, watch::Sender<ServingSnapshot>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let index =
        Arc::new(Index::open(dir.path(), 10 << 20, "Mainnet", block::Hash([9; 32])).unwrap());
    let state = index.state().unwrap();
    let (snapshots, receiver) = watch::channel(ServingSnapshot::from(state));
    let service = CompactService::with_backend(index, receiver, "main", backend);
    snapshots.send_modify(|snapshot| snapshot.tip_fresh = true);
    (service, snapshots, dir)
}

const WAIT: Duration = Duration::from_millis(300);

fn raw(data: Vec<u8>) -> proto::RawTransaction {
    proto::RawTransaction { data, height: 0 }
}

fn shielded_mempool_transaction(
    block: &[u8],
    shielded: impl Fn(&transaction::Transaction) -> bool,
) -> transaction::UnminedTx {
    block::Block::zcash_deserialize(block)
        .unwrap()
        .transactions
        .iter()
        .find(|candidate| shielded(candidate))
        .cloned()
        .expect("the block vector holds a shielded transaction")
        .into()
}

fn sapling_tx() -> transaction::UnminedTx {
    shielded_mempool_transaction(&BLOCK_MAINNET_949496_BYTES, |transaction| {
        transaction.sapling_outputs().next().is_some()
    })
}

fn orchard_tx() -> transaction::UnminedTx {
    shielded_mempool_transaction(&BLOCK_TESTNET_1842421_BYTES, |transaction| {
        transaction.orchard_actions().next().is_some()
    })
}

#[tokio::test]
async fn send_refuses_empty_and_oversized_data() {
    let (service, _snapshots, mock, _dir) = remote_service().await;
    let error = service.send_transaction(raw(Vec::new())).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert_eq!(error.message(), "bad transaction data");

    let error =
        service.send_transaction(raw(vec![0; MAX_RAW_TRANSACTION_BYTES + 1])).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(error.message().contains("too large"), "{}", error.message());
    assert!(mock.seen().iter().all(|seen| seen.body["method"] != "sendrawtransaction"));
}

#[tokio::test]
async fn send_answers_undecodable_bytes_like_zakura() {
    let (service, _snapshots, _mock, _dir) = remote_service().await;
    let response = service.send_transaction(raw(vec![0xde, 0xad, 0xbe, 0xef])).await.unwrap();
    assert_eq!(response.error_code, -22);
    let expected = Transaction::zcash_deserialize(&[0xde, 0xad, 0xbe, 0xef][..]).unwrap_err();
    assert_eq!(response.error_message, expected.to_string());
}

#[tokio::test]
async fn mempool_stream_ends_when_the_visible_tip_changes() {
    let (service, snapshots, _mock, _dir) = remote_service().await;
    let mut stream = service.mempool_stream().await.unwrap();

    // A new snapshot with the same visible tip does not end the stream.
    snapshots.send_modify(|snapshot| snapshot.generation += 1);
    assert!(tokio::time::timeout(WAIT, stream.next()).await.is_err());

    snapshots.send_modify(|snapshot| {
        snapshot.visible_tip = Some(BlockId::new(1, block::Hash([1; 32])));
    });
    assert!(tokio::time::timeout(10 * WAIT, stream.next()).await.unwrap().is_none());
}

#[tokio::test]
async fn mempool_stream_fails_while_the_head_is_stale() {
    let (service, snapshots, _mock, _dir) = remote_service().await;
    let mut stream = service.mempool_stream().await.unwrap();

    // No new tip comes while the head is stale, so the stream fails.
    snapshots.send_modify(|snapshot| snapshot.tip_fresh = false);
    let error = tokio::time::timeout(10 * WAIT, stream.next()).await.unwrap().unwrap();
    assert_eq!(error.unwrap_err().code(), tonic::Code::Unavailable);
    assert!(stream.next().await.is_none());

    // While the head is stale, the service also refuses a new stream.
    let error = service.mempool_stream().await.err().unwrap();
    assert_eq!(error.code(), tonic::Code::Unavailable);
}

#[tokio::test]
async fn mempool_stream_task_ends_when_the_client_is_gone() {
    let (service, snapshots, _mock, _dir) = remote_service().await;
    let stream = service.mempool_stream().await.unwrap();
    // The task of the stream holds the only snapshot receiver beside the service.
    assert_eq!(snapshots.receiver_count(), 2);

    drop(stream);
    tokio::time::timeout(10 * WAIT, async {
        while snapshots.receiver_count() > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mempool_requests_select_their_pools_and_exclusions() {
    let sapling = sapling_tx();
    let orchard = orchard_tx();
    let sapling_txid = sapling.id().mined_id().0.to_vec();
    let orchard_txid = orchard.id().mined_id().0.to_vec();
    let backend = CountingMempool::new(vec![sapling, orchard]);
    let (service, _snapshots, _dir) = counting_service(backend.clone());

    let collect_compact = |request: proto::GetMempoolTxRequest| {
        let service = service.clone();
        async move {
            service.mempool_tx(request).await.unwrap().map(Result::unwrap).collect::<Vec<_>>().await
        }
    };
    let txids = |compact: &[proto::CompactTx]| {
        compact.iter().map(|transaction| transaction.txid.clone()).collect::<Vec<_>>()
    };

    let compact = collect_compact(proto::GetMempoolTxRequest::default()).await;
    assert_eq!(txids(&compact), [sapling_txid.clone(), orchard_txid.clone()]);
    assert!(!compact[0].outputs.is_empty());
    assert!(!compact[1].actions.is_empty());

    let orchard_only = proto::GetMempoolTxRequest {
        pool_types: vec![proto::PoolType::Orchard as i32],
        ..Default::default()
    };
    assert_eq!(txids(&collect_compact(orchard_only).await), vec![orchard_txid.clone()]);

    let excluded = proto::GetMempoolTxRequest {
        exclude_txid_suffixes: vec![orchard_txid[30..].to_vec()],
        ..Default::default()
    };
    assert_eq!(txids(&collect_compact(excluded).await), [sapling_txid]);

    let transparent = proto::GetMempoolTxRequest {
        pool_types: vec![proto::PoolType::Transparent as i32],
        ..Default::default()
    };
    let compact = collect_compact(transparent).await;
    assert!(!compact.is_empty());
    assert!(compact.iter().all(|tx| tx.spends.is_empty()
        && tx.outputs.is_empty()
        && tx.actions.is_empty()
        && tx.ironwood_actions.is_empty()));

    // All four requests reused the single shared snapshot.
    assert_eq!(backend.calls(), 1);

    // PQ_TRANSPARENT is rejected with Unimplemented and invalid pool types with InvalidArgument,
    // without touching the backend.
    let pq_err = service
        .mempool_tx(proto::GetMempoolTxRequest {
            pool_types: vec![proto::PoolType::PqTransparent as i32],
            ..Default::default()
        })
        .await
        .err()
        .unwrap();
    assert_eq!(pq_err.code(), tonic::Code::Unimplemented);
    for invalid in [proto::PoolType::Invalid as i32, 99] {
        let err = service
            .mempool_tx(proto::GetMempoolTxRequest {
                pool_types: vec![proto::PoolType::PqTransparent as i32, invalid],
                ..Default::default()
            })
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }
    assert_eq!(backend.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn concurrent_streams_share_one_backend_snapshot_per_refresh() {
    let tx1 = sapling_tx();
    let tx2 = orchard_tx();
    let tx1_bytes = tx1.transaction().zcash_serialize_to_vec().unwrap();
    let tx2_bytes = tx2.transaction().zcash_serialize_to_vec().unwrap();

    let backend = CountingMempool::new(vec![tx1.clone()]);
    let (service, _snapshots, _dir) = counting_service(backend.clone());

    // Open 16 concurrent streams across service clones while the first fetch is in flight.
    let gate = backend.stall_next();
    let mut openers = Vec::new();
    for _ in 0..16 {
        let clone = service.clone();
        openers.push(tokio::spawn(async move { clone.mempool_stream().await.unwrap() }));
    }
    gate.wait_entered().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(backend.calls(), 1);
    gate.release();

    let mut streams = Vec::with_capacity(openers.len());
    for opener in openers {
        streams.push(opener.await.unwrap());
    }
    assert_eq!(backend.calls(), 1);

    // Every stream receives tx1 from the single initial snapshot.
    for stream in &mut streams {
        let item = stream.next().await.unwrap().unwrap();
        assert_eq!(item.data, tx1_bytes);
        assert_eq!(item.height, 0);
    }

    // One refresh tick later, a second transaction arrives: exactly one backend call serves all 16.
    backend.set(vec![tx1, tx2]);
    tokio::time::advance(MEMPOOL_REFRESH_INTERVAL).await;
    for stream in &mut streams {
        let item = stream.next().await.unwrap().unwrap();
        assert_eq!(item.data, tx2_bytes);
        assert_eq!(item.height, 0);
    }
    assert_eq!(backend.calls(), 2);

    // Dropping every stream stops the background refresh loop.
    drop(streams);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!service.mempool.is_driver_running());
    tokio::time::advance(5 * MEMPOOL_REFRESH_INTERVAL).await;
    assert_eq!(backend.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn disconnected_stream_ends_immediately_while_backend_is_stalled() {
    let backend = CountingMempool::new(Vec::new());
    let (service, snapshots, _dir) = counting_service(backend.clone());

    let stream = service.mempool_stream().await.unwrap();
    assert_eq!(backend.calls(), 1);
    assert_eq!(snapshots.receiver_count(), 2);

    // Stall the next periodic refresh inside the backend.
    let gate = backend.stall_next();
    tokio::time::advance(MEMPOOL_REFRESH_INTERVAL).await;
    gate.wait_entered().await;
    assert_eq!(backend.calls(), 2);

    // Disconnect the client while the backend call is still stalled.
    drop(stream);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        snapshots.receiver_count(),
        1,
        "stream task must exit immediately on disconnect without waiting for the backend"
    );

    // Once the stalled backend call eventually returns, the idle driver exits cleanly.
    gate.release();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!service.mempool.is_driver_running());
    assert_eq!(backend.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn tx_miss_checks_shared_snapshot_without_triggering_backend_poll() {
    let tx1 = sapling_tx();
    let tx2 = orchard_tx();
    let tx1_hash = tx1.id().mined_id();
    let tx2_hash = tx2.id().mined_id();
    let tx1_bytes = tx1.transaction().zcash_serialize_to_vec().unwrap();
    let tx2_bytes = tx2.transaction().zcash_serialize_to_vec().unwrap();

    let backend = CountingMempool::new(vec![tx1]);
    let (service, _snapshots, _dir) = counting_service(backend.clone());

    // First miss on a cold cache populates the shared snapshot once.
    let err = service
        .transaction(proto::TxFilter { hash: vec![0xaa; 32], ..Default::default() })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert_eq!(backend.calls(), 1);

    // Subsequent misses and hits within the staleness window trigger zero backend calls.
    for byte in 0..20u8 {
        let err = service
            .transaction(proto::TxFilter { hash: vec![byte; 32], ..Default::default() })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }
    let found = service
        .transaction(proto::TxFilter { hash: tx1_hash.0.to_vec(), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(found, proto::RawTransaction { data: tx1_bytes, height: 0 });
    assert_eq!(backend.calls(), 1);

    // After the snapshot TTL expires, one refresh picks up newly arrived mempool transactions.
    backend.set(vec![tx2]);
    tokio::time::advance(MEMPOOL_SNAPSHOT_TTL).await;
    let found = service
        .transaction(proto::TxFilter { hash: tx2_hash.0.to_vec(), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(found, proto::RawTransaction { data: tx2_bytes, height: 0 });
    assert_eq!(backend.calls(), 2);
}

// A delayed caller must not change the target after a same-height reorg.
#[tokio::test(start_paused = true)]
async fn stale_openers_cannot_redirect_a_live_subscription() {
    let backend = CountingMempool::new(Vec::new());
    let (service, heads, _dir) = counting_service(backend.clone());
    let old = Some(BlockId::new(1, block::Hash([1; 32])));
    let current = Some(BlockId::new(1, block::Hash([2; 32])));
    heads.send_modify(|head| head.visible_tip = old);
    service.mempool.snapshot().await.unwrap();
    let delayed = service.mempool.snapshot();

    heads.send_modify(|head| head.visible_tip = current);
    let stalled = backend.stall_next();
    let opening = service.mempool.subscribe(current);
    tokio::pin!(opening);
    assert!(tokio::time::timeout(WAIT, &mut opening).await.is_err());
    stalled.wait_entered().await;
    // The old entry is still fresh while the new refresh is in flight.
    assert_eq!(service.mempool.subscribe(old).await.unwrap_err().code(), tonic::Code::Unavailable);
    stalled.release();
    let (initial, mut live) = opening.await.unwrap();
    assert_eq!(initial.visible_tip, current);
    assert_eq!(delayed.await.unwrap().visible_tip, current);
    let next = live.next_snapshot(initial.generation).await.unwrap();
    assert_eq!(next.visible_tip, current);
    assert_eq!(backend.calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn refresh_waits_for_its_own_tip_after_an_earlier_success_or_error() {
    for fail_first in [false, true] {
        let backend = CountingMempool::new(Vec::new());
        let (service, snapshots, _dir) = counting_service(backend.clone());
        let first = backend.stall_next();
        let other = service.clone();
        let old = tokio::spawn(
            async move { other.mempool_tx(Default::default()).await }.in_current_span(),
        );
        first.wait_entered().await;
        snapshots
            .send_modify(|view| view.visible_tip = Some(BlockId::new(1, block::Hash([1; 32]))));
        let second = backend.stall_next();
        let new = service.mempool_tx(Default::default());
        tokio::pin!(new);
        assert!(tokio::time::timeout(WAIT, &mut new).await.is_err());
        if fail_first {
            backend.fail("old tip");
        }
        first.release();
        second.wait_entered().await;
        assert_eq!(old.await.unwrap().is_err(), fail_first);
        assert!(tokio::time::timeout(WAIT, &mut new).await.is_err());
        backend.set(Vec::new());
        second.release();
        assert!(new.await.is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn visible_tip_change_invalidates_cached_mempool_snapshot() {
    let tx1 = sapling_tx();
    let tx2 = orchard_tx();
    let tx2_hash = tx2.id().mined_id();
    let backend = CountingMempool::new(vec![tx1]);
    let (service, snapshots, _dir) = counting_service(backend.clone());

    // Warm the cache at the initial tip.
    let err = service
        .transaction(proto::TxFilter { hash: tx2_hash.0.to_vec(), ..Default::default() })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert_eq!(backend.calls(), 1);

    // Advancing the visible tip invalidates the cached snapshot even before the TTL expires.
    backend.set(vec![tx2]);
    snapshots.send_modify(|snapshot| {
        snapshot.visible_tip = Some(BlockId::new(1, block::Hash([1; 32])));
    });
    let found = service
        .transaction(proto::TxFilter { hash: tx2_hash.0.to_vec(), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(found.height, 0);
    assert_eq!(backend.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn refresh_error_fails_active_streams_and_recovers() {
    let tx1 = sapling_tx();
    let backend = CountingMempool::new(vec![tx1.clone()]);
    let (service, _snapshots, _dir) = counting_service(backend.clone());

    let mut stream1 = service.mempool_stream().await.unwrap();
    let mut stream2 = service.clone().mempool_stream().await.unwrap();
    assert!(stream1.next().await.unwrap().is_ok());
    assert!(stream2.next().await.unwrap().is_ok());
    assert_eq!(backend.calls(), 1);

    backend.fail("node unavailable");
    tokio::time::advance(MEMPOOL_REFRESH_INTERVAL).await;
    assert_eq!(stream1.next().await.unwrap().unwrap_err().code(), tonic::Code::Unavailable);
    assert_eq!(stream2.next().await.unwrap().unwrap_err().code(), tonic::Code::Unavailable);
    assert!(stream1.next().await.is_none());
    assert!(stream2.next().await.is_none());
    assert_eq!(backend.calls(), 2);

    // Within the error cooldown window, a new caller receives the cached error without hitting the
    // backend again. Once the cooldown expires, the service retries and recovers.
    backend.set(vec![tx1]);
    assert_eq!(service.mempool_stream().await.err().unwrap().code(), tonic::Code::Unavailable);
    assert_eq!(backend.calls(), 2);

    tokio::time::advance(MEMPOOL_REFRESH_INTERVAL).await;
    let mut stream3 = service.mempool_stream().await.unwrap();
    assert!(stream3.next().await.unwrap().is_ok());
    assert_eq!(backend.calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn refresh_error_is_cached_for_refresh_interval() {
    let tx1 = sapling_tx();
    let backend = CountingMempool::new(Vec::new());
    backend.fail("backend down");
    let (service, _snapshots, _dir) = counting_service(backend.clone());

    // First failing point lookup triggers one backend call and caches the error.
    let err = service.mempool_tx(proto::GetMempoolTxRequest::default()).await.err().unwrap();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(backend.calls(), 1);

    // Sequential point lookups and stream opens within the refresh interval reuse the cached error
    // without driving additional backend calls.
    for _ in 0..10 {
        assert_eq!(
            service.mempool_tx(proto::GetMempoolTxRequest::default()).await.err().unwrap().code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            service
                .transaction(proto::TxFilter { hash: vec![0xab; 32], ..Default::default() })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        assert_eq!(service.mempool_stream().await.err().unwrap().code(), tonic::Code::Unavailable);
    }
    assert_eq!(backend.calls(), 1);

    // Still cached just before the interval elapses.
    tokio::time::advance(MEMPOOL_REFRESH_INTERVAL - Duration::from_millis(1)).await;
    assert_eq!(
        service.mempool_tx(proto::GetMempoolTxRequest::default()).await.err().unwrap().code(),
        tonic::Code::Unavailable
    );
    assert_eq!(backend.calls(), 1);

    // Once the cooldown elapses, the next call retries the backend and succeeds when healthy.
    backend.set(vec![tx1]);
    tokio::time::advance(Duration::from_millis(1)).await;
    let items: Vec<_> = service
        .mempool_tx(proto::GetMempoolTxRequest::default())
        .await
        .unwrap()
        .map(Result::unwrap)
        .collect()
        .await;
    assert_eq!(items.len(), 1);
    assert_eq!(backend.calls(), 2);
}

#[test]
fn refresh_emits_mempool_refresh_root_spans() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let ((), lines) = capture_spans(|| {
        runtime.block_on(async {
            let backend = CountingMempool::new(vec![sapling_tx()]);
            let (service, snapshots, _dir) = counting_service(backend.clone());
            snapshots.send_modify(|snapshot| {
                snapshot.visible_tip = Some(BlockId::new(424_242, block::Hash([42; 32])));
            });

            // Trigger from inside a caller span to prove `mempool.refresh` is a root span.
            let caller = tracing::info_span!("test.caller");
            let _ = service
                .transaction(proto::TxFilter { hash: vec![0; 32], ..Default::default() })
                .instrument(caller)
                .await;

            // Advance tip and fail the backend to verify error recording on the root span.
            backend.fail("backend offline");
            snapshots.send_modify(|snapshot| {
                snapshot.visible_tip = Some(BlockId::new(424_243, block::Hash([43; 32])));
            });
            let err = service
                .transaction(proto::TxFilter { hash: vec![0; 32], ..Default::default() })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::Unavailable);
        });
    });

    let ok_span = closed_spans(&lines, "mempool.refresh")
        .find(|span| span["tip_height"] == 424_242)
        .expect("success mempool.refresh span recorded");
    assert_eq!(ok_span["transactions"], 1);
    assert!(ok_span.get("otel.status_code").is_none());

    let err_span = closed_spans(&lines, "mempool.refresh")
        .find(|span| span["tip_height"] == 424_243)
        .expect("error mempool.refresh span recorded");
    assert_eq!(err_span["otel.status_code"], "ERROR");
    assert!(err_span["otel.status_description"].as_str().unwrap().contains("backend offline"));

    // Neither refresh span should inherit `test.caller` as an ancestor.
    assert!(
        closed_spans_under(&lines, "test.caller", "mempool.refresh").next().is_none(),
        "mempool.refresh must be a root span, not a child of the caller request span"
    );
}

#[tokio::test(start_paused = true)]
async fn mempool_tx_enforces_shared_work_admission() {
    let backend = CountingMempool::new(vec![sapling_tx()]);
    let (base, _snapshots, _dir) = counting_service(backend.clone());
    let disabled = base.with_work_limits(WorkLimits::default().with_mempool(NonZeroUsize::new(1)));
    let enabled = disabled.clone().with_pq_compact_support(true);

    let held = enabled.work_limit(WorkClass::Mempool).admit().await.unwrap();

    // Validation errors still fail immediately without waiting on admission.
    let started = tokio::time::Instant::now();
    let invalid = enabled
        .mempool_tx(proto::GetMempoolTxRequest {
            pool_types: vec![proto::PoolType::Invalid as i32],
            ..Default::default()
        })
        .await
        .err()
        .unwrap();
    assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
    let unimpl = disabled
        .mempool_tx(proto::GetMempoolTxRequest {
            pool_types: vec![proto::PoolType::PqTransparent as i32],
            ..Default::default()
        })
        .await
        .err()
        .unwrap();
    assert_eq!(unimpl.code(), tonic::Code::Unimplemented);
    assert_eq!(started.elapsed(), Duration::ZERO);

    // Valid requests wait for admission and fail with UNAVAILABLE before touching the backend.
    for pool_types in [vec![], vec![proto::PoolType::PqTransparent as i32]] {
        let error = enabled
            .mempool_tx(proto::GetMempoolTxRequest { pool_types, ..Default::default() })
            .await
            .err()
            .unwrap();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(error.message().contains("mempool"), "{}", error.message());
    }
    assert_eq!(backend.calls(), 0);

    // Once free, the permit is released after blocking conversion finishes, so an unconsumed
    // response stream cannot pin mempool admission slots under slow-reader backpressure.
    drop(held);
    let unconsumed = enabled.mempool_tx(proto::GetMempoolTxRequest::default()).await.unwrap();
    let started = tokio::time::Instant::now();
    let items: Vec<_> = enabled
        .mempool_tx(proto::GetMempoolTxRequest::default())
        .await
        .unwrap()
        .map(Result::unwrap)
        .collect()
        .await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(items.len(), 1);

    let first_items: Vec<_> = unconsumed.map(Result::unwrap).collect().await;
    assert_eq!(first_items.len(), 1);
}

#[tokio::test]
async fn send_forwards_v7_ironwood_opaque_tx_raw_and_mempool_tx_gates_flag() {
    let Ok(path) = std::env::var("OPAQUE_PAYLOAD_VECTORS_RS") else {
        return;
    };
    let Ok(src) = std::fs::read_to_string(path) else {
        return;
    };
    // Pick vector #2 (the smallest fixed-1,600-byte opaque-payload v7 transaction).
    let mut pos = 0usize;
    let mut chosen = None;
    let mut idx = 0usize;
    while let Some(rel) = src[pos..].find("tx: concat!(") {
        let start = pos + rel + "tx: concat!(".len();
        let end = start + src[start..].find("),").unwrap();
        let hex_str: String = src[start..end]
            .split('"')
            .enumerate()
            .filter_map(|(i, s)| (i % 2 == 1).then_some(s))
            .collect();
        let txid_marker = "txid: \"";
        let txid_start = end + src[end..].find(txid_marker).unwrap() + txid_marker.len();
        let expected_txid = src[txid_start..txid_start + 64].to_owned();
        if idx == 2 {
            let mut raw = hex::decode(&expected_txid).unwrap();
            raw.reverse();
            chosen = Some((hex_str, hex::encode(raw)));
            break;
        }
        pos = txid_start + 64;
        idx += 1;
    }
    let (tx_hex, expected_txid) = chosen.expect("vector #2 exists");
    let tx_bytes = hex::decode(&tx_hex).unwrap();

    let reply_txid = expected_txid.clone();
    let mock =
        MockNode::start(move |_, call| match call.body["method"].as_str().unwrap_or_default() {
            "getblockchaininfo" => {
                Reply::Result(serde_json::to_value(GetBlockchainInfoResponse::default()).unwrap())
            }
            "getblockhash" => Reply::Result(json!(Network::Mainnet.genesis_hash().to_string())),
            "getaddressbalance" => Reply::Result(json!({"balance": 0, "received": 0})),
            "sendrawtransaction" => Reply::Result(json!(reply_txid)),
            _ => Reply::Result(json!([])),
        })
        .await;
    let node = ZakuraClient::new(RpcClient::new(mock.config()).unwrap());
    let backend = RemoteBackend::connect(node, Network::Mainnet).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let index =
        Arc::new(Index::open(dir.path(), 10 << 20, "Mainnet", block::Hash([9; 32])).unwrap());
    let state = index.state().unwrap();
    let (_snapshots, receiver) = watch::channel(ServingSnapshot::from(state));
    let disabled = CompactService::with_backend(index, receiver, "main", backend);

    let unimpl = disabled
        .mempool_tx(proto::GetMempoolTxRequest {
            pool_types: vec![proto::PoolType::IronwoodOpaquePayloads as i32],
            ..Default::default()
        })
        .await
        .err()
        .unwrap();
    assert_eq!(unimpl.code(), tonic::Code::Unimplemented);

    let response = disabled.send_transaction(raw(tx_bytes)).await.unwrap();
    assert_eq!(response.error_code, 0);
    assert_eq!(response.error_message, expected_txid);
    let sent: Vec<_> = mock
        .seen()
        .into_iter()
        .filter(|seen| seen.body["method"] == "sendrawtransaction")
        .collect();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].body["params"][0].as_str().unwrap(), tx_hex);
}

#[tokio::test]
async fn mempool_tx_and_stream_serve_v7_ironwood_opaque_payloads() {
    fn push_cs(out: &mut Vec<u8>, value: usize) {
        if value < 0xfd {
            out.push(value as u8);
        } else if value <= 0xffff {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        } else {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
    }

    let fixed = ztreamer_chain::types::IRONWOOD_OPAQUE_PAYLOAD_BYTES;
    let payload = vec![0xab; fixed];
    let mut tx_bytes = Vec::new();
    tx_bytes.extend_from_slice(&(7u32 | (1 << 31)).to_le_bytes());
    tx_bytes.extend_from_slice(&0x8787_a320u32.to_le_bytes());
    tx_bytes.extend_from_slice(&0x3d9f_4c21u32.to_le_bytes());
    tx_bytes.extend_from_slice(&0u32.to_le_bytes()); // expiry

    // mValuePoolDeltas: (4, 2) = 100
    push_cs(&mut tx_bytes, 1);
    push_cs(&mut tx_bytes, 4);
    push_cs(&mut tx_bytes, 2);
    tx_bytes.extend_from_slice(&100i64.to_le_bytes());

    let mut iw_eff = Vec::new();
    push_cs(&mut iw_eff, 1);
    iw_eff.extend_from_slice(&[0u8; 32]); // cv
    iw_eff.extend_from_slice(&[1u8; 32]); // nf
    iw_eff.extend_from_slice(&[0u8; 32]); // rk
    let mut cmx = [0u8; 32];
    cmx[0] = 2;
    iw_eff.extend_from_slice(&cmx);
    iw_eff.extend_from_slice(&[3u8; 32]); // epk
    iw_eff.extend_from_slice(&[4u8; 580]); // encCiphertext
    iw_eff.extend_from_slice(&[0u8; 80]); // outCiphertext
    iw_eff.push(0x03); // flags
    iw_eff.extend_from_slice(&payload);

    push_cs(&mut tx_bytes, 1);
    push_cs(&mut tx_bytes, 4);
    push_cs(&mut tx_bytes, 2);
    push_cs(&mut tx_bytes, iw_eff.len());
    tx_bytes.extend_from_slice(&iw_eff);

    let mut iw_auth = Vec::new();
    iw_auth.extend_from_slice(&[0u8; 32]); // anchor
    push_cs(&mut iw_auth, 0); // proof
    iw_auth.push(1);
    iw_auth.push(0);
    iw_auth.extend_from_slice(&[0u8; 64]); // spendAuthSig
    iw_auth.push(1);
    iw_auth.push(0);
    iw_auth.extend_from_slice(&[0u8; 64]); // bindingSig

    push_cs(&mut tx_bytes, 1);
    push_cs(&mut tx_bytes, 4);
    push_cs(&mut tx_bytes, 2);
    push_cs(&mut tx_bytes, iw_auth.len());
    tx_bytes.extend_from_slice(&iw_auth);

    let txid = ztreamer_chain::parser::validate_and_hash_transaction(&tx_bytes).unwrap();
    let txid_display = txid.to_string();
    let tx_hex = hex::encode(&tx_bytes);
    let mock =
        MockNode::start(move |_, call| match call.body["method"].as_str().unwrap_or_default() {
            "getblockchaininfo" => {
                Reply::Result(serde_json::to_value(GetBlockchainInfoResponse::default()).unwrap())
            }
            "getblockhash" => Reply::Result(json!(Network::Mainnet.genesis_hash().to_string())),
            "getaddressbalance" => Reply::Result(json!({"balance": 0, "received": 0})),
            "getrawmempool" => Reply::Result(json!([txid_display])),
            "getrawtransaction" => Reply::Result(json!({ "hex": tx_hex })),
            _ => Reply::Result(json!([])),
        })
        .await;
    let node = ZakuraClient::new(RpcClient::new(mock.config()).unwrap());
    let backend = RemoteBackend::connect(node, Network::Mainnet).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let index =
        Arc::new(Index::open(dir.path(), 10 << 20, "Mainnet", block::Hash([9; 32])).unwrap());
    let state = index.state().unwrap();
    let (snapshots, receiver) = watch::channel(ServingSnapshot::from(state));
    snapshots.send_modify(|snapshot| snapshot.tip_fresh = true);
    let enabled = CompactService::with_backend(index, receiver, "main", backend)
        .with_ironwood_payload_support(true);

    // Combined [IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS].
    let combined: Vec<_> = enabled
        .mempool_tx(proto::GetMempoolTxRequest {
            pool_types: vec![
                proto::PoolType::Ironwood as i32,
                proto::PoolType::IronwoodOpaquePayloads as i32,
            ],
            ..Default::default()
        })
        .await
        .unwrap()
        .map(Result::unwrap)
        .collect()
        .await;
    assert_eq!(combined.len(), 1);
    assert_eq!(combined[0].txid, txid.0);
    assert_eq!(combined[0].ironwood_bundle_variant, 2);
    assert_eq!(combined[0].ironwood_actions.len(), 1);
    assert_eq!(combined[0].ironwood_opaque_payloads, vec![payload.clone()]);

    // Payload-only [IRONWOOD_OPAQUE_PAYLOADS].
    let payload_only: Vec<_> = enabled
        .mempool_tx(proto::GetMempoolTxRequest {
            pool_types: vec![proto::PoolType::IronwoodOpaquePayloads as i32],
            ..Default::default()
        })
        .await
        .unwrap()
        .map(Result::unwrap)
        .collect()
        .await;
    assert_eq!(payload_only.len(), 1);
    assert_eq!(payload_only[0].ironwood_bundle_variant, 2);
    assert!(payload_only[0].ironwood_actions.is_empty());
    assert_eq!(payload_only[0].ironwood_opaque_payloads, vec![payload]);

    // exclude_txid_suffixes applies before pool filtering and opaque-payload projection.
    let mut suffix = txid.0[28..32].to_vec();
    suffix.reverse();
    let excluded: Vec<_> = enabled
        .mempool_tx(proto::GetMempoolTxRequest {
            exclude_txid_suffixes: vec![txid.0[28..32].to_vec()],
            pool_types: vec![proto::PoolType::IronwoodOpaquePayloads as i32],
        })
        .await
        .unwrap()
        .map(Result::unwrap)
        .collect()
        .await;
    assert!(excluded.is_empty(), "suffix {suffix:?} should have excluded raw txid");

    // GetMempoolStream returns unmined raw bytes with height == 0, then ends when the tip moves.
    let mut stream = enabled.mempool_stream().await.unwrap();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(first.height, 0);
    assert_eq!(first.data, tx_bytes);
    snapshots.send_modify(|snapshot| {
        snapshot.visible_tip = Some(BlockId::new(1, block::Hash([1; 32])));
    });
    assert!(stream.next().await.is_none());
}
