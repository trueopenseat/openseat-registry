//! Counting what the store asks of its database (E09 story 3). A test
//! binary of its own: it installs the process-wide subscriber.

use openseat_telemetry::{StoreCounts, TelemetryConfig, init, store_counts, store_transaction};

/// Off, nothing is counted and nothing reads as zero. On, each sqlx
/// statement event counts once, though the log filter (`info`) hides it,
/// and nothing else does.
#[test]
fn statements_and_transactions_are_counted_only_when_asked() {
    store_transaction();
    assert_eq!(store_counts(), None);
    init(&TelemetryConfig {
        service_name: "test".to_owned(),
        json_logs: true,
        count_store: true,
        ..TelemetryConfig::default()
    })
    .unwrap();
    assert_eq!(store_counts(), Some(StoreCounts::default()));
    for _ in 0..3 {
        tracing::debug!(target: "sqlx::query", summary = "SELECT 1");
    }
    tracing::debug!(target: "sqlx::other", "no statement");
    tracing::info!("no statement");
    store_transaction();
    assert_eq!(
        store_counts(),
        Some(StoreCounts {
            statements: 3,
            transactions: 1
        })
    );
}
