//! Snapshots as temporal membership (spine AD-17; arch-epic AD-39): the
//! scheduler closes each past UTC day once, and a dated request is checked
//! against the closed days and the repository's first observation.

use registry_store::{Repository, SnapshotDay, Store, StoreError};
use registry_types::time::{DAY_MS, Millis, parse_utc_date, utc_date, utc_midnight};
use registry_types::{Error, RegistryCode, Result};
use serde_json::json;

/// Closes the oldest UTC day not closed yet, with its exact `last_seq`: the
/// day after the last closed one, or the day of the first event. `None`
/// when every day up to yesterday is closed. A scheduler stopped across
/// midnights closes one after another, each in a transaction of its own,
/// only under the scheduler lease's fencing number (`store.fenced_out`
/// otherwise).
pub async fn close_next_day<S: Store>(
    store: &S,
    now: Millis,
    lease: &str,
    fencing: i64,
) -> Result<Option<SnapshotDay>> {
    let today = utc_midnight(now);
    let mut day = match store.last_snapshot_day().await? {
        Some(last) => match parse_utc_date(&last.date) {
            Some(d) => d + DAY_MS,
            None => {
                return Err(
                    StoreError::Unavailable(format!("bad snapshot date {}", last.date)).into(),
                );
            }
        },
        None => match store.first_event_at().await? {
            Some(at) => utc_midnight(at),
            None => return Ok(None),
        },
    };
    while day < today {
        if let Some(d) = store
            .close_snapshot_day(&utc_date(day), day + DAY_MS, lease, fencing, now)
            .await?
        {
            return Ok(Some(d));
        }
        // Closed meanwhile.
        day += DAY_MS;
    }
    Ok(None)
}

/// The closed day a dated request for `repo` reads (AD-39), checked in this
/// order: not a `YYYY-MM-DD` → `snapshot.invalid_date`; today or later →
/// `snapshot.not_closed`; before the repository's first observation (or
/// never observed) → `snapshot.before_observation`, contacting nothing
/// (OQ-5); not closed (yet) → `snapshot.not_closed`.
pub async fn dated_day<S: Store>(
    store: &S,
    repo: &Repository,
    date: &str,
    now: Millis,
) -> Result<SnapshotDay> {
    let Some(at) = parse_utc_date(date) else {
        return Err(Error::new(
            RegistryCode::SnapshotInvalidDate,
            "a snapshot date is written YYYY-MM-DD",
        ));
    };
    let not_closed = |last: Option<SnapshotDay>| {
        Error::new(
            RegistryCode::SnapshotNotClosed,
            "this day is not closed yet",
        )
        .with_detail(json!({ "last_closed": last.map(|d| d.date) }))
    };
    if at >= utc_midnight(now) {
        return Err(not_closed(store.last_snapshot_day().await?));
    }
    let observed = repo.observed_from.as_deref().and_then(parse_utc_date);
    if observed.is_none_or(|from| at < from) {
        return Err(Error::new(
            RegistryCode::SnapshotBeforeObservation,
            "the repository had observed nothing on this day",
        )
        .with_detail(json!({ "observed_from": repo.observed_from })));
    }
    match store.snapshot_day(date).await? {
        Some(d) => Ok(d),
        None => Err(not_closed(store.last_snapshot_day().await?)),
    }
}
