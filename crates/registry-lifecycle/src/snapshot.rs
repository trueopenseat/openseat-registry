//! Snapshots as temporal membership (spine AD-17; arch-epic AD-39): the
//! scheduler closes each past UTC day once, and a dated request is checked
//! against the closed days and the repository's first observation.

use registry_store::{Repository, SnapshotDay, Store, StoreError};
use registry_types::time::{DAY_MS, Millis, parse_utc_date, utc_date, utc_midnight};
use registry_types::{Error, RegistryCode, Result};
use serde_json::json;

/// Closes every UTC day not closed yet, from the day after the last closed
/// one (or the day of the first event) up to yesterday, each with its exact
/// `last_seq`; a scheduler stopped across midnight catches up on its next
/// tick. Writes only under the scheduler lease's fencing number
/// (`store.fenced_out` otherwise). Returns the days it closed.
pub async fn close_due_days<S: Store>(
    store: &S,
    now: Millis,
    lease: &str,
    fencing: i64,
) -> Result<Vec<SnapshotDay>> {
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
            None => return Ok(Vec::new()),
        },
    };
    let mut closed = Vec::new();
    while day < today {
        let date = utc_date(day);
        if let Some(d) = store
            .close_snapshot_day(&date, day + DAY_MS, lease, fencing, now)
            .await?
        {
            closed.push(d);
        }
        day += DAY_MS;
    }
    Ok(closed)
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
