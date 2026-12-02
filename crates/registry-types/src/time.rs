//! Time: integer milliseconds since the Unix epoch, UTC, in the store
//! (Hub `Millis`); RFC 3339 with milliseconds in the API.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub type Millis = i64;

/// The source of "now". Injected so tests can move time.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Millis;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Millis {
        now_ms()
    }
}

pub type SharedClock = Arc<dyn Clock>;

/// The system time now.
pub fn now_ms() -> Millis {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `1970-01-01T00:00:00.000Z` form.
pub fn rfc3339(ms: Millis) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// `YYYY-MM-DD` of the UTC day holding `ms`.
pub fn utc_date(ms: Millis) -> String {
    let (y, m, d) = civil_from_days(ms.div_euclid(86_400_000));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Milliseconds in a UTC day.
pub const DAY_MS: Millis = 86_400_000;

/// Midnight (UTC, in ms) of a strict `YYYY-MM-DD` date; `None` when the
/// text is not exactly that form or names no calendar day.
pub fn parse_utc_date(text: &str) -> Option<Millis> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = &text[r];
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    if !(1..=12).contains(&m) || d < 1 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > days_in {
        return None;
    }
    Some(days_from_civil(y, m, d) * DAY_MS)
}

/// Midnight (UTC) of the day holding `ms`.
pub fn utc_midnight(ms: Millis) -> Millis {
    ms.div_euclid(DAY_MS) * DAY_MS
}

/// Howard Hinnant's days-from-civil algorithm.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The system clock moved by a settable offset: tests put "now" on a
/// chosen day and jump across midnight while time keeps running.
#[derive(Debug, Default)]
pub struct OffsetClock {
    offset: std::sync::atomic::AtomicI64,
}

impl OffsetClock {
    /// A clock whose "now" is `at`.
    pub fn at(at: Millis) -> Self {
        let c = Self::default();
        c.set(at);
        c
    }

    /// Moves "now" to `at`; time runs on from there.
    pub fn set(&self, at: Millis) {
        self.offset
            .store(at - now_ms(), std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for OffsetClock {
    fn now(&self) -> Millis {
        now_ms() + self.offset.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Parses a duration written `<int>(ms|s|m|h)` (Hub `units::Duration`;
/// config-schema.json `$defs.duration`).
pub fn parse_duration(text: &str) -> Option<std::time::Duration> {
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    if split == 0 {
        return None;
    }
    let (n, unit) = text.split_at(split);
    let n: u64 = n.parse().ok()?;
    Some(match unit {
        "ms" => std::time::Duration::from_millis(n),
        "s" => std::time::Duration::from_secs(n),
        "m" => std::time::Duration::from_secs(n.checked_mul(60)?),
        "h" => std::time::Duration::from_secs(n.checked_mul(3600)?),
        _ => return None,
    })
}

/// Writes a duration in the largest unit that keeps it whole (`12s`,
/// `250ms`, `5m`).
pub fn format_duration(d: std::time::Duration) -> String {
    let ms = d.as_millis();
    if !ms.is_multiple_of(1000) {
        format!("{ms}ms")
    } else if ms > 0 && ms.is_multiple_of(3_600_000) {
        format!("{}h", ms / 3_600_000)
    } else if ms > 0 && ms.is_multiple_of(60_000) {
        format!("{}m", ms / 60_000)
    } else {
        format!("{}s", ms / 1000)
    }
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let m = u32::try_from(m).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc3339_with_milliseconds() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_800_000_000_123), "2027-01-15T08:00:00.123Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc_date(1_800_000_000_123), "2027-01-15");
    }

    #[test]
    fn parses_strict_utc_dates() {
        for ms in [0, 951_782_400_000, 1_800_000_000_123, 4_102_444_800_000] {
            let day = utc_date(ms);
            assert_eq!(parse_utc_date(&day), Some(utc_midnight(ms)), "{day}");
        }
        assert_eq!(parse_utc_date("2000-02-29"), Some(951_782_400_000));
        for bad in [
            "",
            "2027-1-15",
            "2027-01-15T",
            "2027/01/15",
            "2027-13-01",
            "2027-00-10",
            "2027-02-29",
            "2027-04-31",
            "2027-01-00",
            "+027-01-15",
            "2027-01-1x",
            "２０２７-01-15",
        ] {
            assert_eq!(parse_utc_date(bad), None, "{bad}");
        }
        let c = OffsetClock::at(1_800_000_000_000);
        assert!((c.now() - 1_800_000_000_000).abs() < 1000);
    }

    #[test]
    fn durations_round_trip() {
        use std::time::Duration;
        assert_eq!(parse_duration("12s"), Some(Duration::from_secs(12)));
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("0s"), Some(Duration::ZERO));
        assert_eq!(parse_duration("5m"), Some(Duration::from_secs(300)));
        for bad in ["", "s", "12", "1.5s", "-1s", "12 s", "3d"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
        assert_eq!(format_duration(Duration::from_secs(12)), "12s");
        assert_eq!(format_duration(Duration::from_secs(30)), "30s");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1500ms");
        assert_eq!(format_duration(Duration::ZERO), "0s");
        assert_eq!(format_duration(Duration::from_secs(120)), "2m");
    }
}
