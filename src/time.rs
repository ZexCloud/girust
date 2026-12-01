//! Time: the crate uses `jiff::Timestamp` (an instant, always UTC) everywhere.
//!
//! Besides short constructors for durations, this holds the one place where timestamps become
//! database text and back, so the format is decided once.

pub use jiff::{SignedDuration, Timestamp};

#[must_use]
pub fn days(n: i64) -> SignedDuration {
    SignedDuration::from_hours(n * 24)
}

#[must_use]
pub fn hours(n: i64) -> SignedDuration {
    SignedDuration::from_hours(n)
}

#[must_use]
pub fn minutes(n: i64) -> SignedDuration {
    SignedDuration::from_mins(n)
}

#[must_use]
pub fn seconds(n: i64) -> SignedDuration {
    SignedDuration::from_secs(n)
}

/// How timestamps are stored: RFC 3339, UTC, `Z`, always nine fractional digits.
///
/// Fixed width matters: a few queries compare the stored text (`expires_at < ?`), which is only
/// correct while every value has the same shape. (Rows written by older versions have
/// `+00:00` and a varying number of fraction digits; they still parse, and compare correctly
/// except for differences inside a single second.)
#[must_use]
pub fn to_db(ts: &Timestamp) -> String {
    ts.strftime("%Y-%m-%dT%H:%M:%S.%9fZ").to_string()
}

/// Parses what the database holds: RFC 3339 with any offset and any number of fraction digits
/// (everything older versions wrote), or SQLite's own `YYYY-MM-DD HH:MM:SS` (taken as UTC).
pub fn from_db(s: &str) -> Result<Timestamp, String> {
    if let Ok(ts) = s.parse::<Timestamp>() {
        return Ok(ts);
    }
    // SQLite's own text has a date *and* a time; a bare date would parse as midnight, which would
    // turn a damaged value into a plausible one, so it is refused
    if !matches!(s.as_bytes().get(10), Some(b' ' | b'T')) {
        return Err(format!("not a timestamp: '{s}'"));
    }
    s.parse::<jiff::civil::DateTime>()
        .map_err(|e| e.to_string())
        .and_then(|dt| {
            dt.to_zoned(jiff::tz::TimeZone::UTC)
                .map(|z| z.timestamp())
                .map_err(|e| e.to_string())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_older_versions_wrote_still_parses_to_the_same_instant() {
        let want: Timestamp = "2026-12-01T17:17:38.289009692Z".parse().unwrap();
        for s in [
            "2026-12-01T17:17:38.289009692+00:00", // chrono, nine digits
            "2026-12-01T17:17:38.289009692Z",
            "2026-12-01T19:17:38.289009692+02:00", // another offset, same instant
        ] {
            assert_eq!(from_db(s).unwrap(), want, "{s}");
        }
        // fewer digits, as chrono wrote them when the value was round
        assert_eq!(
            from_db("2026-12-01T17:17:38+00:00").unwrap().as_second(),
            want.as_second()
        );
        assert_eq!(
            from_db("2026-12-01T17:17:38.289+00:00")
                .unwrap()
                .subsec_nanosecond(),
            289_000_000
        );
        assert_eq!(
            from_db("2026-12-01T17:17:38.289009+00:00")
                .unwrap()
                .subsec_nanosecond(),
            289_009_000
        );
        // SQLite's default text, as UTC
        assert_eq!(
            from_db("2026-12-01 17:17:38").unwrap().as_second(),
            want.as_second()
        );
        // junk is an error, not a made-up time
        for bad in ["", "yesterday", "2026-13-45T00:00:00Z", "2026-12-01"] {
            assert!(from_db(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stored_text_is_fixed_width_roundtrips_exactly_and_sorts_like_the_instants() {
        let a = Timestamp::from_second(1_000_000_000).unwrap();
        let b = Timestamp::new(1_000_000_000, 5).unwrap(); // five nanoseconds later
        let c = Timestamp::from_second(1_000_000_001).unwrap();
        let (ta, tb, tc) = (to_db(&a), to_db(&b), to_db(&c));
        assert_eq!(ta, "2001-09-09T01:46:40.000000000Z");
        assert!(
            ta.len() == tb.len() && tb.len() == tc.len(),
            "{ta} {tb} {tc}"
        );
        assert!(ta < tb && tb < tc, "text order is time order");
        for t in [a, b, c, Timestamp::now()] {
            assert_eq!(
                from_db(&to_db(&t)).unwrap(),
                t,
                "nanoseconds survive the round trip"
            );
        }
    }

    #[test]
    fn duration_helpers_mean_what_they_say() {
        assert_eq!(days(2).as_hours(), 48);
        assert_eq!(hours(3).as_mins(), 180);
        assert_eq!(minutes(2).as_secs(), 120);
        assert_eq!(seconds(7).as_secs(), 7);
        let t = Timestamp::from_second(0).unwrap();
        assert_eq!((t + days(1)).as_second(), 86_400);
        assert_eq!((t - hours(1)).as_second(), -3_600);
    }
}
