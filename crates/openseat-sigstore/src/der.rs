//! A small DER reader and writer: what X.509 certificates, SCT lists and
//! ECDSA signatures need here (single-byte tags, definite lengths).

/// One element: its tag, its contents, and its whole encoding.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const BOOLEAN: u8 = 0x01;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const IA5_STRING: u8 = 0x16;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;

/// Reads one element from the front of `input`; returns it and the rest.
pub fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    // High tag numbers (0x1f) appear in no structure read here.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = (len << 8) | usize::from(b);
        }
        // DER: the shortest form, and no long form below 128.
        if len < 0x80 || rest[0] == 0 {
            return None;
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    let header = input.len() - rest.len();
    let value = &rest[..len];
    Some((
        Tlv {
            tag,
            value,
            raw: &input[..header + len],
        },
        &rest[len..],
    ))
}

/// Reads one element that must have `tag`.
pub fn expect(input: &[u8], tag: u8) -> Option<(Tlv<'_>, &[u8])> {
    read(input).filter(|(t, _)| t.tag == tag)
}

/// Every element of a constructed value, in order.
pub fn children(mut value: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !value.is_empty() {
        let (t, rest) = read(value)?;
        out.push(t);
        value = rest;
    }
    Some(out)
}

/// The DER encoding of `value` under `tag`.
pub fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
    out
}

/// A dotted OID's DER contents (for comparisons with constants).
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|a| a.parse().ok()).collect();
    let mut out = Vec::new();
    if arcs.len() < 2 {
        return out;
    }
    // Arcs that do not fit (no OID constant has them) give no OID rather
    // than an overflow (fuzzing, ADR-006).
    let Some(first) = arcs[0].checked_mul(40).and_then(|a| a.checked_add(arcs[1])) else {
        return out;
    };
    let mut push = |mut v: u64| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        out.extend(tmp);
    };
    push(first);
    for a in &arcs[2..] {
        push(*a);
    }
    out
}

/// Seconds since the epoch of a UTCTime or GeneralizedTime as RFC 5280
/// 4.1.2.5 allows them: `Z`, no fraction, whole seconds, a real calendar
/// day; UTCTime for years up to 2049 and GeneralizedTime from 2050 (review
/// F28: webpki decides validity; these dates must not read otherwise).
pub fn time(t: &Tlv<'_>) -> Option<i64> {
    let s = std::str::from_utf8(t.value).ok()?;
    let s = s.strip_suffix('Z')?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match t.tag {
        UTC_TIME if s.len() == 12 => {
            let y: i64 = s[..2].parse().ok()?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, &s[2..])
        }
        GENERALIZED_TIME if s.len() == 14 => {
            let y: i64 = s[..4].parse().ok()?;
            if y < 2050 {
                return None;
            }
            (y, &s[4..])
        }
        _ => return None,
    };
    let n = |i: usize| rest[i..i + 2].parse::<i64>().ok();
    civil_seconds(year, n(0)?, n(2)?, n(4)?, n(6)?, n(8)?)
}

/// Days in `m` of `y` (proleptic Gregorian).
fn month_days(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Seconds since the epoch of a date and time that exists (no leap
/// second, no 31 February).
fn civil_seconds(y: i64, mo: i64, d: i64, h: i64, mi: i64, se: i64) -> Option<i64> {
    if !(1..=12).contains(&mo)
        || !(1..=month_days(y, mo)).contains(&d)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&mi)
        || !(0..=59).contains(&se)
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Seconds since the epoch of an RFC 3339 UTC time as the trust root
/// writes it: `2022-04-13T20:06:15Z`, optionally with a fraction of
/// digits (`.999Z`), which is dropped. Every separator and digit is
/// checked (review F29).
pub fn rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if b.len() < 20
        || !digits(0..4)
        || b[4] != b'-'
        || !digits(5..7)
        || b[7] != b'-'
        || !digits(8..10)
        || b[10] != b'T'
        || !digits(11..13)
        || b[13] != b':'
        || !digits(14..16)
        || b[16] != b':'
        || !digits(17..19)
    {
        return None;
    }
    match &b[19..] {
        [b'Z'] => {}
        [b'.', frac @ .., b'Z'] if !frac.is_empty() && frac.iter().all(u8::is_ascii_digit) => {}
        _ => return None,
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    civil_seconds(
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    )
}

/// A non-negative decimal integer as protobuf JSON writes an int64 or
/// uint64: digits only, no sign, no leading zero (review F35: one
/// encoding per value, as the SET signs it).
pub fn decimal(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_round_trip() {
        for len in [0usize, 1, 127, 128, 255, 256, 70_000] {
            let v = vec![7u8; len];
            let e = encode(OCTET_STRING, &v);
            let (t, rest) = read(&e).unwrap();
            assert!(rest.is_empty());
            assert_eq!(t.value.len(), len);
            assert_eq!(t.raw, &e[..]);
        }
    }

    #[test]
    fn non_minimal_lengths_are_refused() {
        assert!(read(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none());
        assert!(read(&[0x04, 0x82, 0x00, 0x80]).is_none());
        assert!(read(&[0x04, 0x05, 1]).is_none());
    }

    #[test]
    fn oids_and_times() {
        assert_eq!(oid("1.3.6.1.5.5.7.3.3"), vec![0x2b, 6, 1, 5, 5, 7, 3, 3]);
        assert_eq!(oid("1.3.6.1.4.1.57264.1.8")[5..], [0x83, 0xbf, 0x30, 1, 8]);
        let t = Tlv {
            tag: UTC_TIME,
            value: b"241106223707Z",
            raw: b"",
        };
        assert_eq!(time(&t), Some(1_730_932_627));
        assert_eq!(rfc3339("2024-11-06T22:37:07Z"), Some(1_730_932_627));
        assert_eq!(rfc3339("2022-10-31T23:59:59.999Z"), Some(1_667_260_799));
    }

    fn at(tag: u8, v: &'static [u8]) -> Option<i64> {
        time(&Tlv {
            tag,
            value: v,
            raw: b"",
        })
    }

    #[test]
    fn times_outside_rfc_5280_are_refused() {
        // Review F28: no 31 February, no leap second, GeneralizedTime only
        // from 2050, digits only.
        assert_eq!(at(UTC_TIME, b"240229000000Z"), Some(1_709_164_800));
        assert_eq!(at(UTC_TIME, b"230229000000Z"), None);
        assert_eq!(at(UTC_TIME, b"240431000000Z"), None);
        assert_eq!(at(UTC_TIME, b"240101235960Z"), None);
        assert_eq!(at(UTC_TIME, b"24010123+959Z"), None);
        assert_eq!(at(GENERALIZED_TIME, b"20240101000000Z"), None);
        assert_eq!(
            at(GENERALIZED_TIME, b"20500101000000Z"),
            Some(2_524_608_000)
        );
        assert_eq!(at(UTC_TIME, b"240101000000"), None);
    }

    #[test]
    fn malformed_rfc3339_times_are_refused() {
        // Review F29: every separator, digit and the suffix.
        for bad in [
            "2022-10-31T23x59x59Z",
            "2022-10-31T23:59:59garbageZ",
            "2022-10-31T23:59:59.Z",
            "2022-10-31T23:59:59.9a9Z",
            "2022-10-31 23:59:59Z",
            "2022-02-30T00:00:00Z",
            "2022-10-31T23:59:59+00:00",
            "+022-10-31T23:59:59Z",
        ] {
            assert_eq!(rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn oids_that_do_not_fit_give_none() {
        assert!(oid("18446744073709551615.1").is_empty());
        assert!(oid("2.18446744073709551615").is_empty());
    }

    #[test]
    fn decimals_have_one_encoding() {
        assert_eq!(decimal("0"), Some(0));
        assert_eq!(decimal("147137144"), Some(147_137_144));
        assert_eq!(decimal("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "+5",
            "-1",
            "007",
            " 5",
            "5 ",
            "1e3",
            "18446744073709551616",
        ] {
            assert_eq!(decimal(bad), None, "{bad}");
        }
    }
}
