//! `der.rs` never panics on any input: elements, their children, times,
//! RFC 3339 text, decimals, re-encoding.
#![no_main]
use libfuzzer_sys::fuzz_target;
use openseat_sigstore::der;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Some((t, r)) = der::read(rest) {
        let _ = der::children(t.value);
        let _ = der::time(&t);
        let e = der::encode(t.tag, t.value);
        assert_eq!(der::read(&e).map(|(x, _)| x.value), Some(t.value));
        rest = r;
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = der::rfc3339(s);
        let _ = der::decimal(s);
        let _ = der::oid(s);
    }
});
