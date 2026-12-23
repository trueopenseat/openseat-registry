//! The git view's request handling never panics on any input, as a body
//! or as a gzip body: a request it reads wants something, and the answer
//! for the generated commit is `NAK` (or the shallow section) and, after
//! `done`, the whole pack; any other want is refused.
#![no_main]
use libfuzzer_sys::fuzz_target;
use registry_repo::git;
use std::sync::OnceLock;

fn generated() -> &'static git::Generated {
    static G: OnceLock<git::Generated> = OnceLock::new();
    G.get_or_init(|| {
        git::generate(
            ".claude-plugin/marketplace.json",
            br#"{"name":"m","owner":{"name":"o"},"plugins":[]}"#,
            "aa",
        )
    })
}

fuzz_target!(|data: &[u8]| {
    let g = generated();
    let mut bodies = vec![data.to_vec()];
    if let Ok(inflated) = git::gunzip(data) {
        assert!(inflated.len() <= git::MAX_REQUEST + 1);
        bodies.push(inflated);
    }
    for body in bodies {
        let Ok(r) = git::parse_request(&body) else {
            continue;
        };
        assert!(!r.wants.is_empty());
        if r.wants.iter().any(|w| *w != g.commit) {
            assert!(git::upload_pack(g, &r).is_err());
        }
        let ours = git::Request {
            wants: vec![g.commit.clone()],
            ..r
        };
        let out = git::upload_pack(g, &ours).unwrap();
        assert_eq!(out.ends_with(&g.pack), ours.done);
    }
});
