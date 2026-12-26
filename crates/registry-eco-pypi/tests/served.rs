//! What this type renders is read by its own codec, limits and all.

/// A proxy of another OpenSeat reads what that one serves: a project of
/// very many files.
#[test]
fn what_openseat_serves_is_read_back() {
    use registry_eco_pypi::{codec::PypiCodec, render};
    use registry_repo::types::{MemberFileView, RenderCtx, UpstreamCodec as _};
    let files: Vec<String> = (0..20_000)
        .map(|i| {
            format!(r#"{{"filename":"a-1.{i}.tar.gz","url":"f/a-1.{i}.tar.gz","hashes":{{}}}}"#)
        })
        .collect();
    let body = format!(r#"{{"name":"a","files":[{}]}}"#, files.join(","));
    let first = PypiCodec.parse_package("a", body.as_bytes()).unwrap();
    assert_eq!(first.len(), 20_000);
    let views: Vec<MemberFileView> = first.iter().map(MemberFileView::of_upstream).collect();
    let ctx = RenderCtx {
        base_path: "/default/pypi".into(),
        public_url: "http://registry.test".into(),
        repo_id: "r".into(),
        params: Default::default(),
        upstream_index: None,
    };
    for doc in render::package(&ctx, "a", &views) {
        let again = PypiCodec.parse_package("a", &doc.bytes).unwrap();
        assert_eq!(again.len(), 20_000, "{}", doc.variant);
    }
}
