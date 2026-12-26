//! What this type renders is read by its own codec, limits and all.

/// A proxy of another OpenSeat reads what that one serves: a package of
/// very many versions, each with very many dependencies.
#[test]
fn what_openseat_serves_is_read_back() {
    use registry_eco_npm::{codec::NpmCodec, render};
    use registry_repo::types::{MemberFileView, RenderCtx, UpstreamCodec as _};
    let deps: String = (0..100).map(|i| format!(r#""d{i}":"1","#)).collect();
    let versions: Vec<String> = (0..4_000)
        .map(|i| {
            format!(
                r#""1.0.{i}":{{"name":"a","version":"1.0.{i}","dependencies":{{{deps}"z":"1"}},"dist":{{"tarball":"https://r/a/-/a-1.0.{i}.tgz","shasum":"0123456789abcdef0123456789abcdef01234567"}}}}"#
            )
        })
        .collect();
    let body = format!(r#"{{"name":"a","versions":{{{}}}}}"#, versions.join(","));
    let first = NpmCodec.parse_package("a", body.as_bytes()).unwrap();
    assert_eq!(first.len(), 4_000);
    let views: Vec<MemberFileView> = first.iter().map(MemberFileView::of_upstream).collect();
    let ctx = RenderCtx {
        base_path: "/default/npm".into(),
        public_url: "http://registry.test".into(),
        repo_id: "r".into(),
        params: Default::default(),
        upstream_index: None,
    };
    let docs = render::package(&ctx, "a", &views);
    for doc in docs.iter().filter(|d| d.key == render::package_key("a")) {
        let again = NpmCodec.parse_package("a", &doc.bytes).unwrap();
        assert_eq!(again.len(), 4_000, "{}", doc.variant);
    }
}
