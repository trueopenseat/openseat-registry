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

/// A page of `ddtrace`'s size, 48,000 files (December 2026: 31 MB as JSON,
/// 26 MB as HTML), is read in either form, with room to grow.
#[test]
fn a_page_of_very_many_files_is_read() {
    use registry_eco_pypi::codec::{MAX_PAGE, PypiCodec};
    use registry_repo::types::UpstreamCodec as _;
    let name = |i: usize| {
        let (version, tag) = (i / 48, i % 48);
        format!("a-1.{version}.0-cp3{tag}-cp3{tag}-manylinux_2_17_x86_64.manylinux2014_x86_64.whl")
    };
    let url = |i: usize| format!("https://files.example/packages/{i:0>100}/{}", name(i));
    let hash = |i: usize| format!("{i:064x}");
    let json = |i: usize| {
        format!(
            r#"{{"core-metadata":{{"sha256":"{0}"}},"data-dist-info-metadata":{{"sha256":"{0}"}},"filename":"{1}","hashes":{{"sha256":"{0}"}},"provenance":null,"requires-python":">=3.8","size":{i},"upload-time":"2026-01-02T03:04:05.678901Z","url":"{2}","yanked":false}}"#,
            hash(i),
            name(i),
            url(i)
        )
    };
    let html = |i: usize| {
        format!(
            "<a href=\"{}#sha256={1}\" data-requires-python=\"&gt;=3.8\" data-dist-info-metadata=\"sha256={1}\" data-core-metadata=\"sha256={1}\">{2}</a><br />\n",
            url(i),
            hash(i),
            name(i)
        )
    };
    let most = PypiCodec.max_doc().unwrap();
    assert_eq!(most, MAX_PAGE);
    // Twice ddtrace's files too.
    for files in [48_000, 96_000] {
        let json: Vec<String> = (0..files).map(json).collect();
        let html: String = (0..files).map(html).collect();
        for page in [
            format!(r#"{{"files":[{}],"name":"a"}}"#, json.join(",")),
            format!("<!DOCTYPE html>\n<html><body>{html}</body></html>"),
        ] {
            assert!(page.len() as u64 > 24 << 20 && (page.len() as u64) < most);
            let entries = PypiCodec.parse_package("a", page.as_bytes()).unwrap();
            assert_eq!(entries.len(), files);
        }
    }
}
