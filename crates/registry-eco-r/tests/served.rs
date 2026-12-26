//! What this type renders is read by its own codec, limits and all.

use flate2::write::GzEncoder;

/// A proxy of another OpenSeat reads what that one serves: an index of
/// more packages than CRAN has, each saying as little as one can.
#[test]
fn what_openseat_serves_is_read_back() {
    use registry_eco_r::{CranCodec, CranType};
    use registry_repo::types::*;
    use std::io::Write as _;
    let gz = |text: &[u8]| {
        let mut z = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(text).unwrap();
        z.finish().unwrap()
    };
    let text: String = (0..40_000)
        .map(|i| format!("Package: a{i}\nVersion: 1.0\n\n"))
        .collect();
    let first = CranCodec.parse_index(&gz(text.as_bytes())).unwrap();
    assert_eq!(first.len(), 40_000);
    let ctx = RenderCtx {
        base_path: "/default/cran".into(),
        public_url: "http://registry.test".into(),
        repo_id: "r".into(),
        params: Default::default(),
        upstream_index: None,
    };
    let t = CranType::new();
    let mut served = Vec::new();
    for (name, entries) in &first {
        let views: Vec<MemberFileView> = entries.iter().map(MemberFileView::of_upstream).collect();
        let docs = t.render_package(&ctx, name, &views).unwrap();
        let part = docs.iter().find(|d| d.key.ends_with("/PACKAGES")).unwrap();
        served.extend_from_slice(&part.bytes);
        served.push(b'\n');
    }
    assert_eq!(CranCodec.parse_index(&gz(&served)).unwrap().len(), 40_000);
}
