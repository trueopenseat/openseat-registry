//! Story 7.1 code review F23: the native `pypi` type through the extension
//! kit's adapter, so what it declares (variants, the redirect flag,
//! sidecars, form fields) and what it renders from the Host API 1 inputs
//! (`upload.source`, `uploaded_at`, `yank_reason`) are pinned as golden
//! files a Starlark type can be held to. `UPDATE_GOLDEN=1` rewrites them.

use registry_eco_pypi::PypiType;
use registry_ext::kit;
use serde_json::Value;
use std::path::PathBuf;

fn kit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/extension-kit/pypi")
}

#[test]
fn the_pypi_type_meets_its_kit_cases() {
    let cases: Value =
        serde_json::from_str(&std::fs::read_to_string(kit_dir().join("cases.json")).unwrap())
            .unwrap();
    let out = kit::run_all(&PypiType::new(), &cases);
    let golden = kit_dir().join("golden");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        for (name, o) in &out {
            let mut text = serde_json::to_string_pretty(o).unwrap();
            text.push('\n');
            std::fs::write(golden.join(format!("{name}.json")), text).unwrap();
        }
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(&golden)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut named: Vec<String> = out.iter().map(|(n, _)| format!("{n}.json")).collect();
    named.sort();
    assert_eq!(
        on_disk, named,
        "every golden file has a case and every case a file"
    );
    for (name, o) in &out {
        let g: Value = serde_json::from_str(
            &std::fs::read_to_string(golden.join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(o, &g, "case {name}");
    }
}
