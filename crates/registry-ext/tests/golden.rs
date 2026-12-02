//! Spike 4.1 crit 3: the golden files of the extension kit, through the
//! `RepoType` trait, for the native stub (through the kit adapter) and the
//! Starlark stub. `UPDATE_GOLDEN=1` rewrites them from the native stub.

use registry_ext::{ExtLimits, StarlarkType, kit};
use registry_testkit::StubType;
use serde_json::Value;
use std::path::PathBuf;

fn kit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/extension-kit/stub")
}

fn starlark_stub() -> StarlarkType {
    let text = std::fs::read_to_string(kit_dir().join("stub.star")).unwrap();
    StarlarkType::load("stub.star", &text, ExtLimits::default()).unwrap()
}

#[test]
fn both_stubs_implement_one_contract() {
    let cases: Value =
        serde_json::from_str(&std::fs::read_to_string(kit_dir().join("cases.json")).unwrap())
            .unwrap();
    let native = kit::run_all(&StubType::new(), &cases);
    let star = kit::run_all(&starlark_stub(), &cases);
    let golden = kit_dir().join("golden");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        for (name, out) in &native {
            let mut text = serde_json::to_string_pretty(out).unwrap();
            text.push('\n');
            std::fs::write(golden.join(format!("{name}.json")), text).unwrap();
        }
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(&golden)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut named: Vec<String> = native.iter().map(|(n, _)| format!("{n}.json")).collect();
    named.sort();
    assert_eq!(
        on_disk, named,
        "every golden file has a case and every case a file"
    );
    for ((name, n), (_, s)) in native.iter().zip(&star) {
        let g: Value = serde_json::from_str(
            &std::fs::read_to_string(golden.join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(n, &g, "native stub, case {name}");
        assert_eq!(s, &g, "Starlark stub, case {name}");
    }
}
