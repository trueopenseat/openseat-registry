#![cfg(feature = "test-fixtures")]
mod common;
use common::{backends, julia};
use serde_json::json;
use std::collections::BTreeMap;
fn mem(k: &str) -> usize {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines()
        .find_map(|l| l.strip_prefix(k))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap()
        >> 10
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync() {
    let c = std::env::var("C").unwrap();
    let p: Vec<&str> = c.split(':').collect();
    let u = "23338594-aafe-5451-b93e-139f81909106";
    let body = if p[0] == "general" {
        std::fs::read(std::env::var("JULIA_REGISTRY").unwrap()).unwrap()
    } else {
        let n = |i: usize| p[i].parse::<usize>().unwrap();
        let mut f: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut r = format!("name = \"General\"\nuuid = \"{u}\"\n[packages]\n");
        for i in 0..n(0) {
            r += &format!(
                "\"7876af07-990d-54b4-ab0e-{i:012x}\" = {{ name = \"P{i}\", path = \"P{i}\" }}\n"
            );
        }
        f.insert("Registry.toml".into(), r.into_bytes());
        let v: String = (0..n(1))
            .map(|i| format!("[\"1.0.{i}\"]\ngit-tree-sha1 = \"{:040x}\"\n", i + 1))
            .collect();
        let d = format!(
            "[\"*\"]\n{}",
            (0..n(2))
                .map(|i| format!("D{i} = \"{u}\"\n"))
                .collect::<String>()
        );
        for i in 0..n(0) {
            f.insert(format!("P{i}/Versions.toml"), v.clone().into_bytes());
            for x in ["Deps", "Compat", "WeakDeps", "WeakCompat"]
                .iter()
                .take(n(3))
            {
                f.insert(format!("P{i}/{x}.toml"), d.clone().into_bytes());
            }
        }
        registry_eco_julia::render::tarball(&f).unwrap()
    };
    let len = body.len();
    let up = common::julia_upstream::FakePkgServer::start().await;
    up.serve_packed(u, "0123456789abcdef0123456789abcdef01234567", body);
    let b = backends()[0];
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_timed(b, dir.path(), &julia::scanner(), common::TIMINGS).await;
    let reg = common::start_text(b, dir, &text).await;
    let state = reg.state();
    let hold = state
        .repos
        .hold_index_turn(registry_types::id::RepoId::new())
        .unwrap();
    julia::proxy(&reg, "p", &up.url, json!({})).await;
    drop(hold);
    use registry_store::{OrgRepo, RepositoryRepo};
    let org = state.store.org_by_name("default").await.unwrap().unwrap();
    let repo = state
        .store
        .repository_by_name(org.id, "p")
        .await
        .unwrap()
        .unwrap();
    for r in 0..2 {
        std::fs::write("/proc/self/clear_refs", "5").ok();
        let base = mem("VmRSS:");
        let t = std::time::Instant::now();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let got = state.repos.sync_index(&repo).await;
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        println!(
            "SYNC {c} round {r}: {} KiB in, peak +{} MiB (from {base}), {:?}, {}",
            len >> 10,
            mem("VmHWM:").saturating_sub(base),
            t.elapsed(),
            match got {
                Ok(c) => format!("ok changed {c}"),
                Err(e) => format!("{} {:?}", e, e.detail).chars().take(300).collect(),
            }
        );
    }
}
