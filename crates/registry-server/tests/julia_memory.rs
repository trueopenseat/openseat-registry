//! What a Julia registry made to cost as much as `[proxy] max_index` lets
//! it takes in memory: a proxy's first sync, then a sync that changes one
//! package and the render of the root after it. Not run by itself: it
//! takes minutes and gigabytes, and its figure is one of a release build
//! with this process to itself:
//!
//! `cargo test --release -p registry-server --features test-fixtures
//! --test julia_memory -- --ignored --nocapture --test-threads 1 <name>`

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, julia, julia_upstream::FakePkgServer};
use registry_eco_julia::fixture::GENERAL_UUID;
use registry_store::{OrgRepo as _, RepositoryRepo as _};
use serde_json::json;
use std::collections::BTreeMap;

/// `key` of `/proc/self/status`, in MiB.
fn mib(key: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix(key)).unwrap();
    let kib: usize = line.split_whitespace().next().unwrap().parse().unwrap();
    kib >> 10
}

/// Packages of `versions` versions that all have `deps` dependencies whose
/// compat is `compat`. The first package's last version has the tree hash
/// `last`.
struct Shape {
    packages: usize,
    versions: usize,
    deps: usize,
    compat: String,
}

impl Shape {
    fn files(&self, last: &str) -> BTreeMap<String, Vec<u8>> {
        let mut reg = format!("name = \"General\"\nuuid = \"{GENERAL_UUID}\"\n[packages]\n");
        let mut files = BTreeMap::new();
        let deps = (0..self.deps).map(|i| format!("{i:x} = \"{}\"\n", self.compat));
        let deps = format!("[\"*\"]\n{}", deps.collect::<String>());
        for i in 0..self.packages {
            reg += &format!(
                "7876af07-990d-54b4-ab0e-{i:012x} = {{ name = \"P{i}\", path = \"P{i}\" }}\n"
            );
            let versions = (0..self.versions).map(|v| {
                let tree = if i == 0 && v + 1 == self.versions {
                    last.to_owned()
                } else {
                    format!("{:040x}", v + 1)
                };
                format!("[\"1.0.{v}\"]\ngit-tree-sha1 = \"{tree}\"\n")
            });
            let versions: String = versions.collect();
            files.insert(format!("P{i}/Versions.toml"), versions.into_bytes());
            files.insert(format!("P{i}/Compat.toml"), deps.clone().into_bytes());
        }
        files.insert("Registry.toml".to_owned(), reg.into_bytes());
        files
    }
}

/// The most memory this process took over a first sync and a changed one,
/// each with its renders: at most one and a half times `max_index` (MiB).
async fn takes(max_index: usize, shape: Shape) {
    let up = FakePkgServer::start().await;
    up.serve_registry_files(shape.files(&"a".repeat(40)));
    let (reg, _scan) = julia::start(
        Backend::Sqlite,
        &format!("[proxy]\nmax_index = \"{max_index}MiB\"\n"),
    )
    .await;
    let repos = reg.state().repos.clone();
    let store = reg.state().store.clone();
    let mut most = 0;
    for (round, last) in ["a", "b"].iter().enumerate() {
        up.serve_registry_files(shape.files(&last.repeat(40)));
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let before = mib("VmRSS:");
        if round == 0 {
            julia::proxy(&reg, "p", &up.url, json!({})).await;
        }
        let org = store.org_by_name("default").await.unwrap().unwrap();
        let repo = store.repository_by_name(org.id, "p").await.unwrap();
        let repo = repo.unwrap();
        repos.sync_index(&repo).await.unwrap();
        let synced = mib("VmHWM:");
        reg.settle().await;
        let took = mib("VmHWM:");
        println!("sync {round}: {before} MiB before, {synced} at most, {took} with the root");
        most = most.max(took);
    }
    reg.stop().await;
    up.stop();
    assert!(most * 2 <= max_index * 3, "{most} MiB for {max_index}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes minutes and gigabytes"]
async fn one_long_text_in_every_version() {
    let shape = Shape {
        packages: 3,
        versions: 5_400,
        deps: 1,
        compat: "1".repeat(22_500),
    };
    takes(2048, shape).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes minutes and gigabytes"]
async fn the_same_with_a_smaller_setting() {
    let shape = Shape {
        packages: 5,
        versions: 5_400,
        deps: 1,
        compat: "1".repeat(3_700),
    };
    takes(512, shape).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes minutes and gigabytes"]
async fn many_dependencies_in_every_version() {
    let shape = Shape {
        packages: 11,
        versions: 5_400,
        deps: 130,
        compat: "23338594-aafe-5451-b93e-139f81909106".to_owned(),
    };
    takes(2048, shape).await;
}
