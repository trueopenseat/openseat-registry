//! E06 story 6.5, crit 1, with real builds: a fixture closure of ten
//! packages, five of them with compiled code, one linking to another and
//! three to system libraries (from the distribution, EPEL, and the CRB or
//! PowerTools repository on Rocky Linux), built from source on each target
//! of one architecture and listed at its canonical path.
//!
//! The engine is `REGISTRY_TEST_CONTAINER_ENGINE`'s (`common::build`): the
//! CI jobs `matrix-x86_64` and `matrix-arm64` run one test each on
//! rootless podman, on a host of that architecture (the runner refuses to
//! start elsewhere: nothing is emulated). Without it the fake engine shows
//! the plan and the listings only.

#![cfg(feature = "test-fixtures")]

mod common;

use common::build::{self, MATRIX_IMAGES, TARGET, TestEngine, matrix_image};
use common::sched::{self, hosted, publish_bytes, wait_builds};
use common::{Reg, backends};
use registry_build::target::SUPPORTED;
use registry_eco_r::fixture::{description, raw_package};
use registry_runner::Runner;
use registry_runner::config::RunnerConfig;
use registry_runner::engine::Engine;
use registry_runner::fake::FakeEngine;
use registry_runner::target::{AMD64, ARM64, Target};
use registry_store::{BuildKey, BuildState};
use registry_worker_kit::HttpLeaseClient;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Instant;

const POOL: &str = "matrix";

/// A package with R code only.
fn plain(name: &str, extra: &str) -> Vec<u8> {
    build::source_with(name, "1.0", extra, &format!("{name} <- function() TRUE\n"))
}

/// A package whose `answer()` is `src/code.cpp`'s C function, called when
/// the package loads (`R CMD INSTALL` loads what it built).
fn compiled(name: &str, extra: &str, makevars: &str, headers: &str, body: &str) -> Vec<u8> {
    // Its DESCRIPTION says UTF-8. `nchar` is taken while the package is
    // installed: 5, not 4, if the build ran in a C locale (review E1), on a
    // system-requirements layer above all.
    let desc = description(name, "1.0", &format!("NeedsCompilation: yes\n{extra}"));
    let code = format!(
        "{headers}\n#include <R.h>\n#include <Rinternals.h>\nextern \"C\" SEXP answer_() {{ {body} }}\n"
    );
    let mut files = vec![
        (
            format!("{name}/DESCRIPTION"),
            format!("{desc}Packaged: 2026-12-01 00:00:00 UTC; test\n"),
        ),
        (
            format!("{name}/NAMESPACE"),
            format!("useDynLib({name}, answer_)\nexport(answer)\n"),
        ),
        (
            format!("{name}/LICENSE"),
            "YEAR: 2026\nCOPYRIGHT HOLDER: Test\n".into(),
        ),
        (
            format!("{name}/R/answer.R"),
            "answer <- function() .Call(answer_)\ncaf\u{e9} <- nchar(\"caf\u{e9}\")\n\
             .onLoad <- function(lib, pkg) stopifnot(nchar(answer()) > 0, caf\u{e9} == 4L, \
             !any(nzchar(Sys.getenv(c(\"ftp_proxy\", \"https_proxy\", \"HTTPS_PROXY\")))))\n"
                .into(),
        ),
        (format!("{name}/src/code.cpp"), code),
    ];
    if !makevars.is_empty() {
        files.push((format!("{name}/src/Makevars"), makevars.to_owned()));
    }
    if name == "cpp" {
        files.push((
            "cpp/inst/include/cpp_twice.h".into(),
            "#pragma once\ninline int cpp_twice(int x) { return 2 * x; }\n".into(),
        ));
    }
    let entries: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_bytes()))
        .collect();
    raw_package(&entries)
}

const COMPILED: &[&str] = &["cpp", "linker", "xml", "units", "uv"];
/// The packages with a system requirement.
const SYSTEM: &[&str] = &["xml", "units", "uv"];

/// The closure, dependencies first. Nothing depends on a package of
/// [`SYSTEM`]: a build installs its dependencies from source but gets its
/// own system requirements only, so such a dependant does not build yet
/// (deferred-work `build-sysreqs-of-dependencies`).
fn closure() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "cpp",
            compiled(
                "cpp",
                "",
                "",
                "#include <string>",
                "std::string s(3, 'x'); return Rf_mkString(s.c_str());",
            ),
        ),
        (
            "linker",
            compiled(
                "linker",
                "LinkingTo: cpp\n",
                "",
                "#include <cpp_twice.h>",
                "return Rf_ScalarInteger(cpp_twice(21));",
            ),
        ),
        (
            "xml",
            compiled(
                "xml",
                "SystemRequirements: libxml2\n",
                "PKG_CPPFLAGS=`xml2-config --cflags`\nPKG_LIBS=`xml2-config --libs`\n",
                "#include <libxml/parser.h>",
                "xmlCheckVersion(LIBXML_VERSION); return Rf_mkString(LIBXML_DOTTED_VERSION);",
            ),
        ),
        // EPEL on Rocky Linux, which keeps the header in a directory.
        (
            "units",
            compiled(
                "units",
                "SystemRequirements: udunits-2\n",
                "PKG_CPPFLAGS=-I/usr/include/udunits2\nPKG_LIBS=-ludunits2\n",
                "#include <udunits2.h>",
                "return Rf_ScalarInteger((int) ut_get_status());",
            ),
        ),
        // CRB (9) or PowerTools (8) on Rocky Linux.
        (
            "uv",
            compiled(
                "uv",
                "SystemRequirements: libuv\n",
                "PKG_LIBS=-luv\n",
                "#include <uv.h>",
                "return Rf_mkString(uv_version_string());",
            ),
        ),
        ("one", plain("one", "")),
        ("two", plain("two", "Imports: one\n")),
        ("three", plain("three", "Imports: two\n")),
        ("four", plain("four", "Imports: one\n")),
        ("top", plain("top", "Imports: linker, three, four\n")),
    ]
}

/// `package`'s build key on `target`. (A decision's view finds the
/// provenance by the binary's digest, which the fake engine's binaries of
/// several targets share.)
async fn key(reg: &Reg, jobs: &[Value], target: &str, package: &str) -> Option<BuildKey> {
    let digest = sched::of(jobs, package)[0]["payload"]["source"]["digest"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
    keys.into_iter().find(|k| k.target == target)
}

/// The version of `package` in the package list recorded with a build.
fn listed_version(reg: &Reg, sysreqs: &Value, package: &str) -> Option<String> {
    let digest = sysreqs["manifest"]["digest"].as_str().unwrap();
    let hex = digest.strip_prefix("sha256:").unwrap();
    let file = common::files_under(reg.dir.path())
        .into_iter()
        .find(|f| f.ends_with(hex))
        .expect("the manifest is stored");
    std::fs::read_to_string(reg.dir.path().join(file))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{package}\t")).map(str::to_owned))
}

/// The package that carries a distribution's release, and how its version
/// starts there: two images swapped in the pins fail (review V1).
fn release_of(target: &str) -> (&'static str, &'static str) {
    match target.rsplit_once('-').unwrap().0 {
        "ubuntu-24.04" => ("base-files", "13ubuntu"),
        "ubuntu-22.04" => ("base-files", "12ubuntu"),
        "rhel-9" => ("rocky-release", "9."),
        "rhel-8" => ("rocky-release", "8."),
        t => panic!("{t}"),
    }
}

/// The system-requirements layers hold nothing of the host's proxy
/// settings (follow-up F5): the engine was started with a password in one
/// that nothing uses (`ftp_proxy`), which podman gave the package manager's
/// container. The build's own environment is checked by [`compiled`].
fn layers_hold_no_proxy_password(program: &str) {
    const PASSWORD: &str = "canary-secret";
    let set = std::env::var("ftp_proxy").is_ok_and(|v| v.contains(PASSWORD));
    let required = std::env::var("REGISTRY_TEST_REQUIRE_PODMAN").as_deref() == Ok("1");
    assert!(
        set || !required,
        "REGISTRY_TEST_REQUIRE_PODMAN=1 needs ftp_proxy=http://u:{PASSWORD}@proxy.invalid"
    );
    let ask = |args: &[&str]| {
        let o = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let layers = ask(&["images", "--quiet", registry_runner::SYSREQS_REPO]);
    let layers: Vec<&str> = layers.lines().collect();
    assert!(!layers.is_empty());
    for l in &layers {
        let said = ask(&["image", "inspect", l]);
        assert!(!said.contains(PASSWORD), "{l}: {said}");
    }
    eprintln!("matrix: {} layers hold no proxy password", layers.len());
}

/// The ELF machine of `cpp.so` in a binary of `cpp`.
fn elf_machine(binary: &[u8]) -> u16 {
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(binary));
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().ends_with("libs/cpp.so") {
            let mut head = [0u8; 20];
            e.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], b"\x7fELF");
            return u16::from_le_bytes([head[18], head[19]]);
        }
    }
    panic!("the binary of cpp holds no libs/cpp.so");
}

async fn the_closure_builds_on(platform: &str, built_for: &str, machine: u16) {
    let targets: Vec<&str> = SUPPORTED
        .iter()
        .copied()
        .filter(|t| Target::parse(t).unwrap().platform == platform)
        .collect();
    assert_eq!(targets.len(), 4);
    let engine = TestEngine::from_env();
    let e: Arc<dyn Engine> = if engine.is_real() {
        engine.engine()
    } else {
        Arc::new(FakeEngine::new().on_platform(platform))
    };
    let tables = |prefix: &str| -> String {
        targets
            .iter()
            .map(|t| {
                let pool = if prefix.is_empty() {
                    String::new()
                } else {
                    format!("pool = \"{POOL}\"\n")
                };
                format!(
                    "[[{prefix}targets]]\nname = \"{t}\"\n{pool}images = {{ \"4.5\" = \"{}\" }}\n",
                    matrix_image(t)
                )
            })
            .collect()
    };
    let packages = closure();
    assert_eq!(packages.len(), 10);
    let builds = packages.len() * targets.len();
    for b in backends() {
        let (reg, _, _) = sched::start_config(
            b,
            &format!("\n[build]\ntimeout = \"20m\"\n{}", tables("build.")),
            None,
        )
        .await;
        hosted(&reg, "internal-r").await;
        for (name, bytes) in &packages {
            publish_bytes(&reg, "internal-r", name, "1.0", bytes.clone()).await;
        }
        wait_builds(&reg, 120, |j| j.len() == builds).await;
        let r = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "worker", "name": "matrix",
                    "grants": [{ "action": "jobs:lease", "resource": format!("pool/{POOL}") }] }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let token = r.json()["token"].as_str().unwrap().to_owned();
        let work = tempfile::tempdir().unwrap();
        let cfg = RunnerConfig::parse(&format!(
            "registry = \"{}\"\nworker = \"matrix-{}\"\nwork_dir = \"{}\"\npoll_seconds = 1\n{}",
            reg.base,
            std::process::id(),
            work.path().display(),
            tables("")
        ))
        .unwrap();
        // On a host of another architecture this is where it ends.
        let runner = Runner::new(
            Arc::new(HttpLeaseClient::new(&reg.base, &token)),
            e.clone(),
            cfg,
        )
        .expect("a runner on a host of the targets' architecture");
        let says = runner.engine_info().describe();
        assert!(says.ends_with(&format!(", {platform}")), "{says}");
        let started = Instant::now();
        let (stop, h) = build::spawn(runner);
        // Ends early when a failure blocks another build (that one goes dead).
        let jobs = wait_builds(&reg, 35 * 60, |j| {
            j.iter().all(|j| j["state"] == "done") || j.iter().any(|j| j["state"] == "dead")
        })
        .await;
        // What failed, before what it left unbuilt.
        for t in &targets {
            for (p, _) in &packages {
                let failure = key(&reg, &jobs, t, p).await.and_then(|k| k.failure);
                assert!(failure.is_none(), "{p} on {t} failed: {failure:#?}");
            }
        }
        for t in &targets {
            let base = format!("/default/internal-r/bin/linux/{t}/4.5/src/contrib");
            let all = |text: &str| {
                packages
                    .iter()
                    .all(|(p, _)| text.contains(&format!("Package: {p}\n")))
            };
            let mut keys = HashMap::new();
            for (p, _) in &packages {
                let k = key(&reg, &jobs, t, p).await;
                let built = k.as_ref().is_some_and(|k| k.state == BuildState::Built);
                assert!(built, "{p} on {t} was not built: {k:#?} {jobs:#?}");
                keys.insert(*p, k.and_then(|k| k.provenance).unwrap());
            }
            let text = build::wait_text(&reg, &format!("{base}/PACKAGES"), 60, all).await;
            // The canonical path lists what was built for it: compiled code
            // names the platform, R code alone names none.
            for p in text.split("\n\n").filter(|p| !p.trim().is_empty()) {
                let name = p.lines().find_map(|l| l.strip_prefix("Package: ")).unwrap();
                let built = p.lines().find_map(|l| l.strip_prefix("Built: ")).unwrap();
                if engine.is_real() {
                    let want = if COMPILED.contains(&name) {
                        built_for
                    } else {
                        ""
                    };
                    assert_eq!(
                        built.split("; ").nth(1),
                        Some(want),
                        "{name} on {t}: {built}"
                    );
                }
            }
            let cpp = &keys["cpp"];
            assert_eq!(cpp["target"], *t);
            assert!(
                cpp["engine"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!(", {platform}")),
                "{cpp}"
            );
            assert_eq!(
                cpp["image_digest"],
                matrix_image(t).rsplit_once('@').unwrap().1
            );
            for p in SYSTEM {
                let sys = &keys[p]["sysreqs"];
                let wanted = sys["packages"].as_array().unwrap().len();
                let installed = sys["installed"].as_array().unwrap();
                assert!(wanted > 0 && installed.len() == wanted, "{p} on {t}: {sys}");
                assert!(sys["manifest"]["digest"].is_string(), "{p} on {t}: {sys}");
                if engine.is_real() {
                    // `el9` on Rocky Linux 9, and so on: the distribution's own.
                    let v = installed[0]["version"].as_str().unwrap();
                    let el = t.strip_prefix("rhel-").map(|r| format!(".el{}", &r[..1]));
                    assert!(
                        el.is_none_or(|el| v.contains(&el)) && !v.is_empty(),
                        "{p} on {t}: {v}"
                    );
                    let (carrier, starts) = release_of(t);
                    let v = listed_version(&reg, sys, carrier).unwrap_or_default();
                    assert!(v.starts_with(starts), "{p} on {t}: {carrier} {v:?}");
                }
            }
            if engine.is_real() {
                let r = reg.get(&format!("{base}/cpp_1.0.tar.gz")).await;
                assert_eq!(r.status, StatusCode::OK);
                assert_eq!(elf_machine(&r.body), machine, "{t}");
            }
            if engine.is_real() {
                eprintln!("matrix: {t}: 10 packages built by {says}");
            } else {
                eprintln!("matrix: {t}: planned and listed only, by the fake engine");
            }
        }
        if let Some(program) = engine.program() {
            layers_hold_no_proxy_password(program);
        }
        eprintln!("matrix: {builds} builds in {:?}", started.elapsed());
        let _ = stop.send(true);
        let _ = h.await;
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn crit1_the_closure_builds_on_the_x86_64_targets() {
    // EM_X86_64
    the_closure_builds_on(AMD64, "x86_64-pc-linux-gnu", 62).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crit1_the_closure_builds_on_the_arm64_targets() {
    // EM_AARCH64
    the_closure_builds_on(ARM64, "aarch64-unknown-linux-gnu", 183).await;
}

/// The image digests in `text`: each `sha256:<64 hex>`, or 64 hex digits
/// alone, in order.
fn digests(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect()
}

/// Scope 6.5 section 3: the CI jobs pull exactly the images the tests
/// name, and a digest belongs to one target.
#[test]
fn ci_pulls_the_images_the_tests_pin() {
    let ci = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml"),
    )
    .unwrap();
    // A job's text: from its name to the next line of that indentation.
    let job = |name: &str| -> String {
        ci.lines()
            .skip_while(|l| *l != format!("  {name}:"))
            .skip(1)
            .take_while(|l| !(l.starts_with("  ") && !l[2..].starts_with([' ', '#'])))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let of = |arch: &str| {
        SUPPORTED
            .iter()
            .filter(|t| t.ends_with(arch))
            .flat_map(|t| digests(matrix_image(t)))
            .collect::<Vec<_>>()
    };
    let window: Vec<String> = build::IMAGES.iter().flat_map(|(_, i)| digests(i)).collect();
    assert_eq!(
        sorted(digests(&job("runner-podman"))),
        sorted(window.clone())
    );
    assert_eq!(
        sorted(digests(&job("matrix-x86_64"))),
        sorted(of("-x86_64"))
    );
    assert_eq!(sorted(digests(&job("matrix-arm64"))), sorted(of("-arm64")));
    let mut all = window;
    all.extend(MATRIX_IMAGES.iter().flat_map(|(_, i)| digests(i)));
    let n = all.len();
    all.sort();
    all.dedup();
    assert_eq!(
        (n, all.len()),
        (11, 11),
        "one digest, one target and R minor"
    );
    assert_eq!(MATRIX_IMAGES.len() + 1, SUPPORTED.len());
    assert!(MATRIX_IMAGES.iter().all(|(t, _)| *t != TARGET));
}
