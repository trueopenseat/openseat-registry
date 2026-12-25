//! E09 story 9.1 crit 1-4: the `julia` type's protocol on SQLite and
//! (with `REGISTRY_TEST_POSTGRES_URL`) Postgres. Tarball uploads become
//! registry entries under a fixed registry UUID; the Pkg server protocol
//! (`/registries`, registry and package tarballs by tree hash, GET and
//! HEAD) resolves through membership; `julia_refresh` tokens mint access
//! tokens at `refresh_url`; nothing is served as git. Pkg itself is
//! julia_clients.rs.

#![cfg(feature = "test-fixtures")]

mod common;

use common::backends;
use common::julia::{self, CORE, UTILS, core, utils};
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::Value;
use std::sync::Arc;

fn text(r: &common::Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// Bytes, status and the headers that carry meaning: what makes two
/// answers the same answer.
fn answer(r: &common::Resp) -> (StatusCode, Vec<u8>, Option<String>, Option<String>) {
    (
        r.status,
        r.body.clone(),
        r.header("content-type").map(str::to_owned),
        r.header("x-openseat-error").map(str::to_owned),
    )
}

/// The git tree id `git write-tree` gives a package tarball's contents.
fn git_tree(tarball: &[u8]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let tgz = dir.path().join("p.tar.gz");
    std::fs::write(&tgz, tarball).unwrap();
    let tree = dir.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    let run = |args: &[&str], cwd: &std::path::Path| {
        let o = std::process::Command::new(args[0])
            .args(&args[1..])
            .current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", dir.path())
            .output()
            .unwrap_or_else(|e| panic!("{}: {e} (git and tar are needed here)", args[0]));
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    };
    run(&["tar", "-xzf", tgz.to_str().unwrap()], &tree);
    run(&["git", "init", "-q"], &tree);
    run(&["git", "add", "-A"], &tree);
    run(&["git", "write-tree"], &tree).trim().to_owned()
}

/// An upload whose paths go thousands of directories deep is a bad
/// tarball like any other, and the server goes on (hashing such a tree
/// used to end the process).
#[tokio::test(flavor = "multi_thread")]
async fn an_uploaded_tree_of_a_deep_path_is_refused() {
    use registry_eco_julia::fixture::file;
    for b in backends() {
        let (reg, _scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        let deep = file(&format!("{}f.jl", "a/".repeat(20_000)), "");
        let p = core("0.1.0").with(deep);
        let r = julia::upload(&reg, "internal-jl", &reg.token, &p).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{b:?}: {}", text(&r));
        assert!(text(&r).contains("longer than 4096 bytes"), "{}", text(&r));
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        reg.stop().await;
    }
}

/// Crit 1: an upload becomes a registry entry with the server's tree hash
/// (git's), Deps and Compat, under a registry UUID that does not change;
/// a bad project is refused, a second 0.3.0 with other bytes is 409.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_an_uploaded_tarball_becomes_a_registry_entry() {
    for b in backends() {
        let (reg, _scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        let empty = julia::wait_registry(&reg, "internal-jl", &reg.token, |_| true).await;
        assert_eq!(
            empty.files.keys().collect::<Vec<_>>(),
            ["Registry.toml"],
            "{b:?}"
        );
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let p = utils("0.3.0").with(registry_eco_julia::fixture::Member::Symlink {
            path: "docs".into(),
            target: "src".into(),
        });
        julia::publish(&reg, "internal-jl", &p).await;
        let r = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeUtils", "0.3.0")
        })
        .await;
        for f in ["Package.toml", "Versions.toml", "Deps.toml", "Compat.toml"] {
            assert!(
                r.files.contains_key(&format!("A/AcmeUtils/{f}")),
                "{f}: {:?}",
                r.files.keys()
            );
        }
        let tree = r.tree_of("AcmeUtils", "0.3.0").unwrap();
        assert_eq!(
            tree,
            git_tree(&p.tarball()),
            "the server's tree hash is git's"
        );
        let deps = &r.files["A/AcmeUtils/Deps.toml"];
        assert!(deps.contains(&format!("AcmeCore = \"{CORE}\"")), "{deps}");
        let compat = &r.files["A/AcmeUtils/Compat.toml"];
        assert!(compat.contains("AcmeCore = \"0.1.0 - 0.1\""), "{compat}");
        assert!(compat.contains("julia = \"1.6.0 - 1\""), "{compat}");
        let registry_toml: toml::Table = r.files["Registry.toml"].parse().unwrap();
        assert_eq!(registry_toml["uuid"].as_str(), Some(r.uuid.as_str()));
        assert_eq!(
            registry_toml["packages"][UTILS]["path"].as_str(),
            Some("A/AcmeUtils")
        );
        assert_eq!(
            empty.uuid, r.uuid,
            "{b:?}: one registry UUID for the repository"
        );
        assert_ne!(empty.hash, r.hash);

        // A missing or malformed Project.toml, a mismatched version.
        let none = registry_eco_julia::fixture::tgz(&[registry_eco_julia::fixture::file(
            "src/AcmeUtils.jl",
            "module AcmeUtils end\n",
        )]);
        let bad = registry_eco_julia::fixture::tgz(&[registry_eco_julia::fixture::file(
            "Project.toml",
            "name = \"AcmeUtils\"\nuuid = 3\n",
        )]);
        use registry_eco_julia::fixture::{Member, file};
        // Code review 9.1: a dependency named `julia` (F144), names that
        // differ only by case (F143), a hard link whose owner execute bit
        // is not its target's (F128).
        let julia_dep = utils("0.3.2").dep("julia", CORE, None).tarball();
        let twins = utils("0.3.2")
            .with(file("src/a.jl", "1"))
            .with(file("src/A.jl", "2"))
            .tarball();
        let gains_exec = utils("0.3.2")
            .with(Member::HardLink {
                path: "copy.toml".into(),
                target: "Project.toml".into(),
                mode: 0o755,
            })
            .tarball();
        for (bytes, code) in [
            (none, "julia.no_project"),
            (bad, "julia.bad_project"),
            (utils("0.3.1").tarball(), "julia.metadata_mismatch"),
            (julia_dep, "julia.bad_project"),
            (twins, "julia.bad_tarball"),
            (gains_exec, "julia.bad_tarball"),
        ] {
            let r =
                julia::upload_bytes(&reg, "internal-jl", &reg.token, &utils("0.3.2"), bytes).await;
            assert_eq!(
                r.status,
                StatusCode::BAD_REQUEST,
                "{b:?} {code}: {}",
                text(&r)
            );
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
            assert!(text(&r).contains("artifact.invalid: "), "{}", text(&r));
        }
        // Code review 9.1 F126: a pre-release version (Pkg cannot read it
        // as a Deps.toml or Compat.toml key) is refused at upload.
        for v in ["1.0.0-rc.1", "0.4.0-DEV"] {
            let r = julia::upload(&reg, "internal-jl", &reg.token, &utils(v)).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{b:?} {v}: {}", text(&r));
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert!(text(&r).contains("pre-release"), "{}", text(&r));
        }
        // The same version with other bytes.
        let other = utils("0.3.0").payload(" again");
        let r = julia::upload(&reg, "internal-jl", &reg.token, &other).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{b:?}: {}", text(&r));
        assert_eq!(
            r.header("x-openseat-error"),
            Some("artifact.version_exists")
        );
        // The same bytes again are the same upload.
        let r = julia::upload(&reg, "internal-jl", &reg.token, &p).await;
        assert!(r.status.is_success(), "{b:?}: {}", text(&r));
    }
}

/// Crit 2: `/registries`, the registry tarball and the package tarball by
/// GET and HEAD; a tree hash the repository does not hold (another
/// repository's, a wrong UUID, none at all) answers as an unknown path;
/// a quarantined version is refused and leaves the registry.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_the_pkg_server_protocol_resolves_through_membership() {
    for b in backends() {
        let (reg, _scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::repo(&reg, "other-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let p = utils("0.3.0");
        let id = julia::publish(&reg, "internal-jl", &p).await;
        // The same version as this repository's, other bytes (code review
        // 9.1 F135): a lookup that lost its repository would serve this
        // repository's 0.1.0 under the other's hash.
        let elsewhere = core("0.1.0").payload(" elsewhere");
        julia::publish(&reg, "other-jl", &elsewhere).await;
        let r = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeUtils", "0.3.0")
        })
        .await;
        let tree = r.tree_of("AcmeUtils", "0.3.0").unwrap();
        let base = "/default/internal-jl";
        let regs = reg.get(&format!("{base}/registries")).await;
        assert_eq!(regs.status, StatusCode::OK);
        assert_eq!(text(&regs), format!("/registry/{}/{}\n", r.uuid, r.hash));
        let pkg_path = format!("{base}/package/{UTILS}/{tree}");
        let got = reg.get(&pkg_path).await;
        assert_eq!(
            got.status,
            StatusCode::OK,
            "{b:?}: {} {:?}",
            text(&got),
            got.header("x-openseat-error")
        );
        assert_eq!(got.body, p.tarball(), "the uploaded bytes");
        for path in [
            format!("{base}/registries"),
            format!("{base}/registry/{}/{}", r.uuid, r.hash),
            pkg_path.clone(),
        ] {
            let full = reg.get(&path).await;
            let head = reg.send(reg.http.head(format!("{}{path}", reg.base))).await;
            assert_eq!(head.status, StatusCode::OK, "HEAD {path}");
            assert!(head.body.is_empty());
            assert_eq!(
                head.header("content-length")
                    .and_then(|l| l.parse::<usize>().ok()),
                Some(full.body.len()),
                "HEAD {path}"
            );
        }
        // What this repository does not hold answers as an unknown path.
        let unknown = answer(&reg.get(&format!("{base}/no/such/path")).await);
        assert_eq!(unknown.0, StatusCode::NOT_FOUND);
        let other = julia::wait_registry(&reg, "other-jl", &reg.token, |r| {
            r.lists("AcmeCore", "0.1.0")
        })
        .await;
        let their_tree = other.tree_of("AcmeCore", "0.1.0").unwrap();
        assert_ne!(Some(&their_tree), r.tree_of("AcmeCore", "0.1.0").as_ref());
        let zero = "0".repeat(40);
        for path in [
            format!("{base}/package/{CORE}/{their_tree}"),
            format!("{base}/package/{CORE}/{tree}"),
            format!("{base}/package/{UTILS}/{zero}"),
            format!("{base}/registry/{}/{zero}", r.uuid),
            format!("{base}/registry/{}/{}", other.uuid, other.hash),
        ] {
            assert_eq!(answer(&reg.get(&path).await), unknown, "{b:?} {path}");
        }
        // Quarantined: refused at the package path, gone from the registry.
        // The file is still the repository's: its path answers as the gate
        // does, before and after the render that dropped it.
        let q = reg.transition(&id, "quarantine").await;
        assert!(q.status.is_success(), "{}", q.json());
        let refused_now = reg.get(&pkg_path).await;
        julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            !r.lists("AcmeUtils", "0.3.0")
        })
        .await;
        let refused = reg.get(&pkg_path).await;
        for r in [&refused_now, &refused] {
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?}: {}", text(r));
            assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
        }
    }
}

/// A registry tarball a later render replaced is still served for ten
/// minutes after it was replaced (a client that just read `registries`
/// fetches it), then answers as an unknown path.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_a_replaced_registry_tarball_is_served_for_a_while() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::default());
        let (reg, _scan) = julia::start_clocked(b, "", clock.clone()).await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let first = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeCore", "0.1.0")
        })
        .await;
        let first_path = format!(
            "/default/internal-jl/registry/{}/{}",
            first.uuid, first.hash
        );
        julia::publish(&reg, "internal-jl", &core("0.2.0")).await;
        let second = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeCore", "0.2.0")
        })
        .await;
        assert_ne!(first.hash, second.hash);
        let old = reg.get(&first_path).await;
        assert_eq!(old.status, StatusCode::OK, "{b:?}: replaced moments ago");
        assert_eq!(old.body, first.tarball);
        clock.set(registry_types::time::now_ms() + 11 * 60 * 1000);
        julia::publish(&reg, "internal-jl", &core("0.3.0")).await;
        let unknown = answer(&reg.get("/default/internal-jl/no/such").await);
        for _ in 0..400 {
            if answer(&reg.get(&first_path).await) == unknown {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            answer(&reg.get(&first_path).await),
            unknown,
            "{b:?}: gone after the grace"
        );
        let second_path = format!(
            "/default/internal-jl/registry/{}/{}",
            second.uuid, second.hash
        );
        assert_eq!(
            reg.get(&second_path).await.status,
            StatusCode::OK,
            "{b:?}: just replaced"
        );
    }
}

/// Crit 3 (server side; Pkg in julia_clients.rs): a `julia_refresh`
/// token comes with its `auth.toml`; `refresh_url` mints a short-lived
/// access token that reads the private repository; the refresh token
/// itself reads nothing; an expired access token, a revoked refresh token
/// and everything it minted get the uniform 401; each issue and revoke is
/// an event; an unauthenticated private path is the same 401 bytes.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_refresh_tokens_mint_access_tokens() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::default());
        let (reg, _scan) = julia::start_clocked(b, "", clock.clone()).await;
        julia::repo(&reg, "internal-jl", "private").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let base = "/default/internal-jl";
        let seq = reg.last_seq().await;
        let (user, created) = julia::refresh_token(&reg, "ada", "internal-jl").await;
        let refresh = created["token"].as_str().unwrap().to_owned();
        let auth = julia::auth_toml(created["auth_toml"].as_str().unwrap());
        assert_eq!(auth["refresh_token"].as_str(), Some(refresh.as_str()));
        assert_eq!(
            auth["refresh_url"].as_str(),
            Some(format!("{}/oauth/julia/refresh", reg.base).as_str())
        );
        assert_eq!(
            auth["expires_at"].as_integer(),
            Some(0),
            "Pkg refreshes first"
        );
        // Write grants are refused for this kind.
        let w = reg
            .post(
                "/api/v1/tokens",
                serde_json::json!({ "kind": "julia_refresh", "name": "w", "owner": user,
                    "grants": [{ "action": "stage", "resource": "default/internal-jl" }] }),
            )
            .await;
        assert_eq!(w.status, StatusCode::BAD_REQUEST, "{}", w.json());

        // The uniform 401: no credential, the refresh token as a reader,
        // a garbage token; on every kind of path.
        let uniform = answer(&reg.get(&format!("{base}/registries")).await);
        assert_eq!(uniform.0, StatusCode::UNAUTHORIZED);
        assert_eq!(uniform.3.as_deref(), Some("auth.unauthorized"));
        // Story 9.2 names a type's code in the status line (what Pkg
        // prints); the uniform 401 is the host's, before any type, and
        // keeps its canonical status line (code review 9.2 F360).
        for path in [
            format!("{base}/registries"),
            "/default/nope/registries".to_owned(),
        ] {
            assert_eq!(
                julia::status_line_as(&reg, &path, None).await,
                "HTTP/1.1 401 Unauthorized",
                "{b:?} {path}"
            );
        }
        for path in [
            format!("{base}/registries"),
            format!("{base}/registry/{}/{}", "0".repeat(8), "1".repeat(40)),
            format!("{base}/package/{CORE}/{}", "2".repeat(40)),
            format!("{base}/no/such"),
            "/default/nope/registries".to_owned(),
        ] {
            assert_eq!(
                answer(&reg.get(&path).await),
                uniform,
                "{b:?} anonymous {path}"
            );
            assert_eq!(
                answer(&julia::get(&reg, &path, &refresh).await),
                uniform,
                "{b:?} refresh {path}"
            );
        }

        let r = julia::refresh(&reg, &refresh).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}: {}", text(&r));
        assert_eq!(r.header("cache-control"), Some("no-store"));
        let minted = julia::auth_toml(&text(&r));
        let access = minted["access_token"].as_str().unwrap().to_owned();
        assert_eq!(minted["refresh_token"].as_str(), Some(refresh.as_str()));
        assert_eq!(minted["expires_in"].as_integer(), Some(3600));
        let now_s = registry_types::time::now_ms() / 1000;
        let exp = minted["expires_at"].as_integer().unwrap();
        assert!((exp - now_s - 3600).abs() < 30, "{exp} {now_s}");
        let reads = julia::registry(&reg, "internal-jl", &access)
            .await
            .expect("the access token reads");
        assert!(reads.lists("AcmeCore", "0.1.0"));

        // An hour later the access token is refused; the refresh token
        // mints another.
        clock.set(registry_types::time::now_ms() + 61 * 60 * 1000);
        assert_eq!(
            answer(&julia::get(&reg, &format!("{base}/registries"), &access).await),
            uniform
        );
        let again = julia::refresh(&reg, &refresh).await;
        assert_eq!(again.status, StatusCode::OK, "{}", text(&again));
        let access2 = julia::auth_toml(&text(&again))["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            julia::registry(&reg, "internal-jl", &access2)
                .await
                .is_some()
        );

        // Revoked through the API: the refresh token and what it minted.
        let rid = created["id"].as_str().unwrap();
        let rv = reg
            .send(
                reg.http
                    .delete(format!("{}/api/v1/tokens/{rid}", reg.base))
                    .bearer_auth(&reg.token),
            )
            .await;
        assert_eq!(rv.status, StatusCode::NO_CONTENT, "{}", text(&rv));
        let refused = julia::refresh(&reg, &refresh).await;
        assert_eq!(answer(&refused), uniform, "{b:?}: a revoked refresh token");
        assert_eq!(
            answer(&julia::get(&reg, &format!("{base}/registries"), &access2).await),
            uniform
        );
        // Another kind of token at refresh_url.
        assert_eq!(answer(&julia::refresh(&reg, &reg.token).await), uniform);

        // Every issue and the revoke are events.
        let events: Vec<Value> = reg.events(seq).await;
        let of = |t: &str, k: &str| {
            events
                .iter()
                .filter(|e| e["type"] == t && e["payload"]["kind"] == k)
                .count()
        };
        assert_eq!(of("token.issued", "julia_refresh"), 1, "{events:?}");
        assert_eq!(of("token.issued", "julia_access"), 2);
        assert_eq!(of("token.revoked", "julia_refresh"), 1);

        // `/oauth/revoke` takes a live refresh token too.
        let (_, second) = julia::refresh_token(&reg, "bob", "internal-jl").await;
        let t2 = second["token"].as_str().unwrap();
        let rv = reg
            .send(
                reg.http
                    .post(format!("{}/oauth/revoke", reg.base))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(format!("token={t2}")),
            )
            .await;
        assert_eq!(rv.status, StatusCode::OK);
        assert_eq!(
            answer(&julia::refresh(&reg, t2).await),
            uniform,
            "{b:?}: revoked by /oauth/revoke"
        );
        // That revoke is an event too, by the token's owner (code review
        // 9.1 F136).
        let bob = second["owner"]["id"].as_str().unwrap();
        let revoked: Vec<Value> = reg
            .events(seq)
            .await
            .into_iter()
            .filter(|e| e["type"] == "token.revoked" && e["payload"]["kind"] == "julia_refresh")
            .collect();
        assert_eq!(revoked.len(), 2, "{revoked:?}");
        assert_eq!(revoked[1]["payload"]["via"], "oauth_revoke");
        assert_eq!(revoked[1]["subject"]["id"], second["id"], "{revoked:?}");
        assert_eq!(revoked[1]["principal"]["id"], bob, "{revoked:?}");
    }
}

/// A `julia_access` token from `refresh_url`.
async fn mint(reg: &common::Reg, refresh: &str) -> String {
    let r = julia::refresh(reg, refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
    julia::auth_toml(&text(&r))["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Code review 9.1 F127, F137: an access token reads what its grants
/// allow and nothing else. It is not its owner at the identity API: it
/// cannot mint a token (which would outlive its refresh token), list its
/// owner's tokens or revoke one, and it writes nothing. Revoking the
/// refresh token revokes the access tokens it minted, as listed.
#[tokio::test(flavor = "multi_thread")]
async fn review_access_tokens_only_read() {
    for b in backends() {
        let (reg, _scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "private").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let (user, created) = julia::refresh_token(&reg, "ada", "internal-jl").await;
        let refresh = created["token"].as_str().unwrap().to_owned();
        let rid = created["id"].as_str().unwrap().to_owned();
        let access = mint(&reg, &refresh).await;
        assert!(
            julia::registry(&reg, "internal-jl", &access)
                .await
                .is_some()
        );
        let with = |rb: reqwest::RequestBuilder| rb.bearer_auth(&access);
        let api = |p: &str| format!("{}/api/v1/{p}", reg.base);
        let read = serde_json::json!([{ "action": "read", "resource": "default/internal-jl" }]);
        for kind in ["personal", "julia_refresh"] {
            for owner in [Some(user.as_str()), None] {
                let mut body = serde_json::json!({ "kind": kind, "name": "more", "grants": read });
                if let Some(o) = owner {
                    body["owner"] = serde_json::json!(o);
                }
                let r = reg
                    .send(with(reg.http.post(api("tokens")).json(&body)))
                    .await;
                assert_eq!(
                    r.status,
                    StatusCode::FORBIDDEN,
                    "{b:?} {kind} {owner:?}: {}",
                    text(&r)
                );
            }
        }
        for path in [
            "tokens".to_owned(),
            format!("tokens?owner={user}"),
            format!("tokens/{rid}"),
        ] {
            let r = reg.send(with(reg.http.get(api(&path)))).await;
            assert_eq!(
                r.status,
                StatusCode::FORBIDDEN,
                "{b:?} GET {path}: {}",
                text(&r)
            );
        }
        let r = reg
            .send(with(reg.http.delete(api(&format!("tokens/{rid}")))))
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?}: {}", text(&r));
        assert!(
            julia::refresh(&reg, &refresh).await.status.is_success(),
            "{b:?}: the refresh token is not revoked"
        );
        // Code review 9.1 F153: owner kind `token` comes only from
        // refresh_url; createToken takes neither the kind nor a token owner.
        for body in [
            serde_json::json!({ "kind": "julia_access", "name": "x", "owner": user, "grants": read }),
            serde_json::json!({ "kind": "personal", "name": "x", "owner": rid, "grants": read }),
            serde_json::json!({ "kind": "personal", "name": "x", "owner_kind": "token",
                "owner": rid, "grants": read }),
        ] {
            let r = reg.post("/api/v1/tokens", body.clone()).await;
            assert!(
                r.status == StatusCode::BAD_REQUEST || r.status == StatusCode::NOT_FOUND,
                "{b:?} {body}: {} {}",
                r.status,
                text(&r)
            );
        }
        // No write, even where the owner could (a publisher's token).
        let w = julia::upload(&reg, "internal-jl", &access, &core("0.2.0")).await;
        assert!(
            w.status == StatusCode::FORBIDDEN || w.status == StatusCode::UNAUTHORIZED,
            "{b:?}: {} {}",
            w.status,
            text(&w)
        );

        // Revoking the refresh token revokes what it minted, as listed.
        let access2 = mint(&reg, &refresh).await;
        let listed = |state: &'static str| {
            let reg = &reg;
            async move {
                reg.admin_get(&format!("/api/v1/tokens?kind=julia_access&state={state}"))
                    .await
                    .json()["items"]
                    .as_array()
                    .unwrap()
                    .len()
            }
        };
        // Three: `access`, the refresh above, `access2`.
        assert_eq!(listed("active").await, 3, "{b:?}");
        // Code review 9.1 F152: the owner lists them with a personal
        // token; another user sees none of them.
        let personal = |owner: String| {
            let reg = &reg;
            async move {
                let t = reg
                    .post(
                        "/api/v1/tokens",
                        serde_json::json!({ "kind": "personal", "name": "me", "owner": owner,
                            "grants": [{ "action": "read", "resource": "default/internal-jl" }] }),
                    )
                    .await;
                assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
                t.json()["token"].as_str().unwrap().to_owned()
            }
        };
        let own = |token: String| {
            let reg = &reg;
            async move {
                let r = reg
                    .send(
                        reg.http
                            .get(format!("{}/api/v1/tokens?kind=julia_access", reg.base))
                            .bearer_auth(token),
                    )
                    .await;
                assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
                r.json()["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["owner"]["id"].as_str().unwrap_or_default().to_owned())
                    .collect::<Vec<_>>()
            }
        };
        let ada_lists = own(personal(user.clone()).await).await;
        assert_eq!(ada_lists, vec![rid.clone(); 3], "{b:?}");
        let (bob, bob_refresh) = julia::refresh_token(&reg, "bob", "internal-jl").await;
        mint(&reg, bob_refresh["token"].as_str().unwrap()).await;
        let bob_lists = own(personal(bob).await).await;
        assert_eq!(
            bob_lists,
            vec![bob_refresh["id"].as_str().unwrap().to_owned()],
            "{b:?}"
        );
        let rv = reg
            .send(
                reg.http
                    .delete(api(&format!("tokens/{rid}")))
                    .bearer_auth(&reg.token),
            )
            .await;
        assert_eq!(rv.status, StatusCode::NO_CONTENT, "{}", text(&rv));
        // Only bob's, minted from his own refresh token, is still active.
        assert_eq!(
            listed("active").await,
            1,
            "{b:?}: none of ada's listed active"
        );
        assert_eq!(listed("revoked").await, 3, "{b:?}");
        for a in [&access, &access2] {
            assert!(julia::registry(&reg, "internal-jl", a).await.is_none());
        }
    }
}

/// Code review 9.1 F134: an access token reads with its owner's current
/// rights and lives no longer than its refresh token. A disabled owner's
/// tokens and one whose reader role was removed read nothing; a refresh
/// token that expires in 30 minutes mints access tokens that do too.
#[tokio::test(flavor = "multi_thread")]
async fn review_access_tokens_follow_their_owner_and_refresh_token() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::default());
        let (reg, _scan) = julia::start_clocked(b, "", clock.clone()).await;
        julia::repo(&reg, "internal-jl", "private").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let uniform = answer(&reg.get("/default/internal-jl/registries").await);

        // Disabled owner: the access token and the refresh token are the
        // uniform 401.
        let (ada, created) = julia::refresh_token(&reg, "ada", "internal-jl").await;
        let refresh = created["token"].as_str().unwrap().to_owned();
        let access = mint(&reg, &refresh).await;
        assert!(
            julia::registry(&reg, "internal-jl", &access)
                .await
                .is_some()
        );
        let mut db = common::writable_db(&reg).await;
        sqlx::query("UPDATE users SET state = 'disabled' WHERE id = $1")
            .bind(ada.clone())
            .execute(&mut db)
            .await
            .unwrap();
        assert_eq!(
            answer(&julia::get(&reg, "/default/internal-jl/registries", &access).await),
            uniform,
            "{b:?}: a disabled owner's access token"
        );
        assert_eq!(answer(&julia::refresh(&reg, &refresh).await), uniform);

        // Reader role removed: grants still say read, the owner may not.
        let (bob, created) = julia::refresh_token(&reg, "bob", "internal-jl").await;
        let refresh = created["token"].as_str().unwrap().to_owned();
        let access = mint(&reg, &refresh).await;
        assert!(
            julia::registry(&reg, "internal-jl", &access)
                .await
                .is_some()
        );
        let roles = reg.admin_get(&format!("/api/v1/users/{bob}/roles")).await;
        let binding = roles.json()["items"][0]["id"].as_str().unwrap().to_owned();
        let rm = reg
            .send(
                reg.http
                    .delete(format!("{}/api/v1/users/{bob}/roles/{binding}", reg.base))
                    .bearer_auth(&reg.token),
            )
            .await;
        assert!(rm.status.is_success(), "{}", text(&rm));
        assert!(
            julia::registry(&reg, "internal-jl", &access)
                .await
                .is_none(),
            "{b:?}: the owner no longer reads"
        );

        // A refresh token that expires in 30 minutes.
        let u = reg
            .post("/api/v1/users", serde_json::json!({ "login": "cy" }))
            .await;
        let cy = u.json()["id"].as_str().unwrap().to_owned();
        let g = reg
            .post(
                &format!("/api/v1/users/{cy}/roles"),
                serde_json::json!({ "role": "reader", "resource": "default/internal-jl" }),
            )
            .await;
        assert!(g.status.is_success(), "{}", g.json());
        let t = reg
            .post(
                "/api/v1/tokens",
                serde_json::json!({ "kind": "julia_refresh", "name": "short", "owner": cy,
                    "expires_in": "30m",
                    "grants": [{ "action": "read", "resource": "default/internal-jl" }] }),
            )
            .await;
        assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
        let refresh = t.json()["token"].as_str().unwrap().to_owned();
        let r = julia::refresh(&reg, &refresh).await;
        let minted = julia::auth_toml(&text(&r));
        let left = minted["expires_in"].as_integer().unwrap();
        assert!((1700..=1800).contains(&left), "{b:?}: {left}");
        let access = minted["access_token"].as_str().unwrap().to_owned();
        assert!(
            julia::registry(&reg, "internal-jl", &access)
                .await
                .is_some()
        );
        clock.set(registry_types::time::now_ms() + 31 * 60 * 1000);
        assert_eq!(
            answer(&julia::get(&reg, "/default/internal-jl/registries", &access).await),
            uniform,
            "{b:?}: past the refresh token's expiry"
        );
    }
}

/// Code review 9.1 F152: `auth.tokens.julia_refresh_max_ttl` bounds a
/// `julia_refresh` token (refused past it, given it by default) and leaves
/// personal tokens to `personal_max_ttl`.
#[tokio::test(flavor = "multi_thread")]
async fn review_the_julia_refresh_maximum() {
    for b in backends() {
        let (reg, _scan) =
            julia::start(b, "[auth.tokens]\njulia_refresh_max_ttl = \"30m\"\n").await;
        julia::repo(&reg, "internal-jl", "private").await;
        let (user, created) = julia::refresh_token(&reg, "ada", "internal-jl").await;
        // RFC 3339 UTC texts of one format order as their times.
        let exp = created["expires_at"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let now = registry_types::time::now_ms();
        let (lo, hi) = (
            registry_types::time::rfc3339(now + 25 * 60_000),
            registry_types::time::rfc3339(now + 30 * 60_000),
        );
        assert!(lo <= exp && exp <= hi, "{b:?}: {exp} not in {lo}..{hi}");
        let make = |kind: &str, expires_in: Option<&str>| {
            let mut body = serde_json::json!({ "kind": kind, "name": "t", "owner": user,
                "grants": [{ "action": "read", "resource": "default/internal-jl" }] });
            if let Some(e) = expires_in {
                body["expires_in"] = serde_json::json!(e);
            }
            body
        };
        let r = reg
            .post("/api/v1/tokens", make("julia_refresh", Some("1h")))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert!(
            r.json().to_string().contains("julia_refresh_max_ttl"),
            "{}",
            r.json()
        );
        let r = reg.post("/api/v1/tokens", make("personal", None)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(
            r.json()["expires_at"],
            Value::Null,
            "{b:?}: personal unbounded"
        );
        let r = reg
            .post("/api/v1/tokens", make("personal", Some("1h")))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    }
}

/// Runs the stub scanner with `verdict` for every tarball.
fn scanner_with(reg: &common::Reg, verdict: &str) -> tokio::sync::watch::Sender<bool> {
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "julia-test").scripted(
        registry_testkit::Script {
            verdict: Some(verdict.to_owned()),
            ..Default::default()
        },
    );
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

/// Code review 9.1 F150: a package keeps the UUID its claimed files carry
/// (quarantined and held files count) and one UUID names one package; a
/// conflicting upload is `400 artifact.invalid` (`julia.uuid_conflict`)
/// and stages nothing. A name whose only file was rejected is free.
#[tokio::test(flavor = "multi_thread")]
async fn review_a_package_keeps_one_uuid() {
    const OTHER: &str = "22222222-2222-4222-8222-222222222222";
    const FRESH: &str = "33333333-3333-4333-8333-333333333333";
    use registry_eco_julia::fixture::Pkg;
    for b in backends() {
        let (reg, scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        let first = julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let refused = |r: &common::Resp, why: &str| {
            assert_eq!(
                r.status,
                StatusCode::BAD_REQUEST,
                "{b:?} {why}: {}",
                text(r)
            );
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert!(text(r).contains("UUID"), "{why}: {}", text(r));
        };
        let staged = |package: &'static str| {
            let reg = &reg;
            async move { reg.files("internal-jl", package).await.len() }
        };
        // Another UUID for the name.
        let r = julia::upload(
            &reg,
            "internal-jl",
            &reg.token,
            &Pkg::new("AcmeCore", OTHER, "0.2.0"),
        )
        .await;
        refused(&r, "mismatched version");
        // The UUID under another name, while its file is held (scanning).
        scan.send(true).unwrap();
        // Past the stopped adapter's last 1 s lease poll: nothing it asked
        // for can be handed to it any more.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let held = julia::upload(&reg, "internal-jl", &reg.token, &utils("0.3.0")).await;
        assert_eq!(held.status, StatusCode::CREATED, "{}", text(&held));
        let r = julia::upload(
            &reg,
            "internal-jl",
            &reg.token,
            &Pkg::new("Other", UTILS, "0.1.0"),
        )
        .await;
        refused(&r, "a held file's UUID");
        assert_eq!(
            staged("Other").await,
            0,
            "{b:?}: nothing staged for a refusal"
        );
        assert_eq!(
            staged("AcmeCore").await,
            1,
            "{b:?}: nor for the mismatched version"
        );
        let _scan = julia::scanner_for(&reg);
        reg.wait_state(held.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        // Quarantining the first version changes nothing about identity.
        let q = reg.transition(&first, "quarantine").await;
        assert!(q.status.is_success(), "{}", q.json());
        let r = julia::upload(
            &reg,
            "internal-jl",
            &reg.token,
            &Pkg::new("AcmeCore", OTHER, "0.3.0"),
        )
        .await;
        refused(&r, "a quarantined file's UUID");
        julia::publish(&reg, "internal-jl", &core("0.2.0")).await;
        let reg_now = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeCore", "0.2.0") && !r.lists("AcmeCore", "0.1.0")
        })
        .await;
        let registry_toml: toml::Table = reg_now.files["Registry.toml"].parse().unwrap();
        assert_eq!(
            registry_toml["packages"][CORE]["name"].as_str(),
            Some("AcmeCore")
        );
        // Code review 9.1 F151: a standard library's UUID or name.
        for (pkg, why) in [
            (Pkg::new("Dates", FRESH, "9.0.0"), "a stdlib's name"),
            (
                Pkg::new("MyDates", "ade2ca70-3891-5945-98fb-dc099432e06a", "9.0.0"),
                "a stdlib's UUID",
            ),
        ] {
            let r = julia::upload(&reg, "internal-jl", &reg.token, &pkg).await;
            assert_eq!(
                r.status,
                StatusCode::BAD_REQUEST,
                "{b:?} {why}: {}",
                text(&r)
            );
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert!(text(&r).contains("standard library"), "{why}: {}", text(&r));
        }
        // A name whose only file was rejected holds no UUID.
        _scan.send(true).unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let deny = scanner_with(&reg, "findings");
        let r = julia::upload(
            &reg,
            "internal-jl",
            &reg.token,
            &Pkg::new("Fresh", FRESH, "0.1.0"),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", text(&r));
        let fresh = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&fresh, "awaiting_review").await;
        let rr = reg.transition(&fresh, "review_reject").await;
        assert!(rr.status.is_success(), "{}", text(&rr));
        reg.wait_state(&fresh, "rejected").await;
        deny.send(true).unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let _scan = julia::scanner_for(&reg);
        julia::publish(&reg, "internal-jl", &Pkg::new("Fresh", OTHER, "0.2.0")).await;
    }
}

/// Crit 4: no git protocol is served at any of the repository's URLs.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_nothing_is_hosted_as_git() {
    for b in backends() {
        let (reg, _scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let base = "/default/internal-jl";
        for path in [
            format!("{base}/info/refs?service=git-upload-pack"),
            format!("{base}.git/info/refs?service=git-upload-pack"),
            format!("{base}/registries/info/refs?service=git-upload-pack"),
            format!("{base}/HEAD"),
        ] {
            // 404 in the repository; a path naming no repository (`.git`)
            // is the uniform 401 of a repository that does not exist.
            let r = reg.get(&path).await;
            assert!(
                matches!(r.status, StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED),
                "{b:?} {path}: {}",
                r.status
            );
            assert!(!r.header("content-type").unwrap_or_default().contains("git"));
        }
        let post = reg
            .send(
                reg.http
                    .post(format!("{}{base}/git-upload-pack", reg.base))
                    .body(""),
            )
            .await;
        assert!(post.status.is_client_error(), "{}", post.status);
        let dir = tempfile::tempdir().unwrap();
        for url in [
            format!("{}{base}", reg.base),
            format!("{}{base}.git", reg.base),
            format!("{}{base}/registries", reg.base),
        ] {
            let o = std::process::Command::new("git")
                .args(["clone", "-q", &url, "clone"])
                .current_dir(dir.path())
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("HOME", dir.path())
                .output()
                .expect("git is needed here");
            assert!(!o.status.success(), "{b:?}: git clone {url} worked");
            assert!(!dir.path().join("clone").join(".git").join("HEAD").exists());
        }
    }
}

/// Story 9.2 (code review 9.1 F152): the scheduler deletes the rows of
/// access tokens expired longer than `auth.tokens.expired_retention`
/// (30 days by default); younger ones stay, and so do the events of
/// every token issued.
#[tokio::test(flavor = "multi_thread")]
async fn review_expired_access_tokens_are_swept_after_their_retention() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::default());
        let (reg, _scan) = julia::start_clocked(b, "", clock.clone()).await;
        julia::repo(&reg, "internal-jl", "private").await;
        let seq = reg.last_seq().await;
        let (_, created) = julia::refresh_token(&reg, "ada", "internal-jl").await;
        let refresh = created["token"].as_str().unwrap().to_owned();
        mint(&reg, &refresh).await;
        let ids = |v: Value| -> Vec<String> {
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["id"].as_str().unwrap().to_owned())
                .collect()
        };
        let old = ids(reg
            .admin_get("/api/v1/tokens?kind=julia_access")
            .await
            .json());
        assert_eq!(old.len(), 1, "{b:?}");
        // 29 days on, a second one (code review 9.2 F359); then 30 days
        // and 2 hours on: the first expired 30 days and an hour ago, the
        // second a day and an hour ago (expired, within its retention).
        let start = registry_types::time::now_ms();
        clock.set(start + 29 * 86_400_000);
        mint(&reg, &refresh).await;
        let later = start + 30 * 86_400_000 + 2 * 3_600_000;
        clock.set(later);
        let state = reg.state();
        let mut left = Vec::new();
        for _ in 0..400 {
            // The scheduler's own sweep, run now (it runs about once a
            // minute); a moment after the jump it holds its lease again.
            let _ = registry_server::scheduler::housekeeping(&state, true).await;
            left = ids(reg
                .admin_get("/api/v1/tokens?kind=julia_access")
                .await
                .json());
            if !left.contains(&old[0]) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(left.len(), 1, "{b:?}: {left:?}");
        assert_ne!(left[0], old[0]);
        let kept = reg
            .admin_get("/api/v1/tokens?kind=julia_access")
            .await
            .json()["items"][0]["expires_at"]
            .as_str()
            .unwrap()
            .to_owned();
        // RFC 3339 in one format: ordered as text.
        assert!(
            kept < registry_types::time::rfc3339(later - 86_400_000),
            "{b:?}: the token kept ({kept}) expired over a day before the sweep"
        );
        let issued: Vec<Value> = reg
            .events(seq)
            .await
            .into_iter()
            .filter(|e| e["type"] == "token.issued" && e["payload"]["kind"] == "julia_access")
            .collect();
        assert_eq!(issued.len(), 2, "{b:?}: events stay");
        assert!(issued.iter().any(|e| e["subject"]["id"] == old[0].as_str()));
    }
}
