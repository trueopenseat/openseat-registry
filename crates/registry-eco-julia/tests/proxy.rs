//! Story 9.2: the `julia` type behind a proxy (a Pkg server's registry as
//! the index, per-version data as Pkg reads it, artifacts, the fetch
//! check) and in a virtual (each member's registry, a later one shadowed
//! by an earlier one's names and UUIDs).

use registry_eco_julia::fixture::*;
use registry_eco_julia::{JuliaType, render, upstream::PkgServer};
use registry_repo::types::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const EX: &str = "7876af07-990d-54b4-ab0e-111111111111";
const DEP: &str = "7876af07-990d-54b4-ab0e-222222222222";

fn ctx(base: &str, id: &str) -> RenderCtx {
    RenderCtx {
        base_path: base.into(),
        public_url: "http://registry.test".into(),
        repo_id: id.into(),
        params: Default::default(),
        upstream_index: None,
    }
}

/// A proxy's context once its first sync recorded General's identity
/// (code review 9.2 F370).
fn proxy_ctx(base: &str, id: &str) -> RenderCtx {
    RenderCtx {
        upstream_index: Some(json!({ "registry": { "uuid": GENERAL_UUID, "name": "General" } })),
        ..ctx(base, id)
    }
}

/// A proxy's context before its first sync.
fn unsynced_ctx(base: &str, id: &str) -> RenderCtx {
    RenderCtx {
        upstream_index: Some(Value::Null),
        ..ctx(base, id)
    }
}

fn registries_lines(docs: &[Doc]) -> String {
    String::from_utf8(
        docs.iter()
            .find(|d| d.key == "registries")
            .unwrap()
            .bytes
            .clone(),
    )
    .unwrap()
}

fn general() -> UpstreamRegistry {
    let mut g = UpstreamRegistry::general();
    g.add(Pkg::new("Dep", DEP, "0.1.0"));
    g.add(Pkg::new("Example", EX, "0.1.0").dep("Dep", DEP, Some("0.1")));
    g.add(
        Pkg::new("Example", EX, "0.2.0")
            .dep("Dep", DEP, Some("0.1"))
            .compat("julia", "1.6"),
    );
    g.add(Pkg::new("Example", EX, "0.3.0+0").compat("julia", "1.6"));
    g.add(Pkg::new("Example", EX, "0.3.0+1").compat("julia", "1.6"));
    g.yank("Example", "0.1.0");
    g
}

/// What a proxy's live view hands a render for a version it observed and
/// did not fetch.
fn observed(e: &UpstreamEntry) -> MemberFileView {
    MemberFileView {
        version: e.version.clone(),
        filename: e.filename.clone(),
        digest: None,
        size: 0,
        yanked: e.yanked.is_some(),
        facts: json!({ "upstream": e.meta }),
        uploaded_at: None,
        yank_reason: None,
        yanked_at: None,
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    }
}

fn index() -> registry_repo::types::UpstreamIndex {
    let (_, tgz) = general().tarball();
    PkgServer.parse_index(&tgz).unwrap()
}

fn part(pkg: &str, files: &[MemberFileView]) -> Vec<u8> {
    render::package(pkg, files)
        .into_iter()
        .find(|d| d.variant == PART_VARIANT)
        .unwrap()
        .bytes
}

fn assembled(parts: &[Vec<u8>]) -> Vec<Doc> {
    vec![Doc {
        key: render::PARTS_KEY.into(),
        variant: "default".into(),
        media_type: render::PARTS_TYPE.into(),
        bytes: parts.join(&b'\n'),
    }]
}

fn files_of(docs: &[Doc], key_prefix: &str) -> BTreeMap<String, String> {
    let d = docs.iter().find(|d| d.key.starts_with(key_prefix)).unwrap();
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(d.bytes.as_slice()));
    let mut out = BTreeMap::new();
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.header().entry_type().is_dir() {
            continue;
        }
        let p = e.path().unwrap().to_string_lossy().into_owned();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut e, &mut s).unwrap();
        out.insert(p, s);
    }
    out
}

#[test]
fn a_registry_tarball_is_every_version_with_its_data_as_pkg_reads_it() {
    let idx = index();
    let ex = &idx["Example"];
    assert_eq!(ex.len(), 4);
    let v = |ver: &str| ex.iter().find(|e| e.version == ver).unwrap();
    // Deps by range, uncompressed per version.
    assert_eq!(v("0.1.0").meta["deps"], json!({ "Dep": DEP }));
    assert_eq!(v("0.2.0").meta["deps"], json!({ "Dep": DEP }));
    assert_eq!(v("0.3.0+1").meta["deps"], json!({}));
    assert!(v("0.3.0+0").meta["compat"]["julia"].is_string());
    assert!(v("0.1.0").yanked.is_some());
    assert_eq!(v("0.2.0").meta["uuid"], EX);
    assert_eq!(v("0.2.0").meta["registry"]["name"], "General");
    assert_eq!(v("0.2.0").meta["registry"]["uuid"], GENERAL_UUID);
    let tree = v("0.2.0").meta["git_tree_sha1"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(v("0.2.0").url, format!("../../package/{EX}/{tree}"));
    assert_eq!(v("0.3.0+1").filename, "Example-0.3.0+1.tar.gz");
}

#[test]
fn the_mirror_is_the_upstreams_registry_without_its_git_urls() {
    let idx = index();
    let parts: Vec<Vec<u8>> = ["Dep", "Example"]
        .iter()
        .map(|n| {
            let files: Vec<MemberFileView> = idx[*n].iter().map(observed).collect();
            part(n, &files)
        })
        .collect();
    let docs = render::derive(&proxy_ctx("/acme/general-proxy", "r1"), &assembled(&parts)).unwrap();
    let reg = String::from_utf8(
        docs.iter()
            .find(|d| d.key == "registries")
            .unwrap()
            .bytes
            .clone(),
    )
    .unwrap();
    assert!(
        reg.starts_with(&format!("/registry/{GENERAL_UUID}/")),
        "{reg}"
    );
    let files = files_of(&docs, "registry/");
    let registry = &files["Registry.toml"];
    assert!(registry.contains("name = \"General\""), "{registry}");
    assert!(!registry.contains("repo"), "{registry}");
    assert!(!files["E/Example/Package.toml"].contains("repo"));
    let versions: toml::Table = files["E/Example/Versions.toml"].parse().unwrap();
    assert_eq!(versions.len(), 4);
    assert_eq!(versions["0.1.0"]["yanked"].as_bool(), Some(true));
    // Every build of 0.3.0 under one key Pkg reads as a range.
    let compat: toml::Table = files["E/Example/Compat.toml"].parse().unwrap();
    assert!(compat.contains_key("0.3.0"), "{compat:?}");
    assert!(!compat.keys().any(|k| k.contains('+')), "{compat:?}");
    let deps: toml::Table = files["E/Example/Deps.toml"].parse().unwrap();
    assert_eq!(deps.keys().collect::<Vec<_>>(), ["0.1.0", "0.2.0"]);
}

#[test]
fn a_virtual_lists_each_members_registry_and_shadows_later_ones() {
    let t = JuliaType::new();
    let hosted = ctx("/acme/internal-jl", "0190a000-0000-7000-8000-000000000001");
    // The hosted member: `Example` under another UUID, and a quarantined
    // `Hidden` (claimed, listed nowhere) whose UUID General's `Impostor`
    // carries.
    const HIDDEN: &str = "7876af07-990d-54b4-ab0e-333333333333";
    let mine = MemberFileView {
        version: "1.0.0".into(),
        filename: "Example-1.0.0.tar.gz".into(),
        digest: None,
        size: 1,
        yanked: false,
        facts: json!({ "extra": { "uuid": "7876af07-990d-54b4-ab0e-444444444444",
            "git_tree_sha1": "0123456789abcdef0123456789abcdef01234567" } }),
        uploaded_at: Some(1),
        yank_reason: None,
        yanked_at: None,
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    };
    let hosted_root = MemberRoot {
        ctx: hosted.clone(),
        assembled: assembled(&[part("Example", &[mine])]),
        claimed: vec![(
            "Hidden".into(),
            format!("pkg:julia/Hidden@1.0.0?uuid={HIDDEN}"),
        )],
        proxy: false,
    };
    let mut g = general();
    g.add(Pkg::new("Impostor", HIDDEN, "9.0.0"));
    let idx = PkgServer.parse_index(&g.tarball().1).unwrap();
    let parts: Vec<Vec<u8>> = ["Dep", "Example", "Impostor"]
        .iter()
        .map(|n| part(n, &idx[*n].iter().map(observed).collect::<Vec<_>>()))
        .collect();
    let proxy_root = MemberRoot {
        ctx: proxy_ctx(
            "/acme/general-proxy",
            "0190a000-0000-7000-8000-000000000002",
        ),
        assembled: assembled(&parts),
        claimed: Vec::new(),
        proxy: true,
    };
    let docs = t
        .derive_virtual_root(&ctx("/acme/julia", "v"), &[hosted_root, proxy_root.clone()])
        .unwrap();
    let lines = String::from_utf8(
        docs.iter()
            .find(|d| d.key == "registries")
            .unwrap()
            .bytes
            .clone(),
    )
    .unwrap();
    let lines: Vec<&str> = lines.lines().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains(&render::registry_uuid(&hosted)));
    assert!(lines[1].contains(GENERAL_UUID));
    let general_key = lines[1].trim_start_matches('/');
    let gen_docs: Vec<Doc> = docs
        .iter()
        .filter(|d| d.key == general_key)
        .cloned()
        .collect();
    let files = files_of(&gen_docs, "registry/");
    // Named like a hosted package, or under a UUID the hosted member
    // claims: left out. The rest is General's.
    assert!(!files.contains_key("E/Example/Versions.toml"));
    assert!(!files.contains_key("I/Impostor/Versions.toml"));
    assert!(files.contains_key("D/Dep/Versions.toml"));
    // The proxy alone (its own path) keeps them all.
    let own = render::derive(&proxy_root.ctx, &proxy_root.assembled).unwrap();
    let all = files_of(&own, "registry/");
    assert!(all.contains_key("E/Example/Versions.toml"));
    assert!(all.contains_key("I/Impostor/Versions.toml"));
}

/// Code review 9.2 F342: a proxy member that never synced lists no
/// registry: never an empty registry under a hosted-style UUID, which Pkg
/// would install and keep in General's place.
#[test]
fn a_proxy_member_naming_no_registry_lists_none() {
    let t = JuliaType::new();
    let hosted = ctx("/acme/internal-jl", "0190a000-0000-7000-8000-000000000001");
    let proxy = unsynced_ctx(
        "/acme/general-proxy",
        "0190a000-0000-7000-8000-000000000002",
    );
    let member = |ctx: &RenderCtx, proxy| MemberRoot {
        ctx: ctx.clone(),
        assembled: assembled(&[]),
        claimed: Vec::new(),
        proxy,
    };
    let docs = t
        .derive_virtual_root(
            &ctx("/acme/julia", "v"),
            &[member(&hosted, false), member(&proxy, true)],
        )
        .unwrap();
    let lines = String::from_utf8(
        docs.iter()
            .find(|d| d.key == "registries")
            .unwrap()
            .bytes
            .clone(),
    )
    .unwrap();
    assert_eq!(lines.lines().count(), 1, "{lines}");
    assert!(lines.contains(&render::registry_uuid(&hosted)), "{lines}");
    assert!(!lines.contains(&render::registry_uuid(&proxy)), "{lines}");
    assert_eq!(docs.len(), 2, "one registry tarball and `registries`");
    // Its own path names no registry either.
    let own = render::derive(&proxy, &assembled(&[])).unwrap();
    assert_eq!(own.len(), 1, "`registries` alone");
    assert_eq!(registries_lines(&own), "");
}

/// Code review 9.2 F370: a proxy's registry is the one its sync record
/// keeps, whatever its parts say: listed in a virtual under General's
/// UUID and name even with nothing in it (`scanned_only` with nothing
/// published, or an allowlist letting nothing through), on its own path
/// too, and under the recorded identity when a part names another.
#[test]
fn a_synced_proxy_member_lists_its_registry_even_when_empty() {
    let t = JuliaType::new();
    let hosted = ctx("/acme/internal-jl", "0190a000-0000-7000-8000-000000000001");
    let proxy = proxy_ctx(
        "/acme/general-proxy",
        "0190a000-0000-7000-8000-000000000002",
    );
    let member = |ctx: &RenderCtx, proxy, parts: &[Vec<u8>]| MemberRoot {
        ctx: ctx.clone(),
        assembled: assembled(parts),
        claimed: Vec::new(),
        proxy,
    };
    let docs = t
        .derive_virtual_root(
            &ctx("/acme/julia", "v"),
            &[member(&hosted, false, &[]), member(&proxy, true, &[])],
        )
        .unwrap();
    let lines = registries_lines(&docs);
    let lines: Vec<&str> = lines.lines().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].starts_with(&format!("/registry/{GENERAL_UUID}/")));
    let general_key = lines[1].trim_start_matches('/');
    let gen_docs: Vec<Doc> = docs
        .iter()
        .filter(|d| d.key == general_key)
        .cloned()
        .collect();
    let files = files_of(&gen_docs, "registry/");
    assert_eq!(files.len(), 1, "Registry.toml alone: {files:?}");
    assert!(files["Registry.toml"].contains("name = \"General\""));
    // A part naming another registry (a stale claim) does not move it.
    let mut stale: Value = serde_json::from_slice(&part(
        "Dep",
        &index()["Dep"].iter().map(observed).collect::<Vec<_>>(),
    ))
    .unwrap();
    stale["registry"] = json!({ "uuid": "11111111-2222-4333-8444-555555555555", "name": "Other" });
    let own = render::derive(&proxy, &assembled(&[stale.to_string().into_bytes()])).unwrap();
    assert!(
        registries_lines(&own).starts_with(&format!("/registry/{GENERAL_UUID}/")),
        "{}",
        registries_lines(&own)
    );
}

#[test]
fn an_artifact_is_its_tree_and_a_dated_view_keeps_the_registry_name() {
    let t = JuliaType::new();
    let (hash, bytes) = artifact(&[file("bin/hello", "hi\n")]);
    let pkg = registry_eco_julia::name::artifact_package(&hash);
    let up = |source, version: &str| UploadInput {
        package: pkg.clone(),
        version: version.into(),
        filename: format!("{version}.tar.gz"),
        size: bytes.len() as u64,
        source,
        upstream_meta: None,
    };
    let a = ArchiveReader::from_bytes(bytes.clone());
    let v = t.validate(&up(UploadSource::Upstream, &hash), &a).unwrap();
    assert_eq!(v.purl, format!("pkg:julia/{pkg}@{hash}"));
    let facts = t.facts(&v, &a).unwrap();
    assert_eq!(facts["extra"]["git_tree_sha1"], hash.as_str());
    // Other bytes under its name, or a client's upload of it: refused.
    let other = "0123456789abcdef0123456789abcdef01234567";
    let wrong = UploadInput {
        package: registry_eco_julia::name::artifact_package(other),
        version: other.into(),
        filename: format!("{other}.tar.gz"),
        ..up(UploadSource::Upstream, other)
    };
    assert_eq!(
        t.validate(&wrong, &a).unwrap_err().code,
        "julia.tree_mismatch"
    );
    assert_eq!(
        t.validate(&up(UploadSource::Client, &hash), &a)
            .unwrap_err()
            .code,
        "julia.invalid_name"
    );
    // An artifact's render is a part no registry lists.
    let docs = render::package(
        &pkg,
        &[observed(
            &PkgServer.synthesize("http://up", &pkg).unwrap()[0],
        )],
    );
    assert_eq!(docs.len(), 1);
    let reg = render::registry_files(&ctx("/a/b", "x"), &docs[0].bytes).unwrap();
    assert_eq!(reg.len(), 1, "Registry.toml only");
    // A dated view's registry has the live one's name and UUID.
    let live = ctx("/acme/internal-jl", "id");
    let dated = ctx("/acme/internal-jl@2030-03-10", "id");
    assert_eq!(render::registry_name(&live), render::registry_name(&dated));
}

#[test]
fn a_fetched_tarball_is_checked_against_its_tree_hash() {
    let p = Pkg::new("Example", EX, "0.2.0");
    let bytes = p.tarball();
    let good = json!({ "git_tree_sha1": tree_hash_of(&bytes) });
    let check = |meta: &Value| {
        let mut c = PkgServer.fetch_check(meta).unwrap();
        for chunk in bytes.chunks(7) {
            c.update(chunk);
        }
        c.finish()
    };
    assert_eq!(check(&good), Ok(()));
    let bad = json!({ "git_tree_sha1": "0123456789abcdef0123456789abcdef01234567" });
    assert!(check(&bad).unwrap_err().message().contains("tree hash"));
    assert!(PkgServer.fetch_check(&json!({})).is_none());
    // An upstream version Pkg registries hold, build included, validates
    // as fetched; with no Project.toml too.
    let t = JuliaType::new();
    let built = Pkg::new("Example", EX, "0.3.0+1");
    let up = UploadInput {
        package: "Example".into(),
        version: "0.3.0+1".into(),
        filename: "Example-0.3.0+1.tar.gz".into(),
        size: 1,
        source: UploadSource::Upstream,
        upstream_meta: None,
    };
    let v = t
        .validate(&up, &ArchiveReader::from_bytes(built.tarball()))
        .unwrap();
    assert!(v.purl.contains(EX));
    let bare = tgz(&[file("src/Example.jl", "module Example end\n")]);
    let v = t
        .validate(&up, &ArchiveReader::from_bytes(bare.clone()))
        .unwrap();
    let facts = t
        .facts(&v, &ArchiveReader::from_bytes(bare.clone()))
        .unwrap();
    assert!(facts["extra"]["git_tree_sha1"].is_string());
    // Code review 9.2 F352: with no UUID of its own, a proxied package's
    // purl carries the one its registry entry names.
    let observed = UploadInput {
        upstream_meta: Some(json!({ "uuid": EX, "git_tree_sha1": tree_hash_of(&bare) })),
        ..up.clone()
    };
    let v = t
        .validate(&observed, &ArchiveReader::from_bytes(bare))
        .unwrap();
    assert_eq!(v.purl, format!("pkg:julia/Example@0.3.0+1?uuid={EX}"));
    assert_eq!(
        registry_eco_julia::name::purl_uuid(&v.purl).as_deref(),
        Some(EX)
    );
}

/// Code review 9.2 F349: an allowlist admits a Julia virtual's artifacts
/// with `artifact-*` (a name, then the start of one, is normal as
/// written), so an allowlisted virtual serves its JLL packages' artifacts
/// without `*`; a client still uploads no artifact.
#[test]
fn an_allowlist_admits_artifacts_by_their_prefix() {
    use registry_repo::settings::RepoSettings;
    let t = JuliaType::new();
    let s = RepoSettings::parse(
        registry_types::RepoKind::Virtual,
        &json!({ "members": ["general-proxy"], "allowlist": ["Acme*", "OpenSSL_jll", "artifact-*"] }),
    )
    .unwrap();
    s.check_allowlist(&t)
        .expect("artifact-* is a normal pattern");
    let (hash, _) = artifact(&[file("bin/hello", "hi\n")]);
    assert!(s.allows(&registry_eco_julia::name::artifact_package(&hash)));
    assert!(s.allows("OpenSSL_jll"));
    assert!(!s.allows("Example"));
    for raw in ["artifact-", "artifact-0a"] {
        let up = UploadInput {
            package: raw.into(),
            version: "1.0.0".into(),
            filename: format!("{raw}-1.0.0.tar.gz"),
            size: 1,
            source: UploadSource::Client,
            upstream_meta: None,
        };
        let a = ArchiveReader::from_bytes(Pkg::new("X", EX, "1.0.0").tarball());
        assert_eq!(t.validate(&up, &a).unwrap_err().code, "julia.invalid_name");
    }
}
