//! The `julia` type through the RepoType contract: uploads checked
//! against their Project.toml, facts, per-package renders and the derived
//! registry.

use registry_eco_julia::fixture::*;
use registry_eco_julia::{JuliaType, render};
use registry_repo::types::*;
use serde_json::{Value, json};
use std::io::Read;

const U: &str = "7876af07-990d-54b4-ab0e-23690620f79a";
const CORE: &str = "11111111-2222-4333-8444-555555555555";
const DATES: &str = "ade2ca70-3891-5945-98fb-dc099432e06a";

fn up(p: &Pkg) -> (UploadInput, ArchiveReader) {
    up_as(&p.name, &p.version, p.tarball())
}

fn up_as(name: &str, version: &str, bytes: Vec<u8>) -> (UploadInput, ArchiveReader) {
    (
        UploadInput {
            package: name.into(),
            version: version.into(),
            filename: registry_eco_julia::tarball_name(name, version),
            size: bytes.len() as u64,
            source: UploadSource::Client,
            upstream_meta: None,
        },
        ArchiveReader::from_bytes(bytes),
    )
}

fn acme(version: &str) -> Pkg {
    Pkg::new("AcmeUtils", U, version)
        .dep("AcmeCore", CORE, Some("0.1"))
        .dep("Dates", DATES, None)
        .compat("julia", "1.6")
        .compat("Test", "1")
}

fn view(t: &JuliaType, p: &Pkg, at: i64, yanked: bool) -> MemberFileView {
    let (u, a) = up(p);
    let v = t.validate(&u, &a).unwrap();
    MemberFileView {
        version: p.version.clone(),
        filename: p.filename(),
        digest: Some(registry_types::Digest::from_bytes([1; 32])),
        size: 0,
        yanked,
        facts: t.facts(&v, &a).unwrap(),
        uploaded_at: Some(at),
        yank_reason: None,
        yanked_at: None,
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    }
}

fn ctx() -> RenderCtx {
    RenderCtx {
        base_path: "/default/internal-jl".into(),
        public_url: "http://127.0.0.1:1".into(),
        repo_id: "0190a000-0000-7000-8000-000000000001".into(),
        params: Default::default(),
        upstream_index: None,
    }
}

fn untar(gz: &[u8]) -> std::collections::BTreeMap<String, String> {
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz));
    let mut out = std::collections::BTreeMap::new();
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.header().entry_type().is_dir() {
            continue;
        }
        let path = e.path().unwrap().to_string_lossy().into_owned();
        let mut s = String::new();
        e.read_to_string(&mut s).unwrap();
        out.insert(path, s);
    }
    out
}

#[test]
fn uploads_agree_with_their_project() {
    let t = JuliaType::new();
    let p = acme("0.3.0");
    let (u, a) = up(&p);
    let v = t.validate(&u, &a).unwrap();
    assert_eq!(v.purl, format!("pkg:julia/AcmeUtils@0.3.0?uuid={U}"));
    let f = t.facts(&v, &a).unwrap();
    let x = &f["extra"];
    assert_eq!(x["uuid"], U);
    assert_eq!(x["git_tree_sha1"].as_str().unwrap().len(), 40);
    assert_eq!(x["deps"], json!({"AcmeCore": CORE, "Dates": DATES}));
    assert_eq!(
        x["compat"],
        json!({"AcmeCore": "0.1.0 - 0.1", "julia": "1.6.0 - 1"}),
        "registry ranges; an extra's entry dropped"
    );
    let refuse = |name: &str, version: &str, bytes: Vec<u8>| {
        let (u, a) = up_as(name, version, bytes);
        t.validate(&u, &a).unwrap_err().code
    };
    assert_eq!(
        refuse("AcmeUtils", "0.3.1", p.tarball()),
        "julia.metadata_mismatch"
    );
    assert_eq!(
        refuse("Other", "0.3.0", p.tarball()),
        "julia.metadata_mismatch"
    );
    assert_eq!(
        refuse("AcmeUtils", "0.3", p.tarball()),
        "julia.invalid_version"
    );
    assert_eq!(
        refuse("Acme.jl", "0.3.0", p.tarball()),
        "julia.invalid_name"
    );
    let no_project = tgz(&[file("src/AcmeUtils.jl", "module AcmeUtils end\n")]);
    assert_eq!(refuse("AcmeUtils", "0.3.0", no_project), "julia.no_project");
    let malformed = tgz(&[file("Project.toml", "name = \n")]);
    assert_eq!(refuse("AcmeUtils", "0.3.0", malformed), "julia.bad_project");
    let bad_compat = acme("0.3.0").compat("Dates", "*");
    assert_eq!(
        refuse("AcmeUtils", "0.3.0", bad_compat.tarball()),
        "julia.bad_project"
    );
    assert_eq!(
        refuse("AcmeUtils", "0.3.0", b"garbage".to_vec()),
        "julia.bad_tarball"
    );
    let (mut u, a) = up(&p);
    u.filename = "AcmeUtils.tar.gz".into();
    assert_eq!(
        t.validate(&u, &a).unwrap_err().code,
        "julia.invalid_filename"
    );
}

#[test]
fn a_package_renders_a_part_and_aliases() {
    let t = JuliaType::new();
    let files = vec![
        view(&t, &acme("0.3.0"), 10, false),
        view(&t, &acme("0.4.0"), 20, true),
        // Another UUID for the same name, uploaded later: left out.
        view(
            &t,
            &Pkg::new("AcmeUtils", "22222222-2222-4222-8222-222222222222", "0.5.0"),
            30,
            false,
        ),
    ];
    let docs = t.render_package(&ctx(), "AcmeUtils", &files).unwrap();
    let aliases: Vec<&Doc> = docs.iter().filter(|d| d.variant == ALIAS_VARIANT).collect();
    assert_eq!(aliases.len(), 2);
    // A version an upstream lists and nobody fetched has none, and is
    // found among the files as the registry lists them.
    let mut unfetched = files.clone();
    for f in &mut unfetched {
        f.digest = None;
    }
    let of_none = t.render_package(&ctx(), "AcmeUtils", &unfetched).unwrap();
    assert!(of_none.iter().all(|d| d.variant == PART_VARIANT));
    for (i, version) in ["0.3.0", "0.4.0"].iter().enumerate() {
        let found = t.files_under_alias(&aliases[i].key, &unfetched);
        let file = format!("AcmeUtils-{version}.tar.gz");
        assert_eq!(found, [((*version).to_owned(), file)]);
    }
    let other = files[2].facts["extra"]["git_tree_sha1"].as_str().unwrap();
    let other = format!("package/22222222-2222-4222-8222-222222222222/{other}");
    assert_eq!(t.files_under_alias(&other, &unfetched), []);
    let tree = files[0].facts["extra"]["git_tree_sha1"].as_str().unwrap();
    assert_eq!(aliases[0].key, format!("package/{U}/{tree}"));
    let body: Value = serde_json::from_slice(&aliases[0].bytes).unwrap();
    assert_eq!(
        body,
        json!({"version": "0.3.0", "filename": "AcmeUtils-0.3.0.tar.gz"})
    );
    let part = docs.iter().find(|d| d.variant == PART_VARIANT).unwrap();
    assert_eq!(part.key, render::PARTS_KEY);
    let reg = t
        .derive_root(
            &ctx(),
            &[Doc {
                key: render::PARTS_KEY.into(),
                variant: "default".into(),
                media_type: render::PARTS_TYPE.into(),
                bytes: part.bytes.clone(),
            }],
        )
        .unwrap();
    let registries = reg.iter().find(|d| d.key == "registries").unwrap();
    let line = String::from_utf8(registries.bytes.clone()).unwrap();
    let tarball = reg.iter().find(|d| d.key.starts_with("registry/")).unwrap();
    assert_eq!(line, format!("/{}\n", tarball.key));
    let ruuid = render::registry_uuid(&ctx());
    assert!(tarball.key.starts_with(&format!("registry/{ruuid}/")));
    let files = untar(&tarball.bytes);
    assert_eq!(
        files.keys().collect::<Vec<_>>(),
        [
            "A/AcmeUtils/Compat.toml",
            "A/AcmeUtils/Deps.toml",
            "A/AcmeUtils/Package.toml",
            "A/AcmeUtils/Versions.toml",
            "Registry.toml"
        ]
    );
    let versions = &files["A/AcmeUtils/Versions.toml"];
    assert!(
        versions.contains(&format!("[\"0.3.0\"]\ngit-tree-sha1 = \"{tree}\"\n")),
        "{versions}"
    );
    assert!(versions.contains("yanked = true"), "{versions}");
    assert!(!versions.contains("0.5.0"), "{versions}");
    assert!(files["A/AcmeUtils/Compat.toml"].contains("julia = \"1.6.0 - 1\""));
    assert!(files["A/AcmeUtils/Deps.toml"].contains(&format!("Dates = \"{DATES}\"")));
    assert!(files["Registry.toml"].contains(&format!(
        "\"{U}\" = {{ name = \"AcmeUtils\", path = \"A/AcmeUtils\" }}"
    )));
    let name = render::registry_name(&ctx());
    assert!(
        files["Registry.toml"].contains(&format!("name = \"{name}\"")),
        "{}",
        files["Registry.toml"]
    );
    // The same parts give the same bytes; the registry UUID follows the
    // repository id, not its path.
    let again = t
        .derive_root(
            &RenderCtx {
                base_path: "/default/renamed".into(),
                ..ctx()
            },
            &[Doc {
                key: render::PARTS_KEY.into(),
                variant: "default".into(),
                media_type: render::PARTS_TYPE.into(),
                bytes: part.bytes.clone(),
            }],
        )
        .unwrap();
    assert!(again[0].key.starts_with(&format!("registry/{ruuid}/")));
    assert_eq!(
        t.derive_root(&ctx(), &[]).unwrap().len(),
        2,
        "an empty registry"
    );
}

#[test]
fn an_earlier_package_keeps_its_uuid() {
    let t = JuliaType::new();
    let first = view(&t, &Pkg::new("Alpha", U, "1.0.0"), 5, false);
    let second = view(&t, &Pkg::new("Beta", U, "1.0.0"), 50, false);
    let mut parts = Vec::new();
    for (n, f) in [("Beta", second), ("Alpha", first)] {
        let docs = t.render_package(&ctx(), n, &[f]).unwrap();
        parts.push(
            docs.into_iter()
                .find(|d| d.variant == PART_VARIANT)
                .unwrap()
                .bytes,
        );
    }
    let body = [parts[1].clone(), b"\n".to_vec(), parts[0].clone()].concat();
    let reg = t
        .derive_root(
            &ctx(),
            &[Doc {
                key: render::PARTS_KEY.into(),
                variant: "default".into(),
                media_type: render::PARTS_TYPE.into(),
                bytes: body,
            }],
        )
        .unwrap();
    let files = untar(&reg[0].bytes);
    assert!(files.contains_key("A/Alpha/Package.toml"));
    assert!(
        !files.contains_key("B/Beta/Package.toml"),
        "{:?}",
        files.keys()
    );
}

#[test]
fn errors_are_plain_text_and_not_found_is_one_body() {
    use registry_types::{Error, RegistryCode};
    let t = JuliaType::new();
    let a = t.shape_error(&Error::new(RegistryCode::RequestNotFound, "no such route"));
    let b = t.shape_error(&Error::new(
        RegistryCode::RequestNotFound,
        "no such index document",
    ));
    assert_eq!(a, b);
    // Story 9.2: a file it does not have (a hosted repository's artifact).
    let c = t.shape_error(&Error::new(RegistryCode::ArtifactNotFound, "no such file"));
    assert_eq!(a, c);
    assert_eq!(
        t.status_reason(&Error::new(RegistryCode::ArtifactNotFound, "x")),
        None
    );
    assert_eq!(
        t.status_reason(&Error::new(RegistryCode::ArtifactQuarantined, "x"))
            .as_deref(),
        Some("artifact.quarantined")
    );
    assert_eq!(a.content_type, "text/plain; charset=utf-8");
    let q = t.shape_error(&Error::new(
        RegistryCode::ArtifactQuarantined,
        "quarantined",
    ));
    assert!(
        String::from_utf8(q.body)
            .unwrap()
            .starts_with("artifact.quarantined: ")
    );
}

#[test]
fn routes_cover_the_pkg_protocol() {
    let t = JuliaType::new();
    let get = |p: &str| match_route(t.routes(), Method::Get, p);
    assert_eq!(
        get("registries").unwrap().doc_key().as_deref(),
        Some("registries")
    );
    let m = get(&format!("registry/{U}/abc")).unwrap();
    assert_eq!(m.doc_key(), Some(format!("registry/{U}/abc")));
    assert!(matches!(
        get(&format!("package/{U}/abc")).unwrap().kind,
        RouteKind::Alias { .. }
    ));
    let m = match_route(t.routes(), Method::Put, "upload/AcmeUtils/0.3.0").unwrap();
    assert_eq!(m.filename(), "AcmeUtils-0.3.0.tar.gz");
    assert!(get("info/refs").is_err());
    // Story 9.2: an artifact is the one file of its pseudo-package.
    let h = "0123456789abcdef0123456789abcdef01234567";
    let m = get(&format!("artifact/{h}")).unwrap();
    assert!(matches!(m.kind, RouteKind::BlobAt { .. }));
    assert_eq!(m.param("package"), format!("artifact-{h}"));
    assert_eq!(m.param("version"), h);
    assert_eq!(m.filename(), format!("{h}.tar.gz"));
    assert!(t.normalise_name(&format!("artifact-{h}")).is_ok());
    assert!(t.normalise_name("artifact-xyz").is_err());
}

/// Code review 9.1 F154: a registry name is one `\w+` word, folded from
/// the org and repo, with the registry UUID's first 8 hex digits; two
/// repositories whose names fold alike get two names.
#[test]
fn registry_names_are_words_that_do_not_collide() {
    let at = |base: &str, id: &str| RenderCtx {
        base_path: base.into(),
        public_url: "http://127.0.0.1:1".into(),
        repo_id: id.into(),
        params: Default::default(),
        upstream_index: None,
    };
    let one = at("/a-b/c", "0190a000-0000-7000-8000-000000000001");
    let two = at("/a/b-c", "0190a000-0000-7000-8000-000000000002");
    let (n1, n2) = (render::registry_name(&one), render::registry_name(&two));
    assert_ne!(n1, n2);
    for (n, ctx) in [(&n1, &one), (&n2, &two)] {
        assert!(n.starts_with("a_b_c_"), "{n}");
        assert!(
            n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
            "{n}"
        );
        assert_eq!(&n[n.len() - 8..], &render::registry_uuid(ctx)[..8]);
    }
}

/// E09 story 4: what an artifact file names is in the facts and the links;
/// a package without one keeps the facts it had. An upload whose file
/// cannot be read is refused, a proxied package is not.
#[test]
fn a_package_names_its_artifacts() {
    let t = JuliaType::new();
    let hash = "0123456789abcdef0123456789abcdef01234567";
    let named = |text: &str| acme("0.3.0").with(file("Artifacts.toml", text));
    let of = |p: &Pkg, source| {
        let (mut u, a) = up(p);
        u.source = source;
        let v = t.validate(&u, &a)?;
        t.facts(&v, &a)
    };
    assert!(t.links_reader().is_some());

    let plain = of(&acme("0.3.0"), UploadSource::Client).unwrap();
    assert!(plain["extra"].get("artifacts").is_none());
    assert_eq!(t.links(&plain), FileLinks::default());

    let p = named(&format!(
        "[[lib]]\ngit-tree-sha1 = \"{hash}\"\nos = \"linux\"\narch = \"x86_64\"\nlazy = true\n"
    ))
    .with(file(".pkg/select_artifacts.jl", "exit(1)\n"));
    for source in [UploadSource::Client, UploadSource::Upstream] {
        let f = of(&p, source).unwrap();
        let entries = json!([{ "name": "lib", "os": "linux", "arch": "x86_64", "lazy": true }]);
        assert_eq!(
            f["extra"]["artifacts"],
            json!({
                "links": [{ "hash": hash, "entries": entries }],
                "gap": {
                    "kind": "dynamic",
                    "reason": "its `.pkg/select_artifacts.jl` chooses artifacts when Pkg runs it",
                },
                "dynamic_selector": true,
            })
        );
        assert_eq!(
            t.links(&f),
            FileLinks {
                links: vec![FileLink {
                    kind: "julia_artifact".into(),
                    target: hash.into(),
                    meta: entries,
                }],
                gap: Some(LinkGap {
                    kind: GapKind::Dynamic,
                    reason: f["extra"]["artifacts"]["gap"]["reason"]
                        .as_str()
                        .unwrap()
                        .into(),
                }),
            }
        );
    }

    let bad = named("[lib");
    assert_eq!(
        of(&bad, UploadSource::Client).unwrap_err().code,
        "julia.bad_artifacts"
    );
    let links = t.links(&of(&bad, UploadSource::Upstream).unwrap());
    assert!(links.links.is_empty());
    assert_eq!(links.gap.unwrap().kind, GapKind::Unreadable);
    // Below the root it is not Pkg's to install: taken in, with a gap.
    let nested = acme("0.3.0").with(file("test/Artifacts.toml", "[lib"));
    let links = t.links(&of(&nested, UploadSource::Client).unwrap());
    assert_eq!(links.gap.unwrap().kind, GapKind::Unreadable);

    // An artifact's own files name nothing.
    let (h, bytes) = artifact(&[file("Artifacts.toml", "[lib")]);
    let name = format!("artifact-{h}");
    assert!(!t.names_links(&name) && t.names_links("AcmeUtils"));
    let (mut u, a) = up_as(&name, &h, bytes);
    u.source = UploadSource::Upstream;
    u.filename = format!("{h}.tar.gz");
    let v = t.validate(&u, &a).unwrap();
    assert!(t.facts(&v, &a).unwrap()["extra"].get("artifacts").is_none());
}
