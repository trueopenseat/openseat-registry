//! The `cran` type's validation, facts and renders.

use super::fixture::{binary_package, description, raw_package, source_package};
use super::*;

fn up(package: &str, version: &str, filename: &str) -> UploadInput {
    UploadInput {
        package: package.into(),
        version: version.into(),
        filename: filename.into(),
        size: 0,
        source: registry_repo::types::UploadSource::Client,
        upstream_meta: None,
    }
}

fn judge(
    package: &str,
    version: &str,
    filename: &str,
    bytes: Vec<u8>,
) -> Result<(ValidatedArtifact, Value), TypeError> {
    let t = CranType::new();
    let a = ArchiveReader::from_bytes(bytes);
    let v = t.validate(&up(package, version, filename), &a)?;
    let f = t.facts(&v, &a)?;
    Ok((v, f))
}

#[test]
fn names_and_versions_follow_r() {
    let t = CranType::new();
    for ok in ["Rcpp", "data.table", "R6", "acmeutils", "a1"] {
        assert_eq!(t.normalise_name(ok).unwrap(), ok, "{ok}");
    }
    for bad in ["a", "1abc", "abc.", "a_b", "a-b", "", "a/b"] {
        assert!(t.normalise_name(bad).is_err(), "{bad}");
    }
    for ok in ["1.0", "1.2.0", "0.1-2", "2024.1.15"] {
        assert!(is_version(ok), "{ok}");
    }
    assert!(is_version("1.999999999999999999"), "18 digits");
    for bad in [
        "1",
        "1.0a",
        "v1.0",
        "1..0",
        "",
        "1.0.tar",
        "1.9999999999999999999",
    ] {
        assert!(!is_version(bad), "{bad}");
    }
    use std::cmp::Ordering::*;
    assert_eq!(compare_r_versions("1.10.0", "1.9.9"), Greater);
    assert_eq!(compare_r_versions("0.1-2", "0.1.10"), Less);
}

#[test]
fn a_source_package_validates_with_its_facts() {
    let bytes = source_package(
        "acmeutils",
        "1.2.0",
        "Depends: R (>= 4.1)\nImports: R6,\n    glue (>= 1.6)\nLinkingTo: Rcpp\n",
    );
    let (v, f) = judge(
        "acmeutils",
        "1.2.0",
        "acmeutils_1.2.0.tar.gz",
        bytes.clone(),
    )
    .unwrap();
    assert_eq!(v.media_type, SOURCE_MEDIA_TYPE);
    assert_eq!(v.purl, "pkg:cran/acmeutils@1.2.0");
    assert_eq!(f["licence"], "MIT + file LICENSE");
    assert_eq!(f["extra"]["description"]["Imports"], "R6, glue (>= 1.6)");
    assert_eq!(f["extra"]["md5"], hex::encode(md5::Md5::digest(&bytes)));
    let deps: Vec<&str> = f["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(deps, ["R6", "glue", "Rcpp"], "R itself is no dependency");
}

#[test]
fn a_bad_description_is_refused_naming_the_field() {
    let cases: Vec<(&str, Vec<u8>, &str, &str)> = vec![
        (
            "no DESCRIPTION",
            raw_package(&[("acmeutils/NAMESPACE", b"")]),
            "cran.description_missing",
            "DESCRIPTION",
        ),
        (
            "malformed",
            raw_package(&[("acmeutils/DESCRIPTION", b"Package acmeutils\n")]),
            "cran.description_invalid",
            "line 1",
        ),
        (
            "no Version",
            raw_package(&[("acmeutils/DESCRIPTION", b"Package: acmeutils\n")]),
            "cran.field_missing",
            "`Version`",
        ),
        (
            "bad Version",
            raw_package(&[(
                "acmeutils/DESCRIPTION",
                b"Package: acmeutils\nVersion: one\n",
            )]),
            "cran.field_invalid",
            "`Version`",
        ),
        (
            "other version",
            source_package("acmeutils", "1.3.0", ""),
            "cran.version_mismatch",
            "`Version`",
        ),
        (
            "other package",
            raw_package(&[(
                "acmeutils/DESCRIPTION",
                description("otherpkg", "1.2.0", "").as_bytes(),
            )]),
            "cran.package_mismatch",
            "`Package`",
        ),
        (
            "other directory",
            source_package("otherpkg", "1.2.0", ""),
            "cran.package_mismatch",
            "`Package`",
        ),
        (
            "not gzip",
            b"plain text".to_vec(),
            "cran.not_an_archive",
            "",
        ),
        (
            "a binary uploaded as source",
            binary_package("acmeutils", "1.2.0", "4.5.0"),
            "cran.binary_as_source",
            "`Built`",
        ),
    ];
    for (what, bytes, code, field) in cases {
        let e = judge("acmeutils", "1.2.0", "acmeutils_1.2.0.tar.gz", bytes).unwrap_err();
        assert_eq!(e.code, code, "{what}: {}", e.message);
        assert!(e.message.contains(field), "{what}: {}", e.message);
        assert!(e.is_refusal());
    }
    let e = judge(
        "acmeutils",
        "1.2.0",
        "acmeutils-1.2.0.tar.gz",
        source_package("acmeutils", "1.2.0", ""),
    )
    .unwrap_err();
    assert_eq!(e.code, "cran.invalid_filename");
}

/// A `.tar.gz` whose entry names are written as given, `..` and absolute
/// ones included (the `tar` builder refuses those).
fn tar_gz_raw(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut tar = Vec::new();
    for (path, data) in entries {
        let mut h = tar::Header::new_old();
        h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_size(data.len() as u64);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_cksum();
        tar.extend_from_slice(h.as_bytes());
        tar.extend_from_slice(data);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.resize(tar.len() + 1024, 0);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

#[test]
fn every_entry_must_sit_in_the_package_directory() {
    let desc = description("acmeutils", "1.2.0", "");
    for bad in [
        "../evil",
        "/etc/cron.d/x",
        "acmeutils/../../x",
        "other/file",
    ] {
        let bytes = tar_gz_raw(&[("acmeutils/DESCRIPTION", desc.as_bytes()), (bad, b"x")]);
        let e = judge("acmeutils", "1.2.0", "acmeutils_1.2.0.tar.gz", bytes).unwrap_err();
        assert!(
            ["cran.unsafe_path", "cran.package_mismatch"].contains(&e.code.as_str()),
            "{bad}: {} {}",
            e.code,
            e.message
        );
    }
    let ok = tar_gz_raw(&[
        ("acmeutils/DESCRIPTION", desc.as_bytes()),
        ("./acmeutils/NAMESPACE", b""),
    ]);
    judge("acmeutils", "1.2.0", "acmeutils_1.2.0.tar.gz", ok).unwrap();
}

#[test]
fn an_oversized_description_or_archive_is_refused() {
    let mut desc = description("acmeutils", "1.2.0", "");
    desc.push_str(&format!("Note: {}\n", "x".repeat(MAX_DESCRIPTION as usize)));
    let e = judge(
        "acmeutils",
        "1.2.0",
        "acmeutils_1.2.0.tar.gz",
        tar_gz_raw(&[("acmeutils/DESCRIPTION", desc.as_bytes())]),
    )
    .unwrap_err();
    assert_eq!(e.code, "cran.description_invalid", "{}", e.message);
    assert!(e.message.contains("larger than"), "{}", e.message);

    let big = vec![0u8; usize::try_from(MAX_UNPACKED).unwrap()];
    let short = description("acmeutils", "1.2.0", "");
    let bytes = tar_gz_raw(&[
        ("acmeutils/data.bin", &big),
        ("acmeutils/DESCRIPTION", short.as_bytes()),
    ]);
    let e = judge("acmeutils", "1.2.0", "acmeutils_1.2.0.tar.gz", bytes).unwrap_err();
    assert_eq!(e.code, "cran.too_large", "{}", e.message);
}

#[test]
fn a_binary_without_built_and_junk_dependencies() {
    let file = "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz";
    let bytes = raw_package(&[(
        "acmeutils/DESCRIPTION",
        description("acmeutils", "1.2.0", "").as_bytes(),
    )]);
    let e = judge("acmeutils", "1.2.0", file, bytes).unwrap_err();
    assert_eq!(e.code, "cran.field_missing", "{}", e.message);
    assert!(e.message.contains("`Built`"), "{}", e.message);

    let (_, f) = judge(
        "acmeutils",
        "1.2.0",
        "acmeutils_1.2.0.tar.gz",
        source_package(
            "acmeutils",
            "1.2.0",
            "Imports: R6, , bad[name], ok.pkg(>= 1)\n",
        ),
    )
    .unwrap();
    let names: Vec<&str> = f["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["R6", "ok.pkg"]);
}

#[test]
fn a_binary_names_its_target_and_r_minor() {
    let file = "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz";
    let (v, f) = judge(
        "acmeutils",
        "1.2.0",
        file,
        binary_package("acmeutils", "1.2.0", "4.5.1"),
    )
    .unwrap();
    assert_eq!(v.media_type, BINARY_MEDIA_TYPE);
    assert_eq!(f["extra"]["binary"]["target"], "ubuntu-24.04-x86_64");
    let e = judge(
        "acmeutils",
        "1.2.0",
        file,
        binary_package("acmeutils", "1.2.0", "4.4.0"),
    )
    .unwrap_err();
    assert_eq!(e.code, "cran.binary_mismatch");
    for bad in [
        "Ubuntu/4.5/acmeutils_1.2.0.tar.gz",
        "ubuntu/45/acmeutils_1.2.0.tar.gz",
        "a/b/c/acmeutils_1.2.0.tar.gz",
    ] {
        assert_eq!(file_kind("acmeutils", "1.2.0", bad), None, "{bad}");
    }
}

fn view(version: &str, filename: &str, yanked: bool, facts: Value) -> MemberFileView {
    MemberFileView {
        version: version.into(),
        filename: filename.into(),
        digest: None,
        size: 1,
        yanked,
        facts,
        uploaded_at: None,
        yank_reason: None,
        yanked_at: None,
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    }
}

fn hosted_facts(version: &str, md5: &str) -> Value {
    json!({ "extra": {
        "description": { "Package": "acmeutils", "Version": version, "Imports": "R6",
            "License": "MIT + file LICENSE", "Title": "not a stanza field" },
        "md5": md5,
    }})
}

#[test]
fn renders_list_the_newest_unyanked_version_and_archive_the_rest() {
    let t = CranType::new();
    let ctx = RenderCtx {
        base_path: "/acme/internal-r".into(),
        public_url: "https://r.example".into(),
        repo_id: String::new(),
        params: Default::default(),
        upstream_index: None,
    };
    let files = vec![
        view(
            "1.2.0",
            "acmeutils_1.2.0.tar.gz",
            false,
            hosted_facts("1.2.0", "aa"),
        ),
        view(
            "1.10.0",
            "acmeutils_1.10.0.tar.gz",
            false,
            hosted_facts("1.10.0", "bb"),
        ),
        view(
            "1.11.0",
            "acmeutils_1.11.0.tar.gz",
            true,
            hosted_facts("1.11.0", "cc"),
        ),
        view(
            "1.2.0",
            "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz",
            false,
            hosted_facts("1.2.0", "dd"),
        ),
    ];
    let docs = t.render_package(&ctx, "acmeutils", &files).unwrap();
    let by = |key: &str| docs.iter().find(|d| d.key == key).unwrap();
    let src = by("src/contrib/PACKAGES");
    assert_eq!(src.variant, PART_VARIANT);
    assert_eq!(
        String::from_utf8_lossy(&src.bytes),
        "Package: acmeutils\nVersion: 1.10.0\nImports: R6\nLicense: MIT + file LICENSE\nMD5sum: bb\n"
    );
    let bin = by("bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/PACKAGES");
    assert!(String::from_utf8_lossy(&bin.bytes).contains("MD5sum: dd\n"));
    let archive = String::from_utf8_lossy(&by("src/contrib/Archive/acmeutils/").bytes).into_owned();
    assert!(
        archive.contains("href=\"acmeutils_1.2.0.tar.gz\""),
        "{archive}"
    );
    assert!(
        archive.contains("href=\"acmeutils_1.11.0.tar.gz\""),
        "yanked: {archive}"
    );
    assert!(!archive.contains("1.10.0"), "{archive}");
    assert!(!archive.contains("ubuntu"), "{archive}");
    // An upstream file not fetched yet is listed from its index stanza.
    let up = view(
        "1.0.0",
        "praise_1.0.0.tar.gz",
        false,
        json!({ "upstream": { "Package": "praise", "Version": "1.0.0", "MD5sum": "ee", "Path": "x" } }),
    );
    let docs = t.render_package(&ctx, "praise", &[up]).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&docs[0].bytes),
        "Package: praise\nVersion: 1.0.0\nMD5sum: ee\n"
    );
    assert!(t.render_root(&ctx, &["praise".into()]).unwrap().is_empty());
}

#[test]
fn errors_are_plain_text() {
    let e = Error::new(
        registry_types::RegistryCode::ProxyFirstFetchPending,
        "the file is being fetched",
    );
    let s = CranType::new().shape_error(&e);
    assert_eq!(s.content_type, "text/plain; charset=utf-8");
    assert_eq!(
        String::from_utf8(s.body).unwrap(),
        "proxy.first_fetch_pending: the file is being fetched\n"
    );
    let refused = TypeError::new("cran.version_mismatch", "field `Version`: no").into_error();
    let s = CranType::new().shape_error(&refused);
    assert_eq!(
        String::from_utf8(s.body).unwrap(),
        "artifact.invalid: the repository type refused the upload\ncran.version_mismatch: field `Version`: no\n"
    );
}

#[test]
fn routes_cover_the_cran_layout() {
    let t = CranType::new();
    let m = |p: &str| match_route(t.routes(), Method::Get, p);
    assert_eq!(
        m("src/contrib/PACKAGES").unwrap().doc_key().unwrap(),
        "src/contrib/PACKAGES"
    );
    assert_eq!(
        m("src/contrib/PACKAGES.gz").unwrap().doc_key().unwrap(),
        "src/contrib/PACKAGES.gz"
    );
    let f = m("src/contrib/data.table_1.15.4.tar.gz").unwrap();
    assert_eq!(
        (f.param("package"), f.filename().as_str()),
        ("data.table", "data.table_1.15.4.tar.gz")
    );
    let f = m("src/contrib/Archive/acmeutils/acmeutils_1.2.0.tar.gz").unwrap();
    assert_eq!(f.filename(), "acmeutils_1.2.0.tar.gz");
    let f = m("bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/acmeutils_1.2.0.tar.gz").unwrap();
    assert_eq!(
        f.filename(),
        "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz"
    );
    let d = m("bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/PACKAGES.gz").unwrap();
    assert_eq!(
        d.doc_key().unwrap(),
        "bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/PACKAGES.gz"
    );
    assert!(
        m("src/contrib/Archive/acmeutils/")
            .unwrap()
            .doc_key()
            .is_some()
    );
    let u = match_route(
        t.routes(),
        Method::Put,
        "src/contrib/acmeutils_1.2.0.tar.gz",
    )
    .unwrap();
    assert!(u.is_upload());
    assert_eq!(
        match_route(
            t.routes(),
            Method::Put,
            "bin/linux/t/4.5/src/contrib/acmeutils_1.2.0.tar.gz"
        ),
        Err(true),
        "no route uploads a binary"
    );
}

/// Story 6.4: an imported binary's stored name is its own (beside a built
/// one), validated as a binary; the canonical name falls back to it.
#[test]
fn an_imported_binary_is_stored_apart_and_served_behind_the_built_name() {
    let file = imported_filename("acmeutils", "1.2.0", "ubuntu-24.04-x86_64", "4.5");
    assert_eq!(
        file,
        "ubuntu-24.04-x86_64/4.5/imported/acmeutils_1.2.0.tar.gz"
    );
    assert_eq!(
        file_kind("acmeutils", "1.2.0", &file),
        Some(FileKind::Binary {
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            imported: true,
        })
    );
    let (v, f) = judge(
        "acmeutils",
        "1.2.0",
        &file,
        binary_package("acmeutils", "1.2.0", "4.5.1"),
    )
    .unwrap();
    assert_eq!(v.media_type, BINARY_MEDIA_TYPE);
    assert_eq!(f["extra"]["binary"]["imported"], true);
    // A source under the imported name is no binary.
    let e = judge(
        "acmeutils",
        "1.2.0",
        &file,
        source_package("acmeutils", "1.2.0", ""),
    )
    .unwrap_err();
    assert_eq!(e.code, "cran.field_missing");
    for bad in [
        "ubuntu-24.04-x86_64/4.5/other/acmeutils_1.2.0.tar.gz",
        "ubuntu-24.04-x86_64/45/imported/acmeutils_1.2.0.tar.gz",
        "imported/acmeutils_1.2.0.tar.gz",
    ] {
        assert_eq!(file_kind("acmeutils", "1.2.0", bad), None, "{bad}");
    }
    let t = CranType::new();
    assert_eq!(
        t.alternates("ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz"),
        std::slice::from_ref(&file)
    );
    for none in [
        "acmeutils_1.2.0.tar.gz",
        file.as_str(),
        "ubuntu-24.04-x86_64/45/acmeutils_1.2.0.tar.gz",
    ] {
        assert!(t.alternates(none).is_empty(), "{none}");
    }
}

/// Story 6.4 crit 3: per (target, R minor, version) the built binary is
/// listed over an imported one; an imported binary of a version with no
/// built one is listed, and the newest version wins as before.
#[test]
fn the_listing_takes_the_built_binary_over_the_imported_one() {
    let t = CranType::new();
    let ctx = RenderCtx {
        base_path: "/acme/cran".into(),
        public_url: "https://r.example".into(),
        repo_id: String::new(),
        params: Default::default(),
        upstream_index: None,
    };
    let bin = |files: &[MemberFileView], key: &str| -> Option<String> {
        t.render_package(&ctx, "acmeutils", files)
            .unwrap()
            .into_iter()
            .find(|d| d.key == key)
            .map(|d| String::from_utf8_lossy(&d.bytes).into_owned())
    };
    let key = "bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/PACKAGES";
    let built = view(
        "1.2.0",
        "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz",
        false,
        hosted_facts("1.2.0", "built"),
    );
    let imported = view(
        "1.2.0",
        "ubuntu-24.04-x86_64/4.5/imported/acmeutils_1.2.0.tar.gz",
        false,
        hosted_facts("1.2.0", "imported"),
    );
    let only = bin(std::slice::from_ref(&imported), key).unwrap();
    assert!(only.contains("MD5sum: imported\n"), "{only}");
    for files in [
        vec![imported.clone(), built.clone()],
        vec![built.clone(), imported.clone()],
    ] {
        let both = bin(&files, key).unwrap();
        assert!(both.contains("MD5sum: built\n"), "{both}");
        assert!(!both.contains("imported"), "{both}");
    }
    let newer = view(
        "1.3.0",
        "ubuntu-24.04-x86_64/4.5/imported/acmeutils_1.3.0.tar.gz",
        false,
        hosted_facts("1.3.0", "newer"),
    );
    let both = bin(&[built, imported, newer], key).unwrap();
    assert!(both.contains("Version: 1.3.0\n"), "{both}");
}
