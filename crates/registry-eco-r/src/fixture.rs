//! Package tarballs for tests: what `R CMD build` (a source package) and
//! `R CMD INSTALL --build` (a binary) produce, small enough to write in
//! memory, complete enough for `install.packages` and pak to install.

use flate2::Compression;
use flate2::write::GzEncoder;

/// A `.tar.gz` of the given entries.
pub fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        // R's own untar takes only explicit entry types ('0', not NUL).
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder
            .append_data(&mut header, path, *data)
            .expect("in-memory tar");
    }
    builder
        .into_inner()
        .and_then(|gz| gz.finish())
        .expect("in-memory gzip")
}

/// A DESCRIPTION for `name` `version` with `extra` fields appended
/// (`"Imports: R6\n"`).
pub fn description(name: &str, version: &str, extra: &str) -> String {
    format!(
        "Package: {name}\nVersion: {version}\nTitle: Test Package {name}\n\
         Description: A package for registry tests.\nAuthors@R: person(\"Test\", \"Author\", email = \"t@example.org\", role = c(\"aut\", \"cre\"))\n\
         Maintainer: Test Author <t@example.org>\nLicense: MIT + file LICENSE\nEncoding: UTF-8\n{extra}"
    )
}

/// A source package as `R CMD build` writes it: `name/DESCRIPTION`,
/// `NAMESPACE`, `LICENSE` and one R function `<name>_version()` returning
/// the version.
pub fn source_package(name: &str, version: &str, extra: &str) -> Vec<u8> {
    let desc = format!(
        "{}Packaged: 2026-12-01 00:00:00 UTC; test\n",
        description(name, version, extra)
    );
    let fun = format!(
        "{}_version <- function() \"{version}\"\n",
        name.replace('.', "_")
    );
    let ns = format!("export({}_version)\n", name.replace('.', "_"));
    tar_gz(&[
        (&format!("{name}/DESCRIPTION"), desc.as_bytes()),
        (&format!("{name}/NAMESPACE"), ns.as_bytes()),
        (
            &format!("{name}/LICENSE"),
            b"YEAR: 2026\nCOPYRIGHT HOLDER: Test\n",
        ),
        (&format!("{name}/R/{name}.R"), fun.as_bytes()),
    ])
}

/// A source package whose archive holds exactly these entries.
pub fn raw_package(entries: &[(&str, &[u8])]) -> Vec<u8> {
    tar_gz(entries)
}

/// A binary package as `R CMD INSTALL --build` writes it, built with R
/// `r_version` (`4.5.0`).
pub fn binary_package(name: &str, version: &str, r_version: &str) -> Vec<u8> {
    binary_package_for(name, version, r_version, "")
}

/// As [`binary_package`], built for `platform` (the second field of
/// `Built`: `x86_64-pc-linux-gnu`; empty for a package with no compiled
/// code).
pub fn binary_package_for(name: &str, version: &str, r_version: &str, platform: &str) -> Vec<u8> {
    let desc = format!(
        "{}Built: R {r_version}; {platform}; 2026-12-01 00:00:00 UTC; unix\n",
        description(name, version, "")
    );
    tar_gz(&[
        (&format!("{name}/DESCRIPTION"), desc.as_bytes()),
        (&format!("{name}/NAMESPACE"), b"export(binary_marker)\n"),
        (&format!("{name}/R/{name}"), b"binary"),
    ])
}
