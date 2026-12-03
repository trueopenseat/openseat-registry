//! Distribution files: wheel and sdist filenames, and reading the core
//! metadata out of an archive without extracting or running anything
//! (INV-2). A wheel's `*.dist-info/METADATA` is read through the zip
//! central directory; an sdist's `<top>/PKG-INFO` from the tar stream (or
//! the zip of a legacy `.zip` sdist). Every read is bounded.

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use registry_repo::types::{ArchiveReader, TypeError};
use std::io::Read;

/// The largest core metadata file read.
pub const MAX_METADATA: u64 = 4 << 20;
/// Most entries walked in a tar, or listed in a zip.
const MAX_ENTRIES: usize = 200_000;
/// Most bytes inflated while looking for `PKG-INFO` in an sdist.
const MAX_UNPACKED: u64 = 2 << 30;
/// Most bytes of a zip central directory.
const MAX_CENTRAL_DIRECTORY: u64 = 64 << 20;

/// What kind of distribution a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Wheel,
    Sdist,
    SdistZip,
}

impl Kind {
    /// The legacy upload API's `filetype`.
    pub fn filetype(self) -> &'static str {
        match self {
            Kind::Wheel => "bdist_wheel",
            Kind::Sdist | Kind::SdistZip => "sdist",
        }
    }
}

/// A distribution filename, split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistName {
    pub kind: Kind,
    /// The project name as the filename writes it.
    pub name: String,
    /// The version as the filename writes it.
    pub version: String,
}

fn bad_filename(why: impl Into<String>) -> TypeError {
    TypeError::new("pypi.invalid_filename", why)
}

/// Splits a wheel (`{name}-{ver}(-{build})?-{py}-{abi}-{plat}.whl`) or
/// sdist (`{name}-{ver}.tar.gz`, legacy `.zip`) filename.
pub fn parse_filename(filename: &str) -> Result<DistName, TypeError> {
    if filename.contains(['/', '\\']) || filename.starts_with('.') {
        return Err(bad_filename("the filename has a path in it"));
    }
    if let Some(stem) = filename.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        if !(parts.len() == 5 || parts.len() == 6) || parts.iter().any(|p| p.is_empty()) {
            return Err(bad_filename(
                "a wheel is named {name}-{version}(-{build})?-{python}-{abi}-{platform}.whl",
            ));
        }
        return Ok(DistName {
            kind: Kind::Wheel,
            name: parts[0].to_owned(),
            version: parts[1].to_owned(),
        });
    }
    let (stem, kind) = if let Some(s) = filename.strip_suffix(".tar.gz") {
        (s, Kind::Sdist)
    } else if let Some(s) = filename.strip_suffix(".zip") {
        (s, Kind::SdistZip)
    } else {
        return Err(bad_filename(
            "a distribution is a wheel (.whl) or an sdist (.tar.gz, legacy .zip)",
        ));
    };
    let (name, version) = stem
        .rsplit_once('-')
        .filter(|(n, v)| !n.is_empty() && !v.is_empty())
        .ok_or_else(|| bad_filename("an sdist is named {name}-{version}.tar.gz"))?;
    Ok(DistName {
        kind,
        name: name.to_owned(),
        version: version.to_owned(),
    })
}

/// Core metadata, parsed (the email-header format of the core metadata
/// specification): every header in order, the body after them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub headers: Vec<(String, String)>,
}

impl Metadata {
    pub fn parse(text: &str) -> Metadata {
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            if line.is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                if let Some((_, v)) = headers.last_mut() {
                    v.push('\n');
                    v.push_str(line.trim_start());
                }
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_owned(), v.trim().to_owned()));
            }
        }
        Metadata { headers }
    }

    /// The first value of `key` (case-insensitive).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// Every value of `key`.
    pub fn all(&self, key: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn unreadable(why: impl std::fmt::Display) -> TypeError {
    TypeError::new(
        "pypi.unreadable_archive",
        format!("the archive cannot be read: {why}"),
    )
}

fn read_exact_at(a: &ArchiveReader, offset: u64, len: usize) -> Result<Vec<u8>, TypeError> {
    let mut buf = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let n = a
            .read_at(offset + got as u64, &mut buf[got..])
            .map_err(unreadable)?;
        if n == 0 {
            return Err(unreadable("it ends early"));
        }
        got += n;
    }
    Ok(buf)
}

fn u16_at(b: &[u8], i: usize) -> u64 {
    u64::from(u16::from_le_bytes([b[i], b[i + 1]]))
}

fn u32_at(b: &[u8], i: usize) -> u64 {
    u64::from(u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]))
}

/// A zip member, from the central directory.
#[derive(Clone, Debug)]
struct ZipEntry {
    name: String,
    method: u64,
    compressed: u64,
    size: u64,
    local_offset: u64,
}

/// The central directory of a zip. Zip64 archives are refused.
fn zip_entries(a: &ArchiveReader) -> Result<Vec<ZipEntry>, TypeError> {
    let size = a.size();
    if size < 22 {
        return Err(unreadable("it is too short to be a zip"));
    }
    let tail_len = size.min(22 + 65_535);
    let tail = read_exact_at(a, size - tail_len, tail_len as usize)?;
    let eocd = (0..=tail.len() - 22)
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| unreadable("no zip end-of-central-directory record"))?;
    let count = u16_at(&tail, eocd + 10);
    let cd_size = u32_at(&tail, eocd + 12);
    let cd_offset = u32_at(&tail, eocd + 16);
    if count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        return Err(unreadable("zip64 archives are not supported"));
    }
    if cd_size > MAX_CENTRAL_DIRECTORY || cd_offset + cd_size > size {
        return Err(unreadable("the zip central directory is out of bounds"));
    }
    let cd = read_exact_at(a, cd_offset, cd_size as usize)?;
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut seen = std::collections::HashSet::new();
    while i + 46 <= cd.len() {
        if cd[i..i + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(unreadable("a zip central directory entry is malformed"));
        }
        let name_len = u16_at(&cd, i + 28) as usize;
        let extra_len = u16_at(&cd, i + 30) as usize;
        let comment_len = u16_at(&cd, i + 32) as usize;
        let end = i + 46 + name_len;
        if end > cd.len() {
            return Err(unreadable("a zip central directory entry is cut off"));
        }
        let name = String::from_utf8_lossy(&cd[i + 46..end]).into_owned();
        // A repeated path is ambiguous: extractors disagree on the winner.
        if !seen.insert(name.clone()) {
            return Err(unreadable(format!("the zip lists `{name}` twice")));
        }
        out.push(ZipEntry {
            name,
            method: u16_at(&cd, i + 10),
            compressed: u32_at(&cd, i + 20),
            size: u32_at(&cd, i + 24),
            local_offset: u32_at(&cd, i + 42),
        });
        if out.len() > MAX_ENTRIES {
            return Err(unreadable("the zip has too many entries"));
        }
        i = end + extra_len + comment_len;
    }
    Ok(out)
}

/// The bytes of a zip member of at most [`MAX_METADATA`] bytes.
fn zip_read(a: &ArchiveReader, e: &ZipEntry) -> Result<Vec<u8>, TypeError> {
    if e.size > MAX_METADATA {
        return Err(TypeError::new(
            "pypi.metadata_too_large",
            format!("`{}` is larger than {MAX_METADATA} bytes", e.name),
        ));
    }
    let header = read_exact_at(a, e.local_offset, 30)?;
    if header[0..4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err(unreadable("a zip local header is malformed"));
    }
    let start = e.local_offset + 30 + u16_at(&header, 26) + u16_at(&header, 28);
    if start + e.compressed > a.size() {
        return Err(unreadable("a zip member is out of bounds"));
    }
    let raw = read_exact_at(a, start, e.compressed as usize)?;
    let mut out = Vec::new();
    match e.method {
        0 => out = raw,
        8 => {
            DeflateDecoder::new(&raw[..])
                .take(MAX_METADATA + 1)
                .read_to_end(&mut out)
                .map_err(unreadable)?;
        }
        m => return Err(unreadable(format!("zip compression method {m}"))),
    }
    if out.len() as u64 != e.size {
        return Err(unreadable(format!("`{}` has the wrong size", e.name)));
    }
    Ok(out)
}

/// The core metadata file of a distribution, as bytes.
pub fn read_metadata(kind: Kind, a: &ArchiveReader) -> Result<Vec<u8>, TypeError> {
    match kind {
        Kind::Wheel => {
            let entries = zip_entries(a)?;
            let found: Vec<&ZipEntry> = entries
                .iter()
                .filter(|e| {
                    e.name
                        .strip_suffix("/METADATA")
                        .is_some_and(|d| d.ends_with(".dist-info") && !d.contains('/'))
                })
                .collect();
            match found.as_slice() {
                [one] => zip_read(a, one),
                [] => Err(TypeError::new(
                    "pypi.missing_metadata",
                    "the wheel has no *.dist-info/METADATA",
                )),
                _ => Err(TypeError::new(
                    "pypi.ambiguous_metadata",
                    "the wheel has more than one *.dist-info directory",
                )),
            }
        }
        Kind::SdistZip => {
            let entries = zip_entries(a)?;
            let found: Vec<&ZipEntry> = entries.iter().filter(|e| pkg_info_path(&e.name)).collect();
            match found.as_slice() {
                [one] => zip_read(a, one),
                [] => Err(TypeError::new(
                    "pypi.missing_metadata",
                    "the sdist has no <name>-<version>/PKG-INFO",
                )),
                _ => Err(TypeError::new(
                    "pypi.ambiguous_metadata",
                    "the sdist has more than one top-level PKG-INFO",
                )),
            }
        }
        Kind::Sdist => {
            let gz = MultiGzDecoder::new(a.stream()).take(MAX_UNPACKED);
            let mut tar = tar::Archive::new(gz);
            let entries = tar.entries().map_err(unreadable)?;
            for (i, entry) in entries.enumerate() {
                if i >= MAX_ENTRIES {
                    return Err(unreadable("the sdist has too many entries"));
                }
                let entry = entry.map_err(unreadable)?;
                let path = entry
                    .path()
                    .map_err(unreadable)?
                    .to_string_lossy()
                    .into_owned();
                if !pkg_info_path(&path) {
                    continue;
                }
                if !entry.header().entry_type().is_file() {
                    return Err(TypeError::new(
                        "pypi.missing_metadata",
                        "PKG-INFO is not a regular file",
                    ));
                }
                if entry.size() > MAX_METADATA {
                    return Err(TypeError::new(
                        "pypi.metadata_too_large",
                        format!("PKG-INFO is larger than {MAX_METADATA} bytes"),
                    ));
                }
                let mut out = Vec::new();
                entry
                    .take(MAX_METADATA)
                    .read_to_end(&mut out)
                    .map_err(unreadable)?;
                return Ok(out);
            }
            Err(TypeError::new(
                "pypi.missing_metadata",
                "the sdist has no <name>-<version>/PKG-INFO",
            ))
        }
    }
}

/// `<top>/PKG-INFO`, `./` and a trailing slash tolerated.
fn pkg_info_path(p: &str) -> bool {
    let p = p.strip_prefix("./").unwrap_or(p);
    p.strip_suffix("/PKG-INFO")
        .is_some_and(|top| !top.is_empty() && !top.contains('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filenames_split() {
        let w = parse_filename("Acme_Utils-1.0-py3-none-any.whl").unwrap();
        assert_eq!(
            (w.kind, w.name.as_str(), w.version.as_str()),
            (Kind::Wheel, "Acme_Utils", "1.0")
        );
        let w = parse_filename("acme-1.0-1-cp312-cp312-manylinux_2_17_x86_64.whl").unwrap();
        assert_eq!(w.version, "1.0");
        let s = parse_filename("acme_utils-1.0.tar.gz").unwrap();
        assert_eq!((s.kind, s.name.as_str()), (Kind::Sdist, "acme_utils"));
        let s = parse_filename("legacy-name-2.0.zip").unwrap();
        assert_eq!(
            (s.kind, s.name.as_str(), s.version.as_str()),
            (Kind::SdistZip, "legacy-name", "2.0")
        );
        for bad in [
            "acme-1.0.whl",
            "acme-1.0-py3-none.whl",
            "acme.exe",
            "acme.tar.gz",
            "../acme-1.0.tar.gz",
            "-1.0.tar.gz",
        ] {
            assert!(parse_filename(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn metadata_headers_parse() {
        let m = Metadata::parse(
            "Metadata-Version: 2.1\nName: Acme_Utils\nVersion: 1.0\nRequires-Dist: a\nRequires-Dist: b>1\nDescription: line one\n        |line two\n\nbody\nName: not-a-header\n",
        );
        assert_eq!(m.get("name"), Some("Acme_Utils"));
        assert_eq!(m.all("Requires-Dist"), ["a", "b>1"]);
        assert_eq!(m.get("Description"), Some("line one\n|line two"));
        assert_eq!(m.all("Name").len(), 1, "the body is not headers");
    }

    #[test]
    fn pkg_info_is_top_level_only() {
        assert!(pkg_info_path("acme-1.0/PKG-INFO"));
        assert!(pkg_info_path("./acme-1.0/PKG-INFO"));
        assert!(!pkg_info_path("PKG-INFO"));
        assert!(!pkg_info_path("acme-1.0/src/acme.egg-info/PKG-INFO"));
    }
}
