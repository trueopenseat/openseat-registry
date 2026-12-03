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
/// Most bytes inflated while reading an sdist's tar.
const MAX_UNPACKED: u64 = 2 << 30;
/// An sdist may always inflate to this much, whatever its ratio.
const MIN_UNPACKED: u64 = 256 << 20;
/// Above [`MIN_UNPACKED`], an sdist inflates to at most this many times
/// its size (a gzip bomb is refused before it costs gigabytes).
const MAX_RATIO: u64 = 200;
/// Most bytes a deflated member of at most [`MAX_METADATA`] bytes may
/// take: deflate never grows data by more than a few bytes a block.
const MAX_METADATA_COMPRESSED: u64 = MAX_METADATA + (MAX_METADATA >> 6) + 1024;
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
    // Names, PEP 440 versions and tags are written with these alone; any
    // other byte could never be addressed by a download.
    if !filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-+!".contains(&b))
    {
        return Err(bad_filename(
            "a filename holds only ASCII letters, digits and `._-+!`",
        ));
    }
    if let Some(stem) = filename.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        if !(parts.len() == 5 || parts.len() == 6) || parts.iter().any(|p| p.is_empty()) {
            return Err(bad_filename(
                "a wheel is named {name}-{version}(-{build})?-{python}-{abi}-{platform}.whl",
            ));
        }
        if parts.len() == 6 && !parts[2].starts_with(|c: char| c.is_ascii_digit()) {
            return Err(bad_filename("a wheel's build tag starts with a digit"));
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
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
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
    /// The name as the central directory writes it.
    raw_name: Vec<u8>,
    crc: u32,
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
    // The record whose comment ends the file: the signature bytes may
    // also appear inside a comment.
    let eocd = (0..=tail.len() - 22)
        .rev()
        .find(|&i| {
            tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]
                && i as u64 + 22 + u16_at(&tail, i + 20) == tail.len() as u64
        })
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
        let raw_name = cd[i + 46..end].to_vec();
        let name = String::from_utf8_lossy(&raw_name).into_owned();
        // A repeated path is ambiguous: extractors disagree on the winner.
        if !seen.insert(raw_name.clone()) {
            return Err(unreadable(format!("the zip lists `{name}` twice")));
        }
        out.push(ZipEntry {
            name,
            raw_name,
            crc: u32::from_le_bytes([cd[i + 16], cd[i + 17], cd[i + 18], cd[i + 19]]),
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
    // The directory holds exactly the entries the end record counts.
    if i != cd.len() || out.len() as u64 != count {
        return Err(unreadable(
            "the zip central directory does not match its end record",
        ));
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
    let bound = match e.method {
        0 => e.size,
        _ => MAX_METADATA_COMPRESSED,
    };
    if e.compressed > bound {
        return Err(unreadable(format!(
            "`{}` is compressed larger than it can be",
            e.name
        )));
    }
    let header = read_exact_at(a, e.local_offset, 30)?;
    if header[0..4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err(unreadable("a zip local header is malformed"));
    }
    // The local header names the member the central directory does.
    let local_name = read_exact_at(a, e.local_offset + 30, u16_at(&header, 26) as usize)?;
    if local_name != e.raw_name {
        return Err(unreadable(format!(
            "the zip's local header for `{}` names another file",
            e.name
        )));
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
    let mut crc = flate2::Crc::new();
    crc.update(&out);
    if crc.sum() != e.crc {
        return Err(unreadable(format!("`{}` fails its CRC-32", e.name)));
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
            let limit = a
                .size()
                .saturating_mul(MAX_RATIO)
                .clamp(MIN_UNPACKED, MAX_UNPACKED);
            let gz = MultiGzDecoder::new(a.stream()).take(limit + 1);
            let mut tar = tar::Archive::new(gz);
            let mut found: Option<Vec<u8>> = None;
            {
                let entries = tar.entries().map_err(unreadable)?;
                // Every entry is walked: a second top-level PKG-INFO (or
                // the same path twice) is as ambiguous as in a zip.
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
                    if found.is_some() {
                        return Err(TypeError::new(
                            "pypi.ambiguous_metadata",
                            "the sdist has more than one top-level PKG-INFO",
                        ));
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
                    found = Some(out);
                }
            }
            if tar.into_inner().limit() == 0 {
                return Err(unreadable(format!(
                    "the sdist inflates to more than {limit} bytes"
                )));
            }
            found.ok_or_else(|| {
                TypeError::new(
                    "pypi.missing_metadata",
                    "the sdist has no <name>-<version>/PKG-INFO",
                )
            })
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
    fn filenames_hold_only_addressable_characters() {
        for good in [
            "acme-1.0+local.7-py3-none-any.whl",
            "acme-1!2.0-py3-none-any.whl",
            "acme-1.0-1b-py3-none-any.whl",
        ] {
            assert!(parse_filename(good).is_ok(), "{good}");
        }
        for bad in [
            "acme-1.0 x.tar.gz",
            "acme-1.0%2B1.tar.gz",
            "acme-1.0#x.tar.gz",
            "acme-1.0?.tar.gz",
            "acmé-1.0.tar.gz",
            "acme-1.0-x1-py3-none-any.whl",
        ] {
            assert_eq!(
                parse_filename(bad).map_err(|e| e.code),
                Err("pypi.invalid_filename".into()),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_the_first_header() {
        let m = Metadata::parse("\u{feff}Metadata-Version: 2.1\nName: acme\n");
        assert_eq!(m.get("Metadata-Version"), Some("2.1"));
    }

    #[cfg(feature = "fixtures")]
    mod archives {
        use super::super::*;
        use crate::fixture::{Dist, zip};
        use flate2::Compression;
        use flate2::write::GzEncoder;

        fn wheel_meta(bytes: Vec<u8>) -> Result<Vec<u8>, TypeError> {
            read_metadata(Kind::Wheel, &ArchiveReader::from_bytes(bytes))
        }

        fn at(hay: &[u8], needle: &[u8]) -> usize {
            hay.windows(needle.len())
                .position(|w| w == needle)
                .expect("needle")
        }

        /// The central directory entry of `name` in a fixture zip.
        fn cd_entry(z: &[u8], name: &str) -> usize {
            let mut from = 0;
            loop {
                let i = from + at(&z[from..], &[0x50, 0x4b, 0x01, 0x02]);
                let n = u16::from_le_bytes([z[i + 28], z[i + 29]]) as usize;
                if &z[i + 46..i + 46 + n] == name.as_bytes() {
                    return i;
                }
                from = i + 4;
            }
        }

        #[test]
        fn a_member_failing_its_crc_is_refused() {
            let mut w = Dist::new("acme", "1.0").wheel();
            let i = at(&w, b"Summary: A test");
            w[i] = b's';
            let e = wheel_meta(w).unwrap_err();
            assert!(e.message.contains("CRC-32"), "{}", e.message);
        }

        #[test]
        fn a_local_header_naming_another_file_is_refused() {
            let mut w = Dist::new("acme", "1.0").wheel();
            // The first occurrence is the local header's name.
            let i = at(&w, b"dist-info/METADATA");
            w[i + 17] = b'B';
            let e = wheel_meta(w).unwrap_err();
            assert!(e.message.contains("names another file"), "{}", e.message);
        }

        #[test]
        fn a_compressed_size_beyond_the_member_is_refused_before_reading() {
            let mut w = Dist::new("acme", "1.0").wheel();
            let i = cd_entry(&w, "acme-1.0.dist-info/METADATA");
            let size = u32::from_le_bytes([w[i + 24], w[i + 25], w[i + 26], w[i + 27]]);
            w[i + 20..i + 24].copy_from_slice(&(size + 40).to_le_bytes());
            let e = wheel_meta(w).unwrap_err();
            assert!(e.message.contains("compressed larger"), "{}", e.message);
        }

        #[test]
        fn the_end_record_is_the_one_its_comment_ends() {
            let mut w = Dist::new("acme", "1.0").wheel();
            let mut comment = vec![0x50, 0x4b, 0x05, 0x06];
            comment.extend_from_slice(&[0; 20]);
            let n = w.len();
            w[n - 2..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
            w.extend_from_slice(&comment);
            assert!(wheel_meta(w).is_ok());
        }

        #[test]
        fn a_directory_disagreeing_with_its_end_record_is_refused() {
            let mut w = Dist::new("acme", "1.0").wheel();
            let n = w.len();
            let count = u16::from_le_bytes([w[n - 12], w[n - 11]]);
            w[n - 12..n - 10].copy_from_slice(&(count + 1).to_le_bytes());
            let e = wheel_meta(w).unwrap_err();
            assert!(e.message.contains("end record"), "{}", e.message);
        }

        #[test]
        fn distinct_undecodable_names_are_not_duplicates() {
            let meta = Dist::new("acme", "1.0").metadata_text().into_bytes();
            let mut z = zip(&[
                ("Q1zz".into(), b"a".to_vec()),
                ("Q2zz".into(), b"b".to_vec()),
                ("acme-1.0.dist-info/METADATA".into(), meta),
            ]);
            for (from, to) in [(b"Q1zz", b"\xff\xffzz"), (b"Q2zz", b"\xfe\xfezz")] {
                while let Some(i) = z.windows(4).position(|w| w == from) {
                    z[i..i + 4].copy_from_slice(to);
                }
            }
            assert!(wheel_meta(z).is_ok());
        }

        fn tar_gz(members: &mut [(&str, &mut dyn std::io::Read, u64)]) -> Vec<u8> {
            let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
            for (path, data, size) in members {
                let mut h = tar::Header::new_gnu();
                h.set_size(*size);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, path, &mut **data).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap()
        }

        #[test]
        fn a_second_top_level_pkg_info_is_refused() {
            let one = Dist::new("acme", "1.0").metadata_text();
            let two = Dist::new("acme", "1.0").requires("evil").metadata_text();
            let gz = tar_gz(&mut [
                ("acme-1.0/PKG-INFO", &mut one.as_bytes(), one.len() as u64),
                ("other/PKG-INFO", &mut two.as_bytes(), two.len() as u64),
            ]);
            let e = read_metadata(Kind::Sdist, &ArchiveReader::from_bytes(gz)).unwrap_err();
            assert_eq!(e.code, "pypi.ambiguous_metadata");
        }

        #[test]
        fn an_sdist_inflating_far_beyond_its_size_is_refused() {
            let meta = Dist::new("acme", "1.0").metadata_text();
            let big = MIN_UNPACKED + (16 << 20);
            let gz = tar_gz(&mut [
                ("acme-1.0/PKG-INFO", &mut meta.as_bytes(), meta.len() as u64),
                ("acme-1.0/zeros", &mut std::io::repeat(0).take(big), big),
            ]);
            assert!((gz.len() as u64) * MAX_RATIO < MIN_UNPACKED);
            let e = read_metadata(Kind::Sdist, &ArchiveReader::from_bytes(gz)).unwrap_err();
            assert_eq!(e.code, "pypi.unreadable_archive", "{}", e.message);
        }
    }

    #[test]
    fn pkg_info_is_top_level_only() {
        assert!(pkg_info_path("acme-1.0/PKG-INFO"));
        assert!(pkg_info_path("./acme-1.0/PKG-INFO"));
        assert!(!pkg_info_path("PKG-INFO"));
        assert!(!pkg_info_path("acme-1.0/src/acme.egg-info/PKG-INFO"));
    }
}
