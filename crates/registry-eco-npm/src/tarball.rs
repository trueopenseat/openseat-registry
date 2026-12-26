//! npm package tarballs: a gzipped tar whose single top-level directory
//! (`package/` from every current npm) holds `package.json`. Read without
//! extracting or running anything (INV-2); every read is bounded.

use openseat_archive::{Go, Refused};
use registry_repo::types::{ArchiveReader, TypeError};
use serde_json::{Map, Value};
use std::hash::BuildHasher as _;
use std::io::Read;

/// The largest `package.json` read: the upstream codec's limit on a
/// version's manifest, so a hosted packument's versions are no bigger
/// than a proxied one's (code review 8.1: memory).
pub const MAX_MANIFEST: u64 = 256 << 10;
/// Most entries walked.
const MAX_ENTRIES: usize = 200_000;
/// Most bytes inflated while walking a tarball.
const MAX_UNPACKED: u64 = 2 << 30;
/// A tarball may always inflate to this much, whatever its ratio.
const MIN_UNPACKED: u64 = 256 << 20;
/// Above [`MIN_UNPACKED`], a tarball inflates to at most this many times
/// its size (a gzip bomb is refused before it costs gigabytes).
const MAX_RATIO: u64 = 200;

/// What a tarball holds, as the registry renders it.
#[derive(Clone, Debug, PartialEq)]
pub struct Package {
    /// `package.json`, a JSON object.
    pub manifest: Map<String, Value>,
    /// Regular files in the package.
    pub file_count: u64,
    /// Their bytes, unpacked.
    pub unpacked_size: u64,
    /// A top-level `binding.gyp`: npm runs `node-gyp rebuild` at install
    /// when the package names no install script of its own.
    pub binding_gyp: bool,
}

fn unreadable(e: impl std::fmt::Display) -> TypeError {
    TypeError::new(
        "npm.not_a_tarball",
        format!("the file is not a gzipped tar: {e}"),
    )
}

/// The entry's path below its top-level directory, with that directory:
/// `("package", "package.json")`. `./` and a trailing `/` are tolerated.
fn split_top(path: &str) -> Option<(&str, &str)> {
    let p = path.strip_prefix("./").unwrap_or(path);
    let p = p.strip_suffix('/').unwrap_or(p);
    p.split_once('/').filter(|(top, _)| !top.is_empty())
}

/// Reads a tarball's `package.json` and counts its files.
pub fn read(a: &ArchiveReader) -> Result<Package, TypeError> {
    let limit = a
        .size()
        .saturating_mul(MAX_RATIO)
        .clamp(MIN_UNPACKED, MAX_UNPACKED);
    // (top directory, bytes) of each `<top>/package.json`, as many as it
    // takes to see that there are too many: two under `package/`, and two
    // elsewhere.
    let mut manifests: Vec<(String, Vec<u8>)> = Vec::new();
    // The top directories with a `binding.gyp`, by hash: a name can be
    // thousands of bytes, and there can be as many as members.
    let mut gyp_tops: std::collections::HashSet<u64> = Default::default();
    let hash = std::hash::RandomState::new();
    let (mut file_count, mut unpacked_size) = (0u64, 0u64);
    // The type's own refusal, when it is one.
    let mut refusal: Option<TypeError> = None;
    let mut refuse = |code: &str, why: String| {
        refusal = Some(TypeError::new(code, why));
        Refused::from(String::new())
    };
    let unread = |e: std::io::Error| Refused::from(e.to_string());
    let walked = openseat_archive::members(a.stream(), MAX_ENTRIES, limit, |entry| {
        let is_file = entry.header().entry_type().is_file();
        if is_file {
            file_count += 1;
            unpacked_size = unpacked_size.saturating_add(entry.size());
        }
        let path = entry.path().map_err(unread)?.to_string_lossy().into_owned();
        // npm never packs such a path; a scanner that unpacks the
        // tarball would write it outside its directory.
        if path.starts_with(['/', '\\'])
            || path.split(['/', '\\']).any(|c| c == "..")
            || path.as_bytes().get(1) == Some(&b':')
        {
            let shown: String = path.chars().take(200).collect();
            return Err(refuse(
                "npm.unsafe_path",
                format!("the tarball holds the path `{shown}`, outside its directory"),
            ));
        }
        let Some((top, rest)) = split_top(&path) else {
            return Ok(Go::On);
        };
        match rest {
            "binding.gyp" if is_file => {
                gyp_tops.insert(hash.hash_one(top));
            }
            "package.json" => {
                if !is_file {
                    return Err(refuse(
                        "npm.bad_manifest",
                        "package.json is not a regular file".to_owned(),
                    ));
                }
                if entry.size() > MAX_MANIFEST {
                    return Err(refuse(
                        "npm.manifest_too_large",
                        format!("package.json is larger than {MAX_MANIFEST} bytes"),
                    ));
                }
                let under = |t: &str| t == "package";
                let like = manifests.iter().filter(|(t, _)| under(t) == under(top));
                if like.count() < 2 {
                    let mut out = Vec::new();
                    entry
                        .take(MAX_MANIFEST)
                        .read_to_end(&mut out)
                        .map_err(unread)?;
                    manifests.push((top.to_owned(), out));
                }
            }
            _ => {}
        }
        Ok(Go::On)
    });
    if let Err(e) = walked {
        return Err(refusal.unwrap_or_else(|| unreadable(e.why)));
    }
    // `package/` wins (every npm since 2012 packs there); else the one
    // top-level package.json there is. Two elsewhere are ambiguous, as is
    // the same path twice.
    let pick = |tops: &[&(String, Vec<u8>)]| -> Result<(String, Vec<u8>), TypeError> {
        match tops {
            [one] => Ok((*one).clone()),
            [] => Err(TypeError::new(
                "npm.missing_manifest",
                "the tarball has no package/package.json",
            )),
            _ => Err(TypeError::new(
                "npm.ambiguous_manifest",
                "the tarball has more than one top-level package.json",
            )),
        }
    };
    let under_package: Vec<&(String, Vec<u8>)> =
        manifests.iter().filter(|(t, _)| t == "package").collect();
    let (top, bytes) = if under_package.is_empty() {
        pick(&manifests.iter().collect::<Vec<_>>())?
    } else {
        pick(&under_package)?
    };
    let manifest: Map<String, Value> = match serde_json::from_slice(strip_bom(&bytes)) {
        Ok(Value::Object(m)) => m,
        Ok(_) => {
            return Err(TypeError::new(
                "npm.bad_manifest",
                "package.json is not a JSON object",
            ));
        }
        Err(e) => {
            return Err(TypeError::new(
                "npm.bad_manifest",
                format!("package.json is not JSON: {e}"),
            ));
        }
    };
    Ok(Package {
        manifest,
        file_count,
        unpacked_size,
        binding_gyp: gyp_tops.contains(&hash.hash_one(top.as_str())),
    })
}

fn strip_bom(b: &[u8]) -> &[u8] {
    b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b)
}

#[cfg(all(test, feature = "fixtures"))]
mod tests {
    use super::*;
    use crate::fixture::{tgz, tgz_zeros};

    #[test]
    fn package_json_is_read_from_the_top_directory() {
        let manifest = br#"{"name":"a","version":"1.0.0"}"#.to_vec();
        let index = b"module.exports = 1;\n".to_vec();
        let size = (manifest.len() + index.len() + 2) as u64;
        let bytes = tgz(&[
            ("package/package.json", manifest),
            ("package/index.js", index),
            ("package/binding.gyp", b"{}".to_vec()),
        ]);
        let p = read(&ArchiveReader::from_bytes(bytes)).unwrap();
        assert_eq!(p.manifest["name"], "a");
        assert_eq!((p.file_count, p.unpacked_size), (3, size));
        assert!(p.binding_gyp);
        // Another top directory is read when it is the only one.
        let legacy = tgz(&[("node-a/package.json", br#"{"name":"a"}"#.to_vec())]);
        assert!(
            !read(&ArchiveReader::from_bytes(legacy))
                .unwrap()
                .binding_gyp
        );
    }

    #[test]
    fn bad_tarballs_are_refused() {
        let code = |b: Vec<u8>| read(&ArchiveReader::from_bytes(b)).unwrap_err().code;
        assert_eq!(code(b"not gzip".to_vec()), "npm.not_a_tarball");
        assert_eq!(
            code(tgz(&[("package/index.js", b"x".to_vec())])),
            "npm.missing_manifest"
        );
        assert_eq!(
            code(tgz(&[
                ("a/package.json", b"{}".to_vec()),
                ("b/package.json", b"{}".to_vec())
            ])),
            "npm.ambiguous_manifest"
        );
        assert_eq!(
            code(tgz(&[
                ("package/package.json", b"{}".to_vec()),
                ("package/package.json", b"{}".to_vec())
            ])),
            "npm.ambiguous_manifest"
        );
        assert_eq!(
            code(tgz(&[("package/package.json", b"[1]".to_vec())])),
            "npm.bad_manifest"
        );
        assert_eq!(
            code(tgz(&[("package/package.json", b"{".to_vec())])),
            "npm.bad_manifest"
        );
        let big = vec![b' '; (MAX_MANIFEST + 1) as usize];
        assert_eq!(
            code(tgz(&[("package/package.json", big)])),
            "npm.manifest_too_large"
        );
        // Above the codec's 256 KiB a version's manifest is refused, as a
        // proxied one is dropped.
        assert_eq!(
            code(tgz(&[("package/package.json", vec![b' '; 300 << 10])])),
            "npm.manifest_too_large"
        );
        // Paths that climb out of the package, whatever the manifest.
        for bad in [
            "../package.json",
            "/package.json",
            "package/../../x",
            "C:/package.json",
        ] {
            let mut h = tar::Header::new_ustar();
            h.as_old_mut().name[..bad.len()].copy_from_slice(bad.as_bytes());
            h.set_size(2);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            b.append(&h, &b"{}"[..]).unwrap();
            let bytes = b.into_inner().unwrap().finish().unwrap();
            assert_eq!(code(bytes), "npm.unsafe_path", "{bad}");
        }
        // A gzip bomb stops at the inflate limit.
        let bomb = tgz_zeros("package/zero", MIN_UNPACKED + (16 << 20));
        assert!((bomb.len() as u64) * MAX_RATIO < MIN_UNPACKED);
        assert_eq!(code(bomb), "npm.not_a_tarball");
    }
}
