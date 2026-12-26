//! Feed refreshes: an operator lists feed URLs (an osv.dev ecosystem dump
//! such as `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`,
//! the ossf/malicious-packages archive
//! `https://github.com/ossf/malicious-packages/archive/refs/heads/main.tar.gz`,
//! or a single `.json` entry or array), and each refresh replaces the
//! adapter's `feeds/` directory with their OSV entries. Nothing is
//! fetched unless a URL is configured; tests serve fixture feeds from
//! 127.0.0.1 and never reach the internet.
//!
//! Archives are read with bounds: entries above 16 MiB, archives above
//! 2 GiB, and a refresh unpacking more than 8 GiB or 4 million entries in
//! all are refused; only `*.json` entries are kept, flattened into one
//! directory per feed.

use openseat_archive::Go;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const MAX_ENTRY: u64 = 16 << 20;
const MAX_ARCHIVE: u64 = 2 << 30;

/// What one refresh may still write: unpacked bytes and entries across
/// every feed (review F12: an archive of many small entries is bounded
/// too, not only each entry).
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub bytes: u64,
    pub entries: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: 8 << 30,
            entries: 4_000_000,
        }
    }
}

impl Budget {
    /// Takes one entry of `len` bytes, or refuses the refresh.
    fn take(&mut self, len: usize) -> Result<(), String> {
        let len = len as u64;
        if self.entries == 0 || len > self.bytes {
            return Err(
                "the feeds unpack to more than a refresh allows (8 GiB, 4 million entries)"
                    .to_owned(),
            );
        }
        self.entries -= 1;
        self.bytes -= len;
        Ok(())
    }
}

/// Checks a feed source as `fetch` will read it: an `http(s)://` or
/// `file://` URL or an absolute path, naming a `.zip`, `.tar.gz`, `.tgz`
/// or `.json` file.
pub fn check_source(source: &str) -> Result<(), String> {
    let path = source.split(['?', '#']).next().unwrap_or(source);
    let scheme_ok = ["http://", "https://", "file://"]
        .iter()
        .any(|p| source.starts_with(p))
        || source.starts_with('/');
    if !scheme_ok {
        return Err(format!(
            "`{source}`: a feed is an http(s):// or file:// URL, or an absolute path"
        ));
    }
    if ![".zip", ".tar.gz", ".tgz", ".json"]
        .iter()
        .any(|x| path.ends_with(x))
    {
        return Err(format!(
            "`{source}`: a feed is a .zip, .tar.gz, .tgz or .json file"
        ));
    }
    Ok(())
}

/// The directory under the database directory that refreshes own.
pub const FEEDS_DIR: &str = "feeds";

fn agent() -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(600)))
        .build()
        .into()
}

/// A file name for entry `i` of a feed: its own base name, made safe.
fn entry_name(i: usize, path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or("entry.json");
    let safe: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{i:06}-{safe}")
}

fn bounded(mut r: impl Read, max: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    r.by_ref()
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("reading: {e}"))?;
    if out.len() as u64 > max {
        return Err(format!("an entry is larger than {max} bytes"));
    }
    Ok(out)
}

/// The JSON entries of a `.tar.gz` archive.
fn untar(file: std::fs::File, dest: &Path, budget: &mut Budget) -> Result<usize, String> {
    let mut n = 0;
    openseat_archive::members(file, usize::MAX, MAX_ARCHIVE, |entry| {
        if !entry.header().entry_type().is_file() {
            return Ok(Go::On);
        }
        let path = entry
            .path()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        if !path.ends_with(".json") {
            return Ok(Go::On);
        }
        let bytes = bounded(&mut *entry, MAX_ENTRY)?;
        budget.take(bytes.len())?;
        std::fs::write(dest.join(entry_name(n, &path)), bytes)
            .map_err(|e| format!("writing: {e}"))?;
        n += 1;
        Ok(Go::On)
    })
    .map_err(|e| format!("tar: {}", e.why))?;
    Ok(n)
}

fn u16_at(b: &[u8], at: usize) -> Result<usize, String> {
    b.get(at..at + 2)
        .map(|s| usize::from(u16::from_le_bytes([s[0], s[1]])))
        .ok_or_else(|| "zip: truncated".to_owned())
}

fn u32_at(b: &[u8], at: usize) -> Result<u64, String> {
    b.get(at..at + 4)
        .map(|s| u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        .ok_or_else(|| "zip: truncated".to_owned())
}

/// The JSON entries of a `.zip` archive (stored or deflated; no zip64),
/// read from its central directory.
fn unzip(mut file: std::fs::File, dest: &Path, budget: &mut Budget) -> Result<usize, String> {
    let io = |e: std::io::Error| format!("zip: {e}");
    let len = file.seek(SeekFrom::End(0)).map_err(io)?;
    let tail_len = len.min(65_536 + 22);
    file.seek(SeekFrom::Start(len - tail_len)).map_err(io)?;
    let mut tail = Vec::new();
    file.by_ref()
        .take(tail_len)
        .read_to_end(&mut tail)
        .map_err(io)?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or("zip: no end of central directory")?;
    let count = u16_at(&tail, eocd + 10)?;
    let cd_size = u32_at(&tail, eocd + 12)?;
    let cd_offset = u32_at(&tail, eocd + 16)?;
    if cd_offset == 0xffff_ffff || count == 0xffff {
        return Err("zip: zip64 archives are not supported".to_owned());
    }
    file.seek(SeekFrom::Start(cd_offset)).map_err(io)?;
    let mut cd = Vec::new();
    file.by_ref()
        .take(cd_size)
        .read_to_end(&mut cd)
        .map_err(io)?;
    let mut at = 0;
    let mut n = 0;
    for _ in 0..count {
        if u32_at(&cd, at)? != 0x0201_4b50 {
            return Err("zip: bad central directory".to_owned());
        }
        let method = u16_at(&cd, at + 10)?;
        let compressed = u32_at(&cd, at + 20)?;
        let size = u32_at(&cd, at + 24)?;
        let name_len = u16_at(&cd, at + 28)?;
        let extra_len = u16_at(&cd, at + 30)?;
        let comment_len = u16_at(&cd, at + 32)?;
        let local = u32_at(&cd, at + 42)?;
        let name = String::from_utf8_lossy(
            cd.get(at + 46..at + 46 + name_len)
                .ok_or("zip: truncated")?,
        )
        .into_owned();
        at += 46 + name_len + extra_len + comment_len;
        if !name.ends_with(".json") || name.ends_with('/') {
            continue;
        }
        if size > MAX_ENTRY {
            return Err(format!("zip: {name} is larger than {MAX_ENTRY} bytes"));
        }
        let mut head = [0u8; 30];
        file.seek(SeekFrom::Start(local)).map_err(io)?;
        file.read_exact(&mut head).map_err(io)?;
        if u32_at(&head, 0)? != 0x0403_4b50 {
            return Err("zip: bad local header".to_owned());
        }
        let skip = u16_at(&head, 26)? + u16_at(&head, 28)?;
        file.seek(SeekFrom::Current(skip as i64)).map_err(io)?;
        let raw = (&mut file).take(compressed);
        let bytes = match method {
            0 => bounded(raw, MAX_ENTRY)?,
            8 => bounded(flate2::read::DeflateDecoder::new(raw), MAX_ENTRY)?,
            m => return Err(format!("zip: {name} uses compression method {m}")),
        };
        budget.take(bytes.len())?;
        std::fs::write(dest.join(entry_name(n, &name)), bytes)
            .map_err(|e| format!("writing: {e}"))?;
        n += 1;
    }
    Ok(n)
}

/// Unpacks `file` (named like `source`) into `dest` by its kind.
fn unpack(
    source: &str,
    file: std::fs::File,
    dest: &Path,
    budget: &mut Budget,
) -> Result<usize, String> {
    let path = source.split(['?', '#']).next().unwrap_or(source);
    if path.ends_with(".zip") {
        unzip(file, dest, budget)
    } else if path.ends_with(".tar.gz") || path.ends_with(".tgz") {
        untar(file, dest, budget)
    } else if path.ends_with(".json") {
        let bytes = bounded(file, MAX_ENTRY)?;
        budget.take(bytes.len())?;
        std::fs::write(dest.join(entry_name(0, path)), bytes)
            .map_err(|e| format!("writing: {e}"))?;
        Ok(1)
    } else {
        Err(format!(
            "{source}: a feed is a .zip, .tar.gz, .tgz or .json URL"
        ))
    }
}

/// Fetches one feed (`http(s)://…`, `file://…` or a local path) into
/// `dest`; returns how many entries it holds.
pub fn fetch(source: &str, dest: &Path) -> Result<usize, String> {
    fetch_within(source, dest, &mut Budget::default())
}

/// [`fetch`], drawing on `budget`.
pub fn fetch_within(source: &str, dest: &Path, budget: &mut Budget) -> Result<usize, String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("creating {}: {e}", dest.display()))?;
    if source.starts_with("http://") || source.starts_with("https://") {
        let mut resp = agent()
            .get(source)
            .call()
            .map_err(|e| format!("{source}: {e}"))?;
        let status = resp.status().as_u16();
        if status >= 300 {
            return Err(format!("{source}: answered {status}"));
        }
        // Beside what is unpacked of it: the system's `/tmp` need not be there.
        let mut spool = tempfile::tempfile_in(dest)
            .map_err(|e| format!("a temporary file in {}: {e}", dest.display()))?;
        let mut body = resp.body_mut().with_config().limit(MAX_ARCHIVE).reader();
        std::io::copy(&mut body, &mut spool).map_err(|e| format!("{source}: {e}"))?;
        spool
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("spooling: {e}"))?;
        return unpack(source, spool, dest, budget);
    }
    let path = PathBuf::from(source.strip_prefix("file://").unwrap_or(source));
    let file = std::fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    unpack(&path.to_string_lossy(), file, dest, budget)
}

/// Puts the previous data back when a refresh stopped between its two
/// renames (`feeds/` gone, `.feeds-old` still there): otherwise the next
/// load would skip the hidden directory and read no feed data.
pub fn recover(db_dir: &Path) -> Result<(), String> {
    let current = db_dir.join(FEEDS_DIR);
    let old = db_dir.join(".feeds-old");
    if !current.exists() && old.exists() {
        std::fs::rename(&old, &current).map_err(|e| format!("restoring feeds: {e}"))?;
        tracing::warn!(dir = %db_dir.display(), "restored the feed data an interrupted refresh left aside");
    }
    Ok(())
}

/// Fetches every feed into a fresh directory and swaps it in as
/// `<db_dir>/feeds` (a reader never sees half a refresh: the database is
/// read after the swap). All feeds or none: a failing feed keeps the
/// previous data. Refreshes of one `db_dir` (replicas or processes
/// sharing it) take turns under `<db_dir>/.refresh.lock`.
pub fn refresh(db_dir: &Path, feeds: &[String]) -> Result<usize, String> {
    refresh_within(db_dir, feeds, Budget::default())
}

/// [`refresh`] within `budget`.
pub fn refresh_within(
    db_dir: &Path,
    feeds: &[String],
    mut budget: Budget,
) -> Result<usize, String> {
    std::fs::create_dir_all(db_dir).map_err(|e| format!("creating {}: {e}", db_dir.display()))?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(db_dir.join(".refresh.lock"))
        .map_err(|e| format!("locking {}: {e}", db_dir.display()))?;
    lock.lock()
        .map_err(|e| format!("locking {}: {e}", db_dir.display()))?;
    recover(db_dir)?;
    let next = db_dir.join(".feeds-next");
    let old = db_dir.join(".feeds-old");
    let _ = std::fs::remove_dir_all(&next);
    let _ = std::fs::remove_dir_all(&old);
    let mut total = 0;
    for (i, url) in feeds.iter().enumerate() {
        total += fetch_within(url, &next.join(format!("feed-{i}")), &mut budget)?;
    }
    let current = db_dir.join(FEEDS_DIR);
    if current.exists() {
        std::fs::rename(&current, &old).map_err(|e| format!("swapping feeds: {e}"))?;
    }
    if let Err(e) = std::fs::rename(&next, &current) {
        // Put the previous data back rather than leave none.
        if old.exists() {
            let _ = std::fs::rename(&old, &current);
        }
        return Err(format!("swapping feeds: {e}"));
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A zip of `(name, bytes, deflate?)` entries, written by hand.
    pub(crate) fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in entries {
            let body = if *deflate {
                let mut e =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            };
            let offset = out.len() as u32;
            let method: u16 = if *deflate { 8 } else { 0 };
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend([20, 0, 0, 0]);
            out.extend(method.to_le_bytes());
            out.extend([0; 8]); // time, date, crc (not checked)
            out.extend((body.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(&body);
            cd.extend(0x0201_4b50u32.to_le_bytes());
            cd.extend([20, 0, 20, 0, 0, 0]);
            cd.extend(method.to_le_bytes());
            cd.extend([0; 8]);
            cd.extend((body.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0; 12]);
            cd.extend(offset.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend(&cd);
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    pub(crate) fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (path, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, path, *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn archives_unpack_their_json_entries() {
        let dir = tempfile::tempdir().unwrap();
        let z = dir.path().join("all.zip");
        std::fs::write(
            &z,
            zip(&[
                ("GHSA-1.json", br#"{"id":"GHSA-1"}"#, true),
                ("PYSEC-1.json", br#"{"id":"PYSEC-1"}"#, false),
                ("README.md", b"x", false),
            ]),
        )
        .unwrap();
        let out = dir.path().join("z");
        assert_eq!(fetch(z.to_str().unwrap(), &out).unwrap(), 2);
        let t = dir.path().join("main.tar.gz");
        std::fs::write(
            &t,
            tar_gz(&[
                (
                    "malicious-packages-main/osv/malicious/npm/x/MAL-1.json",
                    br#"{"id":"MAL-1"}"#,
                ),
                ("malicious-packages-main/README.md", b"x"),
            ]),
        )
        .unwrap();
        let out = dir.path().join("t");
        assert_eq!(fetch(&format!("file://{}", t.display()), &out).unwrap(), 1);
        let names: Vec<String> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["000000-MAL-1.json"]);
        assert!(fetch("ftp://x/y.bin", &out).is_err());
    }

    /// A name is taken into memory whole before its member is seen: one
    /// longer than any path ends the reading.
    #[test]
    fn an_archive_with_a_very_long_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path().join("long.tar.gz");
        std::fs::write(&t, tar_gz(&[(&"x".repeat(300_000), b"")])).unwrap();
        let e = fetch(t.to_str().unwrap(), &dir.path().join("t")).unwrap_err();
        assert!(e.contains("headers"), "{e}");
    }

    /// Review F12: a refresh's entries and bytes are bounded across every
    /// archive, not only per entry.
    #[test]
    fn unpacking_is_bounded_in_total() {
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path().join("many.tar.gz");
        let entries: Vec<(String, Vec<u8>)> = (0..5)
            .map(|i| (format!("x/MAL-{i}.json"), vec![b' '; 100]))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        std::fs::write(&t, tar_gz(&refs)).unwrap();
        let src = t.to_str().unwrap();
        let few = Budget {
            bytes: u64::MAX,
            entries: 4,
        };
        assert!(fetch_within(src, &dir.path().join("a"), &mut { few }).is_err());
        let small = Budget {
            bytes: 450,
            entries: 100,
        };
        assert!(fetch_within(src, &dir.path().join("b"), &mut { small }).is_err());
        let enough = Budget {
            bytes: 500,
            entries: 5,
        };
        assert_eq!(
            fetch_within(src, &dir.path().join("c"), &mut { enough }).unwrap(),
            5
        );
    }

    /// Review F23: a refresh with one failing feed keeps the previous
    /// data; a refresh cut between its renames is recovered (F2); `check`
    /// refuses sources `fetch` cannot read (F32).
    #[test]
    fn a_failed_refresh_keeps_the_previous_data() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        let good = dir.path().join("good.json");
        std::fs::write(&good, br#"{"id":"MAL-1"}"#).unwrap();
        let good = good.to_str().unwrap().to_owned();
        assert_eq!(refresh(&db, std::slice::from_ref(&good)).unwrap(), 1);
        let first = db.join(FEEDS_DIR).join("feed-0").join("000000-good.json");
        assert!(first.exists());
        let missing = dir.path().join("missing.json").to_str().unwrap().to_owned();
        assert!(refresh(&db, &[good.clone(), missing]).is_err());
        assert!(first.exists(), "the previous data stays");
        assert!(
            !db.join(FEEDS_DIR).join("feed-1").exists(),
            "nothing half-swapped"
        );
        // Cut between the renames: feeds/ moved aside, nothing in place.
        std::fs::rename(db.join(FEEDS_DIR), db.join(".feeds-old")).unwrap();
        recover(&db).unwrap();
        assert!(first.exists(), "restored");
        assert!(check_source(&good).is_ok());
        assert!(check_source("https://x/all.zip?sig=1").is_ok());
        assert!(check_source("htps://x/all.zip").is_err());
        assert!(check_source("https://x/all.rar").is_err());
        assert!(check_source("relative/all.zip").is_err());
    }
}
