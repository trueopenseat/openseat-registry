//! `archive.*`: the script's only view of an upload, read by the host over
//! ranged reads (host-api-v1 Host functions; E04 R2). The script never
//! sees bytes (Starlark has none): it gets the member list, members that
//! are UTF-8 text, and digests the host computes. Nothing is extracted or
//! executed (INV-2), and member names are only text: `../x` is listed as
//! it is and never resolved against anything.
//!
//! One [`Archive`] serves one call: its index (the member list) is built at
//! most once per call, and each walk stops as soon as it has what it was
//! asked for, so a script that reads one member near the front of a large
//! archive never reads the rest. `.tar.gz` is a stream and is walked from
//! the front; zip is read through its central directory, member by member.
//! Every byte the host inflates or copies for the script is charged to the
//! call's `read` limit.

use flate2::read::{DeflateDecoder, GzDecoder};
use openseat_starlark_host::HostFault;
use registry_repo::types::ArchiveReader;
use serde_json::{Value, json};
use sha2::Digest as _;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::Read;
use std::rc::Rc;
use std::sync::Arc;

/// Most members of an archive, and most bytes unpacked by one walk.
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_UNPACKED: u64 = 256 << 20;
/// Most bytes `archive.read` returns.
pub const MAX_READ: u64 = 1 << 20;
/// Most bytes of a zip central directory.
const MAX_CENTRAL_DIRECTORY: u64 = 16 << 20;

/// Counts bytes read for the script; an error ends the call.
pub trait Charge {
    fn read(&mut self, bytes: u64) -> Result<(), HostFault>;
}

/// No charging (tests).
#[cfg(test)]
pub struct Free;

#[cfg(test)]
impl Charge for Free {
    fn read(&mut self, _bytes: u64) -> Result<(), HostFault> {
        Ok(())
    }
}

/// One member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    pub kind: &'static str,
    /// Unix permission bits, when the archive records them.
    pub mode: u32,
    /// A symbolic link's target.
    pub link: Option<String>,
}

impl Entry {
    pub fn to_json(&self) -> Value {
        json!({ "path": self.path, "size": self.size, "type": self.kind })
    }
}

/// Why a walk ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Every member was walked.
    Complete,
    /// The visitor stopped it.
    Stopped,
    /// The archive could not be read on, or passed a bound.
    Error,
}

/// What the visitor asks next.
enum Step {
    Next,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    TarGz,
    Zip,
}

/// A zip member, as its central directory gives it.
#[derive(Clone, Debug)]
struct ZipMember {
    entry: Entry,
    method: u16,
    encrypted: bool,
    compressed: u64,
    crc: u32,
    local_offset: u64,
}

/// One call's view of the upload.
pub struct Archive {
    reader: ArchiveReader,
    format: Option<Option<Format>>,
    zip: Option<Option<Arc<Vec<ZipMember>>>>,
    /// The whole member list, once a call asked for it.
    index: Option<Option<Arc<Vec<Entry>>>>,
}

/// Bytes counted as they are inflated; a refused charge stops the reader.
struct Counted<'c, R> {
    inner: R,
    charge: &'c mut dyn Charge,
    fault: Rc<RefCell<Option<HostFault>>>,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0
            && let Err(f) = self.charge.read(n as u64)
        {
            *self.fault.borrow_mut() = Some(f);
            return Err(std::io::Error::other("read limit"));
        }
        Ok(n)
    }
}

/// Gives at most `left` bytes of `inner`, and records whether `inner` had
/// more: a stream cut at a header boundary otherwise reads as a complete
/// archive.
struct Capped<R> {
    inner: R,
    left: u64,
    over: Rc<Cell<bool>>,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            if !buf.is_empty() && self.inner.read(&mut [0u8; 1])? > 0 {
                self.over.set(true);
            }
            return Ok(0);
        }
        let n = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..n])?;
        self.left -= n as u64;
        Ok(n)
    }
}

fn tar_kind(t: tar::EntryType) -> &'static str {
    if t.is_file() {
        "file"
    } else if t.is_dir() {
        "dir"
    } else if t.is_symlink() || t.is_hard_link() {
        "link"
    } else {
        "other"
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Reads exactly `len` bytes at `offset`; `None` when the archive is
/// shorter or unreadable.
fn read_exact_at(reader: &ArchiveReader, offset: u64, len: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let n = reader.read_at(offset + got as u64, &mut out[got..]).ok()?;
        if n == 0 {
            return None;
        }
        got += n;
    }
    Some(out)
}

impl Archive {
    pub fn new(reader: ArchiveReader) -> Self {
        Self {
            reader,
            format: None,
            zip: None,
            index: None,
        }
    }

    /// `archive.format`: `"tar.gz"`, `"zip"`, or `None` for anything else.
    pub fn format_name(&mut self) -> Option<&'static str> {
        self.format().map(|f| match f {
            Format::TarGz => "tar.gz",
            Format::Zip => "zip",
        })
    }

    fn format(&mut self) -> Option<Format> {
        if let Some(f) = self.format {
            return f;
        }
        let head = read_exact_at(&self.reader, 0, 4);
        let f = match head.as_deref() {
            Some([0x1f, 0x8b, _, _]) => Some(Format::TarGz),
            Some([b'P', b'K', 3, 4]) | Some([b'P', b'K', 5, 6]) => Some(Format::Zip),
            _ => None,
        };
        self.format = Some(f);
        f
    }

    /// Walks members in archive order until `visit` stops or the archive
    /// ends. `inflate` lowers the bytes one walk may unpack below
    /// [`MAX_UNPACKED`]: past it the walk ends with [`End::Error`].
    fn walk(
        &mut self,
        inflate: u64,
        charge: &mut dyn Charge,
        visit: &mut dyn FnMut(&Entry, &mut dyn Read) -> Step,
    ) -> Result<End, HostFault> {
        match self.format() {
            None => Ok(End::Error),
            Some(Format::TarGz) => self.walk_tar(inflate, charge, visit),
            Some(Format::Zip) => self.walk_zip(inflate, charge, visit),
        }
    }

    fn walk_tar(
        &mut self,
        inflate: u64,
        charge: &mut dyn Charge,
        visit: &mut dyn FnMut(&Entry, &mut dyn Read) -> Step,
    ) -> Result<End, HostFault> {
        let fault = Rc::new(RefCell::new(None));
        let over = Rc::new(Cell::new(false));
        let gz = Capped {
            inner: GzDecoder::new(self.reader.stream()),
            left: inflate.min(MAX_UNPACKED),
            over: Rc::clone(&over),
        };
        let counted = Counted {
            inner: gz,
            charge,
            fault: Rc::clone(&fault),
        };
        let mut archive = tar::Archive::new(counted);
        let end = (|| {
            let Ok(entries) = archive.entries() else {
                return End::Error;
            };
            for (i, entry) in entries.enumerate() {
                if i >= MAX_ENTRIES {
                    return End::Error;
                }
                let Ok(mut entry) = entry else {
                    return End::Error;
                };
                let Ok(path) = entry.path() else {
                    return End::Error;
                };
                let path = path.to_string_lossy().into_owned();
                let header = entry.header();
                let Ok(size) = header.size() else {
                    return End::Error;
                };
                let kind = tar_kind(header.entry_type());
                let mode = header.mode().unwrap_or(0o644);
                let link = if header.entry_type().is_symlink() {
                    entry
                        .link_name()
                        .ok()
                        .flatten()
                        .map(|l| l.to_string_lossy().into_owned())
                } else {
                    None
                };
                let e = Entry {
                    path,
                    size,
                    kind,
                    mode,
                    link,
                };
                if let Step::Stop = visit(&e, &mut entry) {
                    return End::Stopped;
                }
            }
            if over.get() {
                // The members seen so far may not be all of them.
                End::Error
            } else {
                End::Complete
            }
        })();
        drop(archive);
        let fault = fault.borrow_mut().take();
        match fault {
            Some(f) => Err(f),
            None => Ok(end),
        }
    }

    /// The central directory, read once per call; `None` when it cannot
    /// be read or uses what this reader does not (zip64, several disks).
    fn zip_members(
        &mut self,
        charge: &mut dyn Charge,
    ) -> Result<Option<Arc<Vec<ZipMember>>>, HostFault> {
        if let Some(z) = &self.zip {
            return Ok(z.clone());
        }
        let members = self.read_central_directory(charge)?.map(Arc::new);
        self.zip = Some(members.clone());
        Ok(members)
    }

    fn read_central_directory(
        &self,
        charge: &mut dyn Charge,
    ) -> Result<Option<Vec<ZipMember>>, HostFault> {
        let size = self.reader.size();
        if size < 22 {
            return Ok(None);
        }
        let tail_len = size.min(22 + 0xFFFF);
        let tail_at = size - tail_len;
        let Some(tail) = read_exact_at(&self.reader, tail_at, tail_len as usize) else {
            return Ok(None);
        };
        charge.read(tail_len)?;
        let Some(eocd) = (0..=tail.len() - 22)
            .rev()
            .find(|&i| le32(&tail, i) == 0x0605_4b50)
        else {
            return Ok(None);
        };
        let e = &tail[eocd..];
        let (disk, cd_disk) = (le16(e, 4), le16(e, 6));
        let (here, total) = (le16(e, 8), le16(e, 10));
        let (cd_size, cd_offset) = (u64::from(le32(e, 12)), u64::from(le32(e, 16)));
        if disk != 0 || cd_disk != 0 || here != total || total == 0xFFFF {
            return Ok(None);
        }
        if cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF {
            return Ok(None);
        }
        if usize::from(total) > MAX_ENTRIES
            || cd_size > MAX_CENTRAL_DIRECTORY
            || cd_offset.saturating_add(cd_size) > tail_at + eocd as u64
        {
            return Ok(None);
        }
        let Some(cd) = read_exact_at(&self.reader, cd_offset, cd_size as usize) else {
            return Ok(None);
        };
        charge.read(cd_size)?;
        let mut out = Vec::with_capacity(usize::from(total));
        let mut at = 0usize;
        for _ in 0..total {
            if at + 46 > cd.len() || le32(&cd, at) != 0x0201_4b50 {
                return Ok(None);
            }
            let flags = le16(&cd, at + 8);
            let method = le16(&cd, at + 10);
            let crc = le32(&cd, at + 16);
            let compressed = u64::from(le32(&cd, at + 20));
            let size = u64::from(le32(&cd, at + 24));
            let (n, x, c) = (
                usize::from(le16(&cd, at + 28)),
                usize::from(le16(&cd, at + 30)),
                usize::from(le16(&cd, at + 32)),
            );
            let made_by_unix = le16(&cd, at + 4) >> 8 == 3;
            let external = le32(&cd, at + 38);
            let local_offset = u64::from(le32(&cd, at + 42));
            if compressed == 0xFFFF_FFFF || size == 0xFFFF_FFFF || local_offset == 0xFFFF_FFFF {
                return Ok(None);
            }
            let name_at = at + 46;
            if name_at + n + x + c > cd.len() {
                return Ok(None);
            }
            let path = String::from_utf8_lossy(&cd[name_at..name_at + n]).into_owned();
            let unix = if made_by_unix { external >> 16 } else { 0 };
            let kind = match unix & 0o170_000 {
                0o040_000 => "dir",
                0o120_000 => "link",
                0o100_000 => "file",
                0 if path.ends_with('/') => "dir",
                0 => "file",
                _ => "other",
            };
            out.push(ZipMember {
                entry: Entry {
                    path,
                    size,
                    kind,
                    mode: if unix == 0 { 0o644 } else { unix & 0o7777 },
                    link: None,
                },
                method,
                encrypted: flags & 1 != 0,
                compressed,
                crc,
                local_offset,
            });
            at = name_at + n + x + c;
        }
        Ok(Some(out))
    }

    /// A zip member's bytes, inflated, at most `max` of them; `None` when
    /// the member cannot be read (encrypted, an unknown method, a bad
    /// header, a CRC or size that does not match).
    fn zip_member_bytes(
        &self,
        m: &ZipMember,
        max: u64,
        charge: &mut dyn Charge,
    ) -> Result<Option<Vec<u8>>, HostFault> {
        if m.encrypted || !(m.method == 0 || m.method == 8) {
            return Ok(None);
        }
        let Some(h) = read_exact_at(&self.reader, m.local_offset, 30) else {
            return Ok(None);
        };
        if le32(&h, 0) != 0x0403_4b50 {
            return Ok(None);
        }
        let data_at = m.local_offset + 30 + u64::from(le16(&h, 26)) + u64::from(le16(&h, 28));
        if data_at.saturating_add(m.compressed) > self.reader.size() {
            return Ok(None);
        }
        let raw = self.reader.stream_from(data_at).take(m.compressed);
        let mut inner: Box<dyn Read> = if m.method == 8 {
            Box::new(DeflateDecoder::new(raw))
        } else {
            Box::new(raw)
        };
        // A member is read whole to check its CRC unless only its start
        // is wanted; never more than it declares (a bomb that lies about
        // its size stops at the declared size plus one byte).
        let want = m.entry.size.min(max);
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 << 10];
        let mut crc = flate2::Crc::new();
        let mut total = 0u64;
        loop {
            let n = match inner.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return Ok(None),
            };
            charge.read(n as u64)?;
            total += n as u64;
            if total > m.entry.size {
                return Ok(None);
            }
            crc.update(&buf[..n]);
            let room = want.saturating_sub(out.len() as u64) as usize;
            out.extend_from_slice(&buf[..n.min(room)]);
            if want < m.entry.size && out.len() as u64 >= want {
                return Ok(Some(out));
            }
        }
        if total != m.entry.size || crc.sum() != m.crc {
            return Ok(None);
        }
        Ok(Some(out))
    }

    fn walk_zip(
        &mut self,
        inflate: u64,
        charge: &mut dyn Charge,
        visit: &mut dyn FnMut(&Entry, &mut dyn Read) -> Step,
    ) -> Result<End, HostFault> {
        let Some(members) = self.zip_members(charge)? else {
            return Ok(End::Error);
        };
        let budget = inflate.min(MAX_UNPACKED);
        let declared: u64 = members.iter().map(|m| m.entry.size).sum();
        let mut unpacked = 0u64;
        for m in members.iter() {
            // A visitor that reads a member gets its bytes; one that only
            // looks at the entry costs nothing more.
            let mut lazy = LazyZip {
                archive: self,
                member: m,
                charge: &mut *charge,
                data: None,
                at: 0,
                fault: None,
                unpacked: &mut unpacked,
                budget,
            };
            let step = visit(&m.entry, &mut lazy);
            if let Some(f) = lazy.fault.take() {
                return Err(f);
            }
            if let Step::Stop = step {
                return Ok(End::Stopped);
            }
        }
        Ok(if declared > budget || unpacked > budget {
            End::Error
        } else {
            End::Complete
        })
    }

    /// Every member, in archive order; `None` when unreadable or past a
    /// bound. Built once per call.
    pub fn list(&mut self, charge: &mut dyn Charge) -> Result<Option<Arc<Vec<Entry>>>, HostFault> {
        if let Some(i) = &self.index {
            return Ok(i.clone());
        }
        let mut out = Vec::new();
        let end = if self.format() == Some(Format::Zip) {
            // The central directory is the index: no member is read.
            match self.zip_members(charge)? {
                Some(ms) => {
                    let declared: u64 = ms.iter().map(|m| m.entry.size).sum();
                    out = ms.iter().map(|m| m.entry.clone()).collect();
                    if declared > MAX_UNPACKED {
                        End::Error
                    } else {
                        End::Complete
                    }
                }
                None => End::Error,
            }
        } else {
            self.walk(MAX_UNPACKED, charge, &mut |e, _| {
                out.push(e.clone());
                Step::Next
            })?
        };
        let index = (end == End::Complete).then(|| Arc::new(out));
        self.index = Some(index.clone());
        Ok(index)
    }

    /// Members in archive order until the one at `until` (included), or
    /// `limit` of them, or the end: the early stop a type needs to read
    /// no further than a native type would. `End::Error` carries the
    /// members read before the archive could not be read on.
    pub fn entries(
        &mut self,
        limit: Option<usize>,
        until: Option<&str>,
        inflate: u64,
        charge: &mut dyn Charge,
    ) -> Result<(Vec<Entry>, &'static str), HostFault> {
        let mut out = Vec::new();
        let mut why = "complete";
        let end = self.walk(inflate, charge, &mut |e, _| {
            out.push(e.clone());
            if until.is_some_and(|u| u == e.path) {
                why = "until";
                return Step::Stop;
            }
            if limit.is_some_and(|l| out.len() >= l) {
                why = "limit";
                return Step::Stop;
            }
            Step::Next
        })?;
        Ok(match end {
            End::Complete => (out, "complete"),
            End::Stopped => (out, why),
            End::Error => (out, "error"),
        })
    }

    /// The first regular-file member at `path`: its bytes, at most `max`
    /// (`truncated` when it holds more); `None` when absent, not a regular
    /// file, or unreadable up to it.
    fn member(
        &mut self,
        path: &str,
        max: u64,
        inflate: u64,
        charge: &mut dyn Charge,
    ) -> Result<Option<(Vec<u8>, bool, Entry)>, HostFault> {
        // The index answers "absent" without a walk.
        if let Some(Some(i)) = &self.index
            && !i.iter().any(|e| e.path == path)
        {
            return Ok(None);
        }
        let mut found: Option<Option<(Vec<u8>, bool, Entry)>> = None;
        self.walk(inflate, charge, &mut |e, r| {
            if e.path != path {
                return Step::Next;
            }
            found = Some(if e.kind != "file" {
                None
            } else {
                let mut bytes = Vec::new();
                match r.take(max).read_to_end(&mut bytes) {
                    Ok(_) => {
                        let truncated = e.size > max;
                        Some((bytes, truncated, e.clone()))
                    }
                    Err(_) => None,
                }
            });
            Step::Stop
        })?;
        Ok(found.flatten())
    }

    /// `archive.read`: the text of the first regular file at `path`.
    /// Without `max`, a member over [`MAX_READ`] is `None`; with it, the
    /// text is cut to `max` bytes (at most [`MAX_READ`]), as a native type
    /// that reads only a member's start would.
    pub fn read_text(
        &mut self,
        path: &str,
        max: Option<u64>,
        inflate: u64,
        charge: &mut dyn Charge,
    ) -> Result<Option<String>, HostFault> {
        let cut = max.map_or(MAX_READ, |m| m.min(MAX_READ));
        let Some((bytes, truncated, _)) = self.member(path, cut, inflate, charge)? else {
            return Ok(None);
        };
        if truncated && max.is_none() {
            return Ok(None);
        }
        Ok(String::from_utf8(bytes).ok())
    }

    /// `archive.sha256`: lowercase hex sha256 of a regular file's bytes.
    pub fn sha256(
        &mut self,
        path: &str,
        charge: &mut dyn Charge,
    ) -> Result<Option<String>, HostFault> {
        let mut found: Option<Option<String>> = None;
        if let Some(Some(i)) = &self.index
            && !i.iter().any(|e| e.path == path)
        {
            return Ok(None);
        }
        self.walk(MAX_UNPACKED, charge, &mut |e, r| {
            if e.path != path {
                return Step::Next;
            }
            found = Some(if e.kind == "file" {
                hash_reader(r)
            } else {
                None
            });
            Step::Stop
        })?;
        Ok(found.flatten())
    }

    /// `archive.git_tree_hash`: the git tree id (SHA-1, as `git write-tree`
    /// gives it) of the members under `prefix` (`""`: the whole archive),
    /// as if they were checked out: regular files as blobs (mode 100755
    /// when any execute bit is set, else 100644), symbolic links as links,
    /// directories implied by paths. `None` when nothing is under the
    /// prefix, a member is of another kind, a path repeats or is not a
    /// plain relative path, or the archive is unreadable.
    pub fn git_tree_hash(
        &mut self,
        prefix: &str,
        charge: &mut dyn Charge,
    ) -> Result<Option<String>, HostFault> {
        let prefix = prefix.trim_matches('/');
        let mut files: BTreeMap<String, (u32, [u8; 20])> = BTreeMap::new();
        let mut bad = false;
        let end = self.walk(MAX_UNPACKED, charge, &mut |e, r| {
            let path = e.path.strip_prefix("./").unwrap_or(&e.path);
            let rel = if prefix.is_empty() {
                Some(path)
            } else {
                path.strip_prefix(prefix).and_then(|p| p.strip_prefix('/'))
            };
            let Some(rel) = rel.map(|p| p.trim_end_matches('/')) else {
                return Step::Next;
            };
            if e.kind == "dir" {
                return Step::Next;
            }
            if rel.is_empty()
                || rel
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == "..")
            {
                bad = true;
                return Step::Stop;
            }
            let entry = match e.kind {
                "file" => {
                    let mode = if e.mode & 0o111 != 0 {
                        0o100_755
                    } else {
                        0o100_644
                    };
                    git_blob(r, e.size).map(|id| (mode, id))
                }
                "link" => e
                    .link
                    .as_deref()
                    .map(|t| (0o120_000, git_blob_bytes(t.as_bytes()))),
                _ => None,
            };
            match entry {
                Some(v) if files.insert(rel.to_owned(), v).is_none() => Step::Next,
                _ => {
                    bad = true;
                    Step::Stop
                }
            }
        })?;
        if bad || end != End::Complete || files.is_empty() {
            return Ok(None);
        }
        Ok(tree_of(&files, "").map(hex::encode))
    }
}

/// A zip member as a reader: its bytes are read only when asked for.
struct LazyZip<'a> {
    archive: &'a Archive,
    member: &'a ZipMember,
    charge: &'a mut dyn Charge,
    data: Option<Option<Vec<u8>>>,
    at: usize,
    fault: Option<HostFault>,
    unpacked: &'a mut u64,
    budget: u64,
}

impl Read for LazyZip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.data.is_none() {
            *self.unpacked += self.member.entry.size;
            if *self.unpacked > self.budget {
                self.data = Some(None);
            } else {
                match self
                    .archive
                    .zip_member_bytes(self.member, u64::MAX, self.charge)
                {
                    Ok(d) => self.data = Some(d),
                    Err(f) => {
                        self.fault = Some(f);
                        self.data = Some(None);
                    }
                }
            }
        }
        let Some(Some(data)) = &self.data else {
            return Err(std::io::Error::other("the member cannot be read"));
        };
        let n = buf.len().min(data.len() - self.at);
        buf[..n].copy_from_slice(&data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn hash_reader(r: &mut dyn Read) -> Option<String> {
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Some(hex::encode(h.finalize())),
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return None,
        }
    }
}

fn git_blob_bytes(bytes: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {}\0", bytes.len()).as_bytes());
    h.update(bytes);
    h.finalize().into()
}

/// A git blob id of `size` bytes streamed from `r`.
fn git_blob(r: &mut dyn Read, size: u64) -> Option<[u8; 20]> {
    use sha1::Digest as _;
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {size}\0").as_bytes());
    let mut buf = vec![0u8; 64 << 10];
    let mut total = 0u64;
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                h.update(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    (total == size).then(|| h.finalize().into())
}

/// The tree id of the directory `dir` (`""`: the top) of `files`.
fn tree_of(files: &BTreeMap<String, (u32, [u8; 20])>, dir: &str) -> Option<[u8; 20]> {
    use sha1::Digest as _;
    // name → (mode, id); a directory's name sorts as `name/` in git.
    let mut entries: BTreeMap<Vec<u8>, (u32, String, [u8; 20])> = BTreeMap::new();
    let mut subdirs: Vec<String> = Vec::new();
    for (path, (mode, id)) in files.range(dir.to_owned()..) {
        let rest = if dir.is_empty() {
            path.as_str()
        } else {
            match path.strip_prefix(dir).and_then(|p| p.strip_prefix('/')) {
                Some(r) => r,
                None if path.as_str() > dir => break,
                None => continue,
            }
        };
        match rest.split_once('/') {
            None => {
                entries.insert(rest.as_bytes().to_vec(), (*mode, rest.to_owned(), *id));
            }
            Some((sub, _)) => {
                if !subdirs.iter().any(|s| s == sub) {
                    subdirs.push(sub.to_owned());
                }
            }
        }
    }
    for sub in subdirs {
        let full = if dir.is_empty() {
            sub.clone()
        } else {
            format!("{dir}/{sub}")
        };
        let id = tree_of(files, &full)?;
        let mut key = sub.as_bytes().to_vec();
        key.push(b'/');
        // A file and a directory of one name cannot both be checked out.
        if entries.contains_key(sub.as_bytes()) {
            return None;
        }
        entries.insert(key, (0o040_000, sub, id));
    }
    let mut body = Vec::new();
    for (mode, name, id) in entries.values() {
        body.extend_from_slice(format!("{mode:o} {name}\0").as_bytes());
        body.extend_from_slice(id);
    }
    let mut h = sha1::Sha1::new();
    h.update(format!("tree {}\0", body.len()).as_bytes());
    h.update(&body);
    Some(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_gz(entries: &[(&str, usize)]) -> Vec<u8> {
        let owned: Vec<(&str, Vec<u8>)> =
            entries.iter().map(|(p, n)| (*p, vec![b'x'; *n])).collect();
        let refs: Vec<(&str, &[u8])> = owned.iter().map(|(p, d)| (*p, d.as_slice())).collect();
        crate::kit::tar_gz(&refs)
    }

    fn open(bytes: Vec<u8>) -> Archive {
        Archive::new(ArchiveReader::from_bytes(bytes))
    }

    fn paths(bytes: &[u8], max: u64) -> Option<Vec<String>> {
        let mut out = Vec::new();
        let end = open(bytes.to_vec())
            .walk(max, &mut Free, &mut |e, _| {
                out.push(e.path.clone());
                Step::Next
            })
            .unwrap();
        (end == End::Complete).then_some(out)
    }

    #[test]
    fn a_stream_cut_at_a_header_boundary_is_not_a_complete_list() {
        // Each member is one header block plus one data block: the cap
        // falls exactly after the first member.
        let bytes = tar_gz(&[("a", 512), ("b", 512)]);
        assert_eq!(paths(&bytes, 1 << 20).unwrap(), ["a", "b"]);
        assert_eq!(paths(&bytes, 1024), None);
    }

    #[test]
    fn a_walk_that_stops_early_within_the_cap_is_complete() {
        let bytes = tar_gz(&[("a", 512), ("b", 512)]);
        let (seen, why) = open(bytes).entries(Some(1), None, 1024, &mut Free).unwrap();
        assert_eq!((seen.len(), why), (1, "limit"));
    }

    #[test]
    fn zip_and_tar_give_the_same_view() {
        let files: &[(&str, &[u8])] = &[("p/a.txt", b"hello\n"), ("p/b/c.txt", b"x")];
        for bytes in [crate::kit::tar_gz(files), crate::kit::zip(files)] {
            let mut a = open(bytes);
            let list = a.list(&mut Free).unwrap().unwrap();
            let names: Vec<&str> = list.iter().map(|e| e.path.as_str()).collect();
            assert_eq!(names, ["p/a.txt", "p/b/c.txt"]);
            assert_eq!(
                a.read_text("p/a.txt", None, MAX_UNPACKED, &mut Free)
                    .unwrap(),
                Some("hello\n".to_owned())
            );
            assert_eq!(
                a.read_text("p/a.txt", Some(2), MAX_UNPACKED, &mut Free)
                    .unwrap(),
                Some("he".to_owned())
            );
            assert_eq!(
                a.read_text("nope", None, MAX_UNPACKED, &mut Free).unwrap(),
                None
            );
            assert_eq!(
                a.sha256("p/b/c.txt", &mut Free).unwrap().unwrap(),
                "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
            );
        }
    }
}
