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
//! call's `read` limit, once per call: a second walk over bytes an earlier
//! walk of the same call inflated is not charged again. Every walk checks
//! the call's wall clock as it goes, a chunk at a time, on both sides of
//! the decoder (bytes read and bytes inflated), charged or not: a walk
//! past the deadline stops with the wall-clock limit's error instead of
//! running on to its end.
//!
//! A path that repeats in an archive, compared after normalisation (`./`,
//! empty segments and a trailing `/` dropped), fails closed: extractors
//! disagree on which copy wins, so a walk that meets a repeat ends in
//! error, and a zip whose central directory repeats a path is unreadable.

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use openseat_archive::Go;
use openseat_starlark_host::{Clock, HostFault};
use registry_repo::types::ArchiveReader;
use serde_json::{Value, json};
use sha2::Digest as _;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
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

    /// Called for every chunk a walk inflates, charged or not (a re-walk
    /// is not charged): an error (the wall clock) stops the walk.
    fn in_time(&mut self) -> Result<(), HostFault> {
        Ok(())
    }

    /// The call's deadline, checked by the raw input under a decoder,
    /// which can consume input without inflating anything.
    fn clock(&self) -> Option<Clock> {
        None
    }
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
    /// A link's target: a symbolic link's, or a hard link's (a path in
    /// the archive).
    pub link: Option<String>,
    /// A hard link (`kind` is `link`).
    pub hard: bool,
    /// The name (or link target) is not UTF-8: `path` is a lossy copy,
    /// so two members can read the same.
    pub lossy: bool,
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
    /// The name's bytes, which the local header must repeat.
    name: Vec<u8>,
    /// General-purpose bit 3: a data descriptor follows the data.
    descriptor: bool,
}

/// One call's view of the upload.
pub struct Archive {
    reader: ArchiveReader,
    format: Option<Option<Format>>,
    zip: Option<Option<Arc<Vec<ZipMember>>>>,
    /// The whole member list, once a call asked for it.
    index: Option<Option<Arc<Vec<Entry>>>>,
    /// Bytes of the `.tar.gz` stream this call has charged: a walk is
    /// charged only past them.
    tar_charged: u64,
    /// The same per zip member (central-directory order).
    zip_charged: Vec<u64>,
    /// A walk of this call met a repeated path: every later walk fails.
    repeated: bool,
    /// Bytes of the upload's start `archive.text` has charged (story
    /// 10.2): a later call is charged only past them.
    text_charged: u64,
}

/// A member path as extractors resolve it: `./`, empty segments and a
/// trailing `/` dropped. Two members with one normalised path are one
/// file on disk, whichever copy an extractor keeps.
fn normalised(path: &str) -> String {
    path.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Charges only the bytes past `charged`, the high-water mark of the
/// stream it counts, so a re-walk of one call is not charged again; the
/// wall clock is checked either way.
fn charge_past(
    charge: &mut dyn Charge,
    charged: &mut u64,
    pos: u64,
    n: u64,
) -> Result<(), HostFault> {
    let end = pos + n;
    if end > *charged {
        charge.read(end - *charged)?;
        *charged = end;
    } else {
        charge.in_time()?;
    }
    Ok(())
}

/// Raw archive bytes that stop once the call is out of time: a decoder
/// may consume much input for no output (empty deflate blocks, empty
/// gzip members), where no charge would see it. The walk then reports
/// the wall clock ([`Archive::walk`]).
struct Timed<R> {
    inner: R,
    clock: Option<Clock>,
}

impl<R: Read> Read for Timed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.clock.as_ref().is_some_and(Clock::expired) {
            return Err(std::io::Error::other("out of time"));
        }
        self.inner.read(buf)
    }
}

/// Bytes counted as they are inflated; a refused charge stops the reader.
struct Counted<'c, R> {
    inner: R,
    charge: &'c mut dyn Charge,
    fault: Rc<RefCell<Option<HostFault>>>,
    /// Bytes given so far, and the call's high-water mark of the stream.
    pos: u64,
    charged: &'c mut u64,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0
            && let Err(f) = charge_past(self.charge, self.charged, self.pos, n as u64)
        {
            *self.fault.borrow_mut() = Some(f);
            return Err(std::io::Error::other("read limit"));
        }
        self.pos += n as u64;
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
            tar_charged: 0,
            zip_charged: Vec::new(),
            repeated: false,
            text_charged: 0,
        }
    }

    /// `archive.text` (story 10.2): the upload itself as UTF-8 text, for a
    /// type whose upload is one file rather than an archive (MCP's
    /// `server.json`). Without `max`, `None` over [`MAX_READ`]; with it
    /// (at most [`MAX_READ`]), the text cut to `max` bytes at a character
    /// boundary. `None` when the bytes are not UTF-8; an archive's usually
    /// are not, but a small stored zip can be valid UTF-8, so a type tells
    /// an archive with `archive.format()` first (code review 10.2). The
    /// bytes read are charged to the call's read limit once.
    pub fn whole_text(
        &mut self,
        max: Option<u64>,
        charge: &mut dyn Charge,
    ) -> Result<Option<String>, HostFault> {
        let cut = max.map_or(MAX_READ, |m| m.min(MAX_READ));
        let size = self.reader.size();
        if size > cut && max.is_none() {
            return Ok(None);
        }
        let take = size.min(cut);
        if take > self.text_charged {
            charge.read(take - self.text_charged)?;
            self.text_charged = take;
        }
        // A blob-store failure is remembered by the reader, and the host
        // answers it as `blob.unavailable`, not as the type's refusal.
        let Some(bytes) = read_exact_at(&self.reader, 0, take as usize) else {
            return Ok(None);
        };
        let truncated = take < size;
        Ok(match String::from_utf8(bytes) {
            Ok(t) => Some(t),
            Err(e) if truncated && e.utf8_error().error_len().is_none() => {
                let valid = e.utf8_error().valid_up_to();
                let mut bytes = e.into_bytes();
                bytes.truncate(valid);
                String::from_utf8(bytes).ok()
            }
            Err(_) => None,
        })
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
        if self.repeated {
            return Ok(End::Error);
        }
        let end = match self.format() {
            None => End::Error,
            Some(Format::TarGz) => self.walk_tar(inflate, charge, visit)?,
            Some(Format::Zip) => self.walk_zip(inflate, charge, visit)?,
        };
        // A walk its raw input stopped ([`Timed`]) is out of time, not an
        // unreadable archive.
        charge.in_time()?;
        Ok(end)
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
            // Every gzip member, as `tar` and `gunzip` read them: a
            // second member must not hide entries from the type.
            inner: MultiGzDecoder::new(Timed {
                inner: self.reader.stream(),
                clock: charge.clock(),
            }),
            left: inflate.min(MAX_UNPACKED),
            over: Rc::clone(&over),
        };
        let counted = Counted {
            inner: gz,
            charge,
            fault: Rc::clone(&fault),
            pos: 0,
            charged: &mut self.tar_charged,
        };
        let mut repeated = false;
        let mut stopped = false;
        let mut seen = HashSet::new();
        let broken = || openseat_archive::Refused::from("not a member".to_owned());
        // The bytes unpacked are bounded and charged by the readers below.
        let walked = openseat_archive::members_of(counted, MAX_ENTRIES, u64::MAX, |entry| {
            let (path, mut lossy) = text_of(&entry.path_bytes());
            let header = entry.header();
            let size = header.size().map_err(|_| broken())?;
            let kind = tar_kind(header.entry_type());
            let mode = header.mode().unwrap_or(0o644);
            let hard = header.entry_type().is_hard_link();
            let link = if header.entry_type().is_symlink() || hard {
                entry.link_name_bytes().map(|l| {
                    let (l, bad) = text_of(&l);
                    lossy |= bad;
                    l
                })
            } else {
                None
            };
            // A repeated path fails closed: the visitor never sees
            // a second copy.
            if !seen.insert(normalised(&path)) {
                repeated = true;
                return Err(broken());
            }
            let e = Entry {
                path,
                size,
                kind,
                mode,
                link,
                hard,
                lossy,
            };
            if let Step::Stop = visit(&e, entry) {
                stopped = true;
                return Ok(Go::Stop);
            }
            Ok(Go::On)
        });
        let end = match walked {
            Err(_) => End::Error,
            Ok(()) if stopped => End::Stopped,
            // The members seen so far may not be all of them.
            Ok(()) if over.get() => End::Error,
            Ok(()) => End::Complete,
        };
        self.repeated |= repeated;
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
            let name = cd[name_at..name_at + n].to_vec();
            let (path, lossy) = text_of(&name);
            let unix = if made_by_unix { external >> 16 } else { 0 };
            // The kind follows the mode's upper half whatever "made by"
            // says: extractors that test it without "made by" (yauzl,
            // extract-zip) make a link of any member whose mode is one.
            let kind = match (external >> 16) & 0o170_000 {
                0o040_000 => "dir",
                0o120_000 => "link",
                0o100_000 => "file",
                // The MS-DOS directory attribute, for archives made
                // elsewhere.
                0 if path.ends_with('/') || external & 0x10 != 0 => "dir",
                0 => "file",
                _ => "other",
            };
            out.push(ZipMember {
                entry: Entry {
                    path,
                    size,
                    kind,
                    mode: if unix == 0 { 0o644 } else { unix & 0o7777 },
                    // A zip link's target is its data (read when needed).
                    link: None,
                    hard: false,
                    lossy,
                },
                method,
                encrypted: flags & 1 != 0,
                descriptor: flags & 8 != 0,
                compressed,
                crc,
                local_offset,
                name,
            });
            at = name_at + n + x + c;
        }
        // A repeated path fails closed, as in a `.tar.gz` walk.
        let mut seen = HashSet::new();
        if !out.iter().all(|m| seen.insert(normalised(&m.entry.path))) {
            return Ok(None);
        }
        // The members tile the archive from its first byte to the central
        // directory: none shares or overlaps another's bytes, and no
        // bytes lie between them (a gap could hold a local header this
        // directory does not list), so a reader that walks the local
        // headers sees the same members as this one. Each span is the
        // local header (with its own extra field), the data and, when
        // bit 3 is set, a data descriptor of 12 or 16 bytes.
        let mut spans = Vec::with_capacity(out.len());
        for m in &out {
            let Some(h) = read_exact_at(&self.reader, m.local_offset, 30) else {
                return Ok(None);
            };
            if le32(&h, 0) != 0x0403_4b50 {
                return Ok(None);
            }
            let end = m.local_offset
                + 30
                + u64::from(le16(&h, 26))
                + u64::from(le16(&h, 28))
                + m.compressed;
            spans.push((m.local_offset, end, m.descriptor));
        }
        charge.read(30 * out.len() as u64)?;
        spans.sort_unstable();
        let mut at = 0u64;
        for (i, &(start, end, descriptor)) in spans.iter().enumerate() {
            let next = spans.get(i + 1).map_or(cd_offset, |s| s.0);
            let after = next.checked_sub(end);
            let tiles = start == at
                && match after {
                    Some(0) => !descriptor,
                    Some(12 | 16) => descriptor,
                    _ => false,
                };
            if !tiles {
                return Ok(None);
            }
            at = next;
        }
        if spans.is_empty() && cd_offset != 0 {
            return Ok(None);
        }
        Ok(Some(out))
    }

    /// A zip member's data as a reader of its inflated bytes; `None` when
    /// it cannot be read (encrypted, an unknown method, a local header
    /// that does not repeat the central directory's name and method, or
    /// data past the archive's end). The CRC and size are checked as the
    /// bytes go by ([`LazyZip`]).
    fn open_member(
        reader: &ArchiveReader,
        m: &ZipMember,
        clock: Option<Clock>,
    ) -> Option<Box<dyn Read>> {
        if m.encrypted || !(m.method == 0 || m.method == 8) {
            return None;
        }
        let h = read_exact_at(reader, m.local_offset, 30)?;
        if le32(&h, 0) != 0x0403_4b50 || le16(&h, 8) != m.method {
            return None;
        }
        let (n, x) = (u64::from(le16(&h, 26)), u64::from(le16(&h, 28)));
        if n != m.name.len() as u64 {
            return None;
        }
        let name = read_exact_at(reader, m.local_offset + 30, m.name.len())?;
        if name != m.name {
            return None;
        }
        let data_at = m.local_offset + 30 + n + x;
        if data_at.saturating_add(m.compressed) > reader.size() {
            return None;
        }
        let raw = Timed {
            inner: reader.stream_range(data_at, m.compressed),
            clock,
        };
        Some(if m.method == 8 {
            Box::new(DeflateDecoder::new(raw))
        } else {
            Box::new(raw)
        })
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
        let mut unpacked = 0u64;
        if self.zip_charged.len() != members.len() {
            self.zip_charged = vec![0; members.len()];
        }
        for (m, charged) in members.iter().zip(self.zip_charged.iter_mut()) {
            // A visitor that reads a member gets its bytes; one that only
            // looks at the entry costs nothing more.
            let mut lazy = LazyZip {
                reader: &self.reader,
                member: m,
                charge: &mut *charge,
                charged,
                open: None,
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
        // Only bytes unpacked count: listing members unpacks none.
        Ok(if unpacked > budget {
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
    ///
    /// With `verify` (story 10.1, code review F252), each regular file is
    /// also read to its end within the walk's bound, so a zip member whose
    /// bytes are not the size and CRC its central directory declares (a
    /// bomb that lies about its size), or that cannot be read at all
    /// (encrypted, an unknown method), ends the walk with `"error"`.
    /// Without it a zip listing unpacks nothing.
    pub fn entries(
        &mut self,
        limit: Option<usize>,
        until: Option<&str>,
        inflate: u64,
        verify: bool,
        charge: &mut dyn Charge,
    ) -> Result<(Vec<Entry>, &'static str), HostFault> {
        if limit == Some(0) {
            return Ok((Vec::new(), "limit"));
        }
        let mut out = Vec::new();
        let mut why = "complete";
        let mut bad = false;
        let end = self.walk(inflate, charge, &mut |e, r| {
            if verify
                && e.kind == "file"
                && std::io::copy(r, &mut std::io::sink()).ok() != Some(e.size)
            {
                bad = true;
                return Step::Stop;
            }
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
            _ if bad => (out, "error"),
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
                let truncated = e.size > max;
                match r.take(max).read_to_end(&mut bytes) {
                    // A member read whole is read to its end, so a zip
                    // member's CRC and size are checked even when it is
                    // exactly `max` bytes.
                    Ok(_) if !truncated && r.read(&mut [0u8; 1]).ok() != Some(0) => None,
                    // A walk cut at its bound ends a member early.
                    Ok(_) if bytes.len() as u64 != e.size.min(max) => None,
                    Ok(_) => Some((bytes, truncated, e.clone())),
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
        Ok(match String::from_utf8(bytes) {
            Ok(t) => Some(t),
            // Cut inside a character: the text up to it.
            Err(e) if truncated && e.utf8_error().error_len().is_none() => {
                let valid = e.utf8_error().valid_up_to();
                let mut bytes = e.into_bytes();
                bytes.truncate(valid);
                String::from_utf8(bytes).ok()
            }
            Err(_) => None,
        })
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
                hash_reader(r, e.size)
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
    /// hard links as the file they name (its mode too: one inode, as `tar`
    /// checks it out), directories implied by paths. `None` when nothing is under the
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
            // A name that is not UTF-8 has no exact text here: its id
            // would be another tree's.
            if e.lossy
                || rel.is_empty()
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
                // A hard link checks out as a copy of the file it names,
                // which comes before it in the archive.
                "link" if e.hard => e
                    .link
                    .as_deref()
                    .map(|t| t.strip_prefix("./").unwrap_or(t))
                    .and_then(|t| {
                        if prefix.is_empty() {
                            Some(t)
                        } else {
                            t.strip_prefix(prefix).and_then(|t| t.strip_prefix('/'))
                        }
                    })
                    .and_then(|t| files.get(t).copied())
                    .filter(|(mode, _)| *mode != 0o120_000),
                "link" => {
                    // A zip link's target is its data.
                    let target = match &e.link {
                        Some(t) => Some(t.as_bytes().to_vec()),
                        None => {
                            let mut t = Vec::new();
                            match r.take(MAX_LINK + 1).read_to_end(&mut t) {
                                Ok(_) if t.len() as u64 <= MAX_LINK && !t.is_empty() => Some(t),
                                _ => None,
                            }
                        }
                    };
                    target.map(|t| (0o120_000, git_blob_bytes(&t)))
                }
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
        Ok(tree_of(&files).map(hex::encode))
    }
}

/// A zip member as a reader: its bytes are inflated only when asked for,
/// a chunk at a time, and checked against the central directory's size
/// and CRC as they go (an error at the end when they differ).
struct LazyZip<'a> {
    reader: &'a ArchiveReader,
    member: &'a ZipMember,
    charge: &'a mut dyn Charge,
    /// This member's bytes already charged in this call.
    charged: &'a mut u64,
    /// `None` until the first read; then the open member, or `None` when
    /// it cannot be read.
    open: Option<Option<ZipStream>>,
    fault: Option<HostFault>,
    unpacked: &'a mut u64,
    budget: u64,
}

struct ZipStream {
    inner: Box<dyn Read>,
    crc: flate2::Crc,
    total: u64,
}

impl Read for LazyZip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let unreadable = || std::io::Error::other("the member cannot be read");
        if self.open.is_none() {
            *self.unpacked += self.member.entry.size;
            self.open = Some(if *self.unpacked > self.budget {
                None
            } else {
                Archive::open_member(self.reader, self.member, self.charge.clock()).map(|inner| {
                    ZipStream {
                        inner,
                        crc: flate2::Crc::new(),
                        total: 0,
                    }
                })
            });
        }
        let Some(Some(s)) = &mut self.open else {
            return Err(unreadable());
        };
        if buf.is_empty() {
            return Ok(0);
        }
        let n = s.inner.read(buf).map_err(|_| unreadable())?;
        if n == 0 {
            // A bomb that lies about its size, or bytes that are not the
            // ones recorded, end in an error rather than a short member.
            if s.total != self.member.entry.size || s.crc.sum() != self.member.crc {
                return Err(unreadable());
            }
            return Ok(0);
        }
        if let Err(f) = charge_past(self.charge, self.charged, s.total, n as u64) {
            self.fault = Some(f);
            return Err(std::io::Error::other("read limit"));
        }
        s.total += n as u64;
        if s.total > self.member.entry.size {
            return Err(unreadable());
        }
        s.crc.update(&buf[..n]);
        Ok(n)
    }
}

/// Most bytes of a zip link's target.
const MAX_LINK: u64 = 4096;

/// A name's text, and whether it had to be made UTF-8 (lossy).
fn text_of(bytes: &[u8]) -> (String, bool) {
    match std::str::from_utf8(bytes) {
        Ok(t) => (t.to_owned(), false),
        Err(_) => (String::from_utf8_lossy(bytes).into_owned(), true),
    }
}

/// The sha256 of `size` bytes streamed from `r`; `None` when it gives
/// other than `size` (a walk cut at its bound ends a member early).
fn hash_reader(r: &mut dyn Read, size: u64) -> Option<String> {
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut total = 0u64;
    loop {
        match r.read(&mut buf) {
            Ok(0) => return (total == size).then(|| hex::encode(h.finalize())),
            Ok(n) => {
                total += n as u64;
                h.update(&buf[..n]);
            }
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

/// A git tree object's id over `entries` (name as git sorts it → mode,
/// name, id).
fn tree_id(entries: &BTreeMap<Vec<u8>, (u32, String, [u8; 20])>) -> [u8; 20] {
    use sha1::Digest as _;
    let mut body = Vec::new();
    for (mode, name, id) in entries.values() {
        body.extend_from_slice(format!("{mode:o} {name}\0").as_bytes());
        body.extend_from_slice(id);
    }
    let mut h = sha1::Sha1::new();
    h.update(format!("tree {}\0", body.len()).as_bytes());
    h.update(&body);
    h.finalize().into()
}

/// The id of the top tree of `files` (path → mode, blob id), built in one
/// pass without recursion: in path order, every path under `dir/` is
/// contiguous, so a directory is complete as soon as a path outside it
/// comes. `None` when a file and a directory share a name.
fn tree_of(files: &BTreeMap<String, (u32, [u8; 20])>) -> Option<[u8; 20]> {
    type Entries = BTreeMap<Vec<u8>, (u32, String, [u8; 20])>;
    // The open directories, outermost first: (name, entries so far).
    let mut open: Vec<(String, Entries)> = vec![(String::new(), Entries::new())];
    fn close(open: &mut Vec<(String, Entries)>) -> Option<()> {
        let (name, entries) = open.pop()?;
        let id = tree_id(&entries);
        let parent = &mut open.last_mut()?.1;
        // A file and a directory of one name cannot both be checked out.
        if parent.contains_key(name.as_bytes()) {
            return None;
        }
        // A directory sorts as `name/` in git.
        let mut key = name.clone().into_bytes();
        key.push(b'/');
        parent.insert(key, (0o040_000, name, id));
        Some(())
    }
    for (path, (mode, id)) in files {
        let (dirs, file) = match path.rsplit_once('/') {
            Some((d, f)) => (d.split('/').collect::<Vec<_>>(), f),
            None => (Vec::new(), path.as_str()),
        };
        let mut common = 0;
        while common < dirs.len() && common + 1 < open.len() && open[common + 1].0 == dirs[common] {
            common += 1;
        }
        while open.len() > common + 1 {
            close(&mut open)?;
        }
        for d in &dirs[common..] {
            open.push(((*d).to_owned(), Entries::new()));
        }
        let entries = &mut open.last_mut()?.1;
        let mut as_dir = file.as_bytes().to_vec();
        as_dir.push(b'/');
        if entries.contains_key(&as_dir) {
            return None;
        }
        entries.insert(file.as_bytes().to_vec(), (*mode, file.to_owned(), *id));
    }
    while open.len() > 1 {
        close(&mut open)?;
    }
    Some(tree_id(&open.pop()?.1))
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
        let (seen, why) = open(bytes)
            .entries(Some(1), None, 1024, false, &mut Free)
            .unwrap();
        assert_eq!((seen.len(), why), (1, "limit"));
    }

    /// A name is taken into memory whole before its member is seen: one
    /// longer than any path ends the reading.
    #[test]
    fn a_tarball_with_a_very_long_name_is_broken() {
        let bytes = tar_gz(&[("a", 1), (&"x".repeat(300_000), 1)]);
        assert_eq!(paths(&bytes, 1 << 20), None);
    }

    /// Charges counted, never refused.
    #[derive(Default)]
    struct Count(u64);

    impl Charge for Count {
        fn read(&mut self, bytes: u64) -> Result<(), HostFault> {
            self.0 += bytes;
            Ok(())
        }
    }

    fn tree(bytes: Vec<u8>, prefix: &str) -> Option<String> {
        open(bytes).git_tree_hash(prefix, &mut Free).unwrap()
    }

    /// Story 9.1: the Julia type's tree hash (registry-eco-julia
    /// tests/tree_hashes.rs) and this helper agree with git on one
    /// tarball holding each kind of member Pkg unpacks: both assert the
    /// id `git write-tree` gives for it, which is Pkg 1.13.5's too. The
    /// hard link's header carries its target's mode (code review 9.1
    /// F128: this helper, like a `tar` checkout, gives a hard link its
    /// target's mode and Pkg the link's own, so the type refuses a link
    /// whose owner execute bit differs).
    #[test]
    fn the_julia_type_and_this_helper_agree_with_git() {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let file = |b: &mut tar::Builder<_>, path: &str, mode: u32, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_mode(mode);
            h.set_size(data.len() as u64);
            h.set_mtime(1_700_000_000);
            b.append_data(&mut h, path, data).unwrap();
        };
        let link = |b: &mut tar::Builder<_>, kind, path: &str, target: &str| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_mode(if kind == tar::EntryType::Link {
                0o644
            } else {
                0o777
            });
            h.set_size(0);
            h.set_mtime(1_700_000_000);
            b.append_link(&mut h, path, target).unwrap();
        };
        let dir = |b: &mut tar::Builder<_>, path: &str| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            h.set_mtime(1_700_000_000);
            b.append_data(&mut h, path, std::io::empty()).unwrap();
        };
        file(&mut b, "Project.toml", 0o644, b"x\n");
        file(&mut b, "bin/run.sh", 0o755, b"#!/bin/sh\necho hi\n");
        link(&mut b, tar::EntryType::Symlink, "bin/run", "run.sh");
        link(&mut b, tar::EntryType::Link, "copy.toml", "Project.toml");
        dir(&mut b, "empty");
        dir(&mut b, "deep/er");
        file(&mut b, "a.txt", 0o644, b"1\n");
        file(&mut b, "a/b", 0o644, b"2\n");
        file(&mut b, "a-c/x", 0o644, b"3\n");
        file(&mut b, "ex744", 0o744, b"e\n");
        let bytes = b.into_inner().unwrap().finish().unwrap();
        assert_eq!(
            tree(bytes, "").as_deref(),
            Some("87cfb0a74c51c08ded2df4c258974928902e66c6")
        );
    }

    /// A tar.gz built member by member (`entry` sets each header).
    /// One member: name bytes, data, kind, link target.
    type RawMember<'a> = (&'a [u8], &'a [u8], tar::EntryType, Option<&'a str>);

    fn raw_tar(members: &[RawMember<'_>], end: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data, kind, link) in members {
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..name.len()].copy_from_slice(name);
            h.set_entry_type(*kind);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            if let Some(l) = link {
                h.set_link_name(l).unwrap();
            }
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(data);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        if end {
            out.extend_from_slice(&[0u8; 1024]);
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &out).unwrap();
        gz.finish().unwrap()
    }

    /// Rewrites the central-directory entry of `name` in a zip.
    fn patch_cd(bytes: &mut [u8], name: &str, f: impl Fn(&mut [u8])) {
        let mut at = 0;
        while at + 46 <= bytes.len() {
            if le32(bytes, at) == 0x0201_4b50 {
                let n = usize::from(le16(bytes, at + 28));
                if &bytes[at + 46..at + 46 + n] == name.as_bytes() {
                    f(&mut bytes[at..at + 46]);
                    return;
                }
            }
            at += 1;
        }
        panic!("no entry {name}");
    }

    #[test]
    fn a_sibling_that_sorts_before_a_directory_does_not_hide_it() {
        // `docs.md` and `docs-x/` sort between `docs` and `docs/a`; the
        // id is the one `git write-tree` gives.
        let files: &[(&str, &[u8])] = &[("docs/a", b"A"), ("docs.md", b"M"), ("docs-x/y", b"Y")];
        for bytes in [crate::kit::tar_gz(files), crate::kit::zip(files)] {
            assert_eq!(
                tree(bytes, "").as_deref(),
                Some("ea70ef04820cfeda4d7df1716bfaf8434feae2bc")
            );
        }
    }

    #[test]
    fn a_deep_path_does_not_exhaust_the_stack() {
        let path = format!("{}f", "a/".repeat(20_000));
        let bytes = crate::kit::zip(&[(path.as_str(), b"x")]);
        // A small stack: one frame per directory would overflow it.
        let id = std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(move || tree(bytes, ""))
            .unwrap()
            .join()
            .unwrap();
        assert!(id.is_some());
    }

    #[test]
    fn links_hash_as_git_checks_them_out() {
        // `l` → `a` as `git write-tree` hashes it.
        let want = Some("c875e9f08d9a9120556f3071ef8cb710c9103465");
        let tar = raw_tar(
            &[
                (b"a", b"hello\n", tar::EntryType::Regular, None),
                (b"l", b"", tar::EntryType::Symlink, Some("a")),
            ],
            true,
        );
        assert_eq!(tree(tar, "").as_deref(), want);
        // A zip link's target is its data.
        let mut zip = crate::kit::zip(&[("a", b"hello\n"), ("l", b"a")]);
        patch_cd(&mut zip, "l", |e| {
            e[38..42].copy_from_slice(&((0o120_777u32) << 16).to_le_bytes())
        });
        assert_eq!(tree(zip, "").as_deref(), want);
        // A hard link is a copy of the file it names.
        let hard = raw_tar(
            &[
                (b"p/a", b"hello\n", tar::EntryType::Regular, None),
                (b"p/b", b"", tar::EntryType::Link, Some("p/a")),
            ],
            true,
        );
        let copies = crate::kit::tar_gz(&[("p/a", b"hello\n"), ("p/b", b"hello\n")]);
        assert!(tree(copies.clone(), "p").is_some());
        assert_eq!(tree(hard, "p"), tree(copies, "p"));
    }

    #[test]
    fn a_name_that_is_not_utf8_has_no_tree_id() {
        let bytes = raw_tar(&[(b"p/\xff", b"x", tar::EntryType::Regular, None)], true);
        assert_eq!(tree(bytes, ""), None);
    }

    #[test]
    fn every_gzip_member_is_read() {
        // Two gzip members, as `cat a.tar.gz b.tar.gz` makes: `tar` reads
        // both, so the type must see both.
        let mut bytes = raw_tar(&[(b"a", b"1", tar::EntryType::Regular, None)], false);
        bytes.extend(raw_tar(
            &[(b"b", b"2", tar::EntryType::Regular, None)],
            true,
        ));
        let list = open(bytes).list(&mut Free).unwrap().unwrap();
        let names: Vec<&str> = list.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn zip_local_headers_must_repeat_the_central_directory() {
        let good = crate::kit::zip(&[("a.txt", b"one"), ("b.txt", b"two")]);
        // A local header that names another file.
        let mut renamed = good.clone();
        renamed[30] = b'z';
        let mut a = open(renamed);
        assert_eq!(
            a.read_text("a.txt", None, MAX_UNPACKED, &mut Free).unwrap(),
            None
        );
        assert_eq!(
            a.read_text("b.txt", None, MAX_UNPACKED, &mut Free).unwrap(),
            Some("two".to_owned())
        );
        // Two central entries over one member's bytes.
        let mut shared = good;
        patch_cd(&mut shared, "b.txt", |e| {
            e[42..46].copy_from_slice(&0u32.to_le_bytes())
        });
        assert_eq!(open(shared).list(&mut Free).unwrap(), None);
    }

    /// A stored zip of `(name, data)` members, each followed by a data
    /// descriptor of `descriptor` bytes (0: none; 12 or 16 with general
    /// bit 3, as Go and Java write them) and preceded by `pad` bytes.
    fn zip_with(members: &[(&str, &[u8])], descriptor: usize, pad: &[u8]) -> Vec<u8> {
        let mut out = pad.to_vec();
        let mut cd = Vec::new();
        for (name, data) in members {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let at = out.len() as u32;
            let flags: u16 = if descriptor > 0 { 8 } else { 0 };
            let head = |b: &mut Vec<u8>| {
                b.extend_from_slice(&20u16.to_le_bytes());
                b.extend_from_slice(&flags.to_le_bytes());
                b.extend_from_slice(&[0; 6]);
                b.extend_from_slice(&crc.sum().to_le_bytes());
                b.extend_from_slice(&(data.len() as u32).to_le_bytes());
                b.extend_from_slice(&(data.len() as u32).to_le_bytes());
                b.extend_from_slice(&(name.len() as u16).to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
            };
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            head(&mut out);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            if descriptor == 16 {
                out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
            }
            if descriptor > 0 {
                out.extend_from_slice(&crc.sum().to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            }
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            head(&mut cd);
            // Comment length, disk, internal and external attributes.
            cd.extend_from_slice(&[0; 10]);
            cd.extend_from_slice(&at.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_at = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_at.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// Code review 10.1 F254: the members tile the archive up to the
    /// central directory, so a local header it does not list (a gap, or
    /// bytes before the first member) makes the zip unreadable; a data
    /// descriptor (bit 3) is not a gap.
    #[test]
    fn zip_members_tile_the_archive() {
        let members: &[(&str, &[u8])] = &[("a.txt", b"one"), ("b.txt", b"two")];
        for d in [0, 12, 16] {
            let mut a = open(zip_with(members, d, b""));
            assert_eq!(
                a.list(&mut Free).unwrap().map(|l| l.len()),
                Some(2),
                "descriptor {d}"
            );
            assert_eq!(
                a.entries(None, None, MAX_UNPACKED, true, &mut Free)
                    .unwrap()
                    .1,
                "complete",
                "descriptor {d}"
            );
        }
        // Bytes before the first member: a hidden local header, or a stub.
        let hidden = zip_with(&[("evil", b"x")], 0, b"");
        // Its local header, name and data only.
        let lfh = &hidden[..30 + 4 + 1];
        assert_eq!(
            open(zip_with(members, 0, lfh)).list(&mut Free).unwrap(),
            None
        );
        assert_eq!(
            open(zip_with(members, 0, b"MZ")).list(&mut Free).unwrap(),
            None
        );
        // A descriptor's bytes where none is declared is a gap.
        let mut gap = zip_with(members, 12, b"");
        patch_cd(&mut gap, "a.txt", |e| {
            e[8..10].copy_from_slice(&0u16.to_le_bytes())
        });
        assert_eq!(open(gap).list(&mut Free).unwrap(), None);
    }

    /// Code review 10.1 F253: a member whose mode is a link is a link,
    /// whatever "made by" says (extract-zip and yauzl read the mode alone).
    #[test]
    fn a_link_mode_is_a_link_whatever_made_by_says() {
        let mut bytes = crate::kit::zip(&[("l", b"/etc/passwd")]);
        patch_cd(&mut bytes, "l", |e| {
            e[4..6].copy_from_slice(&20u16.to_le_bytes());
            e[38..42].copy_from_slice(&((0o120_777u32) << 16).to_le_bytes());
        });
        let l = open(bytes).list(&mut Free).unwrap().unwrap();
        assert_eq!(l[0].kind, "link");
    }

    #[test]
    fn a_zip_member_is_inflated_only_as_far_as_it_is_read() {
        let big = vec![b'x'; 8 << 20];
        let bytes = crate::kit::zip(&[("big", big.as_slice())]);
        let mut charged = Count::default();
        let start = open(bytes.clone())
            .read_text("big", Some(16), MAX_UNPACKED, &mut charged)
            .unwrap();
        assert_eq!(start.as_deref(), Some("x".repeat(16).as_str()));
        assert!(charged.0 < 1 << 20, "charged {}", charged.0);
        // Read whole, the CRC is checked: a changed byte is refused.
        assert!(
            open(bytes.clone())
                .sha256("big", &mut Free)
                .unwrap()
                .is_some()
        );
        let mut bad = bytes;
        patch_cd(&mut bad, "big", |e| e[16] ^= 1);
        assert_eq!(open(bad).sha256("big", &mut Free).unwrap(), None);
    }

    #[test]
    fn a_member_of_exactly_max_bytes_is_still_checked() {
        let mut bytes = crate::kit::zip(&[("a", b"abcd")]);
        patch_cd(&mut bytes, "a", |e| e[16] ^= 1);
        assert_eq!(
            open(bytes)
                .read_text("a", Some(4), MAX_UNPACKED, &mut Free)
                .unwrap(),
            None
        );
    }

    #[test]
    fn a_cut_inside_a_character_keeps_the_text_before_it() {
        for bytes in [
            crate::kit::tar_gz(&[("t", "hé!".as_bytes())]),
            crate::kit::zip(&[("t", "hé!".as_bytes())]),
        ] {
            let mut a = open(bytes);
            assert_eq!(
                a.read_text("t", Some(2), MAX_UNPACKED, &mut Free).unwrap(),
                Some("h".to_owned())
            );
            assert_eq!(
                a.read_text("t", Some(3), MAX_UNPACKED, &mut Free).unwrap(),
                Some("hé".to_owned())
            );
        }
    }

    /// Code review 10.2 (V5): `archive.text`'s branches — whole text,
    /// a cut at a character boundary, `None` over the read without `max`,
    /// `max` clamped to the read, not UTF-8, and one charge across calls.
    #[test]
    fn whole_text_reads_the_upload_as_text_within_its_bounds() {
        let mut a = open("hé!".as_bytes().to_vec());
        let mut c = Count::default();
        assert_eq!(a.whole_text(None, &mut c).unwrap(), Some("hé!".to_owned()));
        assert_eq!(a.whole_text(Some(2), &mut c).unwrap(), Some("h".to_owned()));
        assert_eq!(
            a.whole_text(Some(3), &mut c).unwrap(),
            Some("hé".to_owned())
        );
        assert_eq!(
            a.whole_text(Some(100), &mut c).unwrap(),
            Some("hé!".to_owned())
        );
        assert_eq!(c.0, 4, "the bytes are charged once, however often read");
        // Not UTF-8, whole or cut inside the bad byte.
        let mut bad = open(vec![b'a', 0xff, b'b']);
        assert_eq!(bad.whole_text(None, &mut Free).unwrap(), None);
        assert_eq!(bad.whole_text(Some(2), &mut Free).unwrap(), None);
        // Over the read: `None` without `max`; `max` past the read is cut
        // to it.
        let big = vec![b'x'; MAX_READ as usize + 10];
        let mut a = open(big);
        let mut c = Count::default();
        assert_eq!(a.whole_text(None, &mut c).unwrap(), None);
        assert_eq!(c.0, 0, "nothing read is charged");
        let t = a.whole_text(Some(MAX_READ * 4), &mut c).unwrap().unwrap();
        assert_eq!(t.len() as u64, MAX_READ);
        assert_eq!(c.0, MAX_READ);
    }

    #[test]
    fn entries_of_limit_zero_is_empty_and_zip_listing_unpacks_nothing() {
        for bytes in [
            crate::kit::tar_gz(&[("a", b"1"), ("b", b"2")]),
            crate::kit::zip(&[("a", b"1"), ("b", b"2")]),
        ] {
            let (seen, why) = open(bytes)
                .entries(Some(0), None, MAX_UNPACKED, false, &mut Free)
                .unwrap();
            assert_eq!((seen.len(), why), (0, "limit"));
        }
        // A zip is listed from its central directory: a small `inflate`
        // does not stop a walk that reads no member.
        let zip = crate::kit::zip(&[("a", &[0u8; 4096]), ("b", b"2")]);
        let (seen, why) = open(zip).entries(None, None, 16, false, &mut Free).unwrap();
        assert_eq!((seen.len(), why), (2, "complete"));
    }

    #[test]
    fn an_ms_dos_directory_is_a_directory() {
        let mut bytes = crate::kit::zip(&[("d", b""), ("f", b"x")]);
        patch_cd(&mut bytes, "d", |e| {
            e[4..6].copy_from_slice(&20u16.to_le_bytes()); // made by MS-DOS
            e[38..42].copy_from_slice(&0x10u32.to_le_bytes());
        });
        let list = open(bytes).list(&mut Free).unwrap().unwrap();
        assert_eq!(list[0].kind, "dir");
        assert_eq!(list[1].kind, "file");
    }

    #[test]
    fn a_member_cut_by_the_walks_bound_is_not_read_short() {
        // 1 KiB may be unpacked: the header and half of `a`.
        let bytes = tar_gz(&[("a", 1024)]);
        let mut a = open(bytes);
        assert_eq!(a.read_text("a", None, 1024, &mut Free).unwrap(), None);
        assert_eq!(
            a.read_text("a", None, MAX_UNPACKED, &mut Free)
                .unwrap()
                .map(|t| t.len()),
            Some(1024)
        );
    }

    #[test]
    fn a_path_that_repeats_once_normalised_fails_closed() {
        use tar::EntryType as T;
        // Every spelling of one path: an extractor writes one file, and
        // which copy wins differs between them.
        for second in ["a", "./a", "a/", ".//a"] {
            let tar = raw_tar(
                &[
                    (b"a", b"first", T::Regular, None),
                    (second.as_bytes(), b"second", T::Regular, None),
                ],
                true,
            );
            let zip = crate::kit::zip(&[("a", b"first"), (second, b"second")]);
            for (format, bytes) in [("tar.gz", tar), ("zip", zip)] {
                let read =
                    |a: &mut Archive| a.read_text("a", None, MAX_UNPACKED, &mut Free).unwrap();
                // A `.tar.gz` lookup stops at the first copy and never
                // sees a repeat past it (host-api-v1); a zip's central
                // directory shows every repeat.
                let first = (format == "tar.gz").then(|| "first".to_owned());
                assert_eq!(read(&mut open(bytes.clone())), first, "{format} {second}");
                let mut a = open(bytes.clone());
                assert_eq!(a.list(&mut Free).unwrap(), None, "{format} {second}");
                // Once a walk of the call has met the repeat, nothing is
                // read from the archive.
                assert_eq!(read(&mut a), None, "{format} {second}");
                assert_eq!(a.sha256("a", &mut Free).unwrap(), None, "{format} {second}");
                let (_, why) = open(bytes.clone())
                    .entries(None, None, MAX_UNPACKED, false, &mut Free)
                    .unwrap();
                assert_eq!(why, "error", "{format} {second}");
                assert_eq!(tree(bytes, ""), None, "{format} {second}");
            }
        }
        // A walk that reaches the repeat before the member it looks for
        // refuses too.
        let tar = raw_tar(
            &[
                (b"a", b"1", T::Regular, None),
                (b"./a", b"2", T::Regular, None),
                (b"b", b"3", T::Regular, None),
            ],
            true,
        );
        assert_eq!(
            open(tar)
                .read_text("b", None, MAX_UNPACKED, &mut Free)
                .unwrap(),
            None
        );
        // Distinct paths stay readable.
        let zip = crate::kit::zip(&[("a", b"1"), ("a/b", b"2"), ("./c", b"3")]);
        assert!(open(zip).list(&mut Free).unwrap().is_some());
    }

    #[test]
    fn a_call_charges_each_inflated_byte_once() {
        let big = vec![b'x'; 1 << 20];
        let files: &[(&str, &[u8])] = &[("pkg/a", b"small"), ("pkg/big", &big)];
        for (format, bytes) in [
            ("tar.gz", crate::kit::tar_gz(files)),
            ("zip", crate::kit::zip(files)),
        ] {
            let mut a = open(bytes);
            let mut c = Count::default();
            assert!(a.git_tree_hash("pkg", &mut c).unwrap().is_some());
            let once = c.0;
            assert!(once >= 1 << 20, "{format}: {once}");
            // Every later walk goes over bytes this call has inflated.
            assert!(a.sha256("pkg/big", &mut c).unwrap().is_some());
            assert!(
                a.read_text("pkg/big", Some(MAX_READ), MAX_UNPACKED, &mut c)
                    .unwrap()
                    .is_some()
            );
            assert!(a.list(&mut c).unwrap().is_some());
            a.entries(None, None, MAX_UNPACKED, false, &mut c).unwrap();
            assert_eq!(c.0, once, "{format}: a re-walk was charged again");
            // A new call is charged afresh.
            let mut fresh = Count::default();
            let mut b = Archive::new(a.reader.clone());
            assert!(b.sha256("pkg/big", &mut fresh).unwrap().is_some());
            assert!(fresh.0 >= 1 << 20, "{format}");
        }
    }

    /// Charges counted; out of time once `late` is set, or past `clock`;
    /// `checks` counts the clock checks.
    #[derive(Default)]
    struct Late {
        count: Count,
        late: bool,
        clock: Option<Clock>,
        checks: u64,
    }

    impl Charge for Late {
        fn read(&mut self, bytes: u64) -> Result<(), HostFault> {
            self.in_time()?;
            self.count.read(bytes)
        }

        fn in_time(&mut self) -> Result<(), HostFault> {
            self.checks += 1;
            if self.late || self.clock.as_ref().is_some_and(Clock::expired) {
                return Err(HostFault::Limit("late".into()));
            }
            Ok(())
        }

        fn clock(&self) -> Option<Clock> {
            self.clock.clone()
        }
    }

    #[test]
    fn a_re_walk_that_charges_nothing_still_checks_the_clock() {
        let big = vec![b'x'; 1 << 20];
        let files: &[(&str, &[u8])] = &[("pkg/a", b"small"), ("pkg/big", &big)];
        for (format, bytes) in [
            ("tar.gz", crate::kit::tar_gz(files)),
            ("zip", crate::kit::zip(files)),
        ] {
            let mut a = open(bytes);
            let mut c = Late::default();
            assert!(a.sha256("pkg/big", &mut c).unwrap().is_some(), "{format}");
            let once = c.count.0;
            // A re-walk charges nothing, but checks the clock as it goes,
            // chunk by chunk, not only at its end.
            c.checks = 0;
            assert!(a.sha256("pkg/big", &mut c).unwrap().is_some(), "{format}");
            assert_eq!(c.count.0, once, "{format}");
            assert!(c.checks >= 16, "{format}: {} checks for 1 MiB", c.checks);
            // Every byte of these walks was charged above: only the clock
            // can stop them.
            c.late = true;
            assert_eq!(
                a.sha256("pkg/big", &mut c),
                Err(HostFault::Limit("late".into())),
                "{format}"
            );
            assert_eq!(
                a.read_text("pkg/big", None, MAX_UNPACKED, &mut c),
                Err(HostFault::Limit("late".into())),
                "{format}"
            );
            assert_eq!(c.count.0, once, "{format}");
        }
    }

    #[test]
    fn a_walk_out_of_time_stops_at_its_raw_input() {
        let big = vec![b'x'; 1 << 20];
        let files: &[(&str, &[u8])] = &[("pkg/big", &big)];
        for (format, bytes) in [
            ("tar.gz", crate::kit::tar_gz(files)),
            ("zip", crate::kit::zip(files)),
        ] {
            let mut a = open(bytes);
            // `late` is not set: only the raw input's clock sees the time.
            let mut c = Late {
                clock: Some(Clock::until(std::time::Instant::now())),
                ..Late::default()
            };
            assert_eq!(
                a.entries(None, None, MAX_UNPACKED, false, &mut c),
                Err(HostFault::Limit("late".into())),
                "{format}"
            );
            assert_eq!(c.count.0, 0, "{format}: nothing was inflated");
        }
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
