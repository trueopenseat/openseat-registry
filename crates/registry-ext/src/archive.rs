//! `archive.list` and `archive.read`: the script's only view of an upload,
//! read by the host. The script never sees bytes (Starlark has none): it
//! gets the member list and members that are UTF-8 text. Nothing is
//! extracted or executed (INV-2).
//!
//! Spike scope: `.tar.gz` over the whole archive in memory, as
//! `ArchiveReader` gives it today; story 4.2 moves this onto ranged reads.

use flate2::read::GzDecoder;
use serde_json::{Value, json};
use std::cell::Cell;
use std::io::Read;
use std::rc::Rc;

/// Most members walked, and most bytes unpacked, per walk.
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_UNPACKED: u64 = 256 << 20;
/// Most bytes `archive.read` returns.
pub const MAX_READ: u64 = 1 << 20;

/// One member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    pub kind: &'static str,
}

impl Entry {
    pub fn to_json(&self) -> Value {
        json!({ "path": self.path, "size": self.size, "type": self.kind })
    }
}

fn kind(t: tar::EntryType) -> &'static str {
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

/// Gives at most `left` bytes of `inner`, and records whether `inner`
/// had more: a stream cut at a header boundary otherwise reads as a
/// complete archive.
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

/// Walks the archive, calling `visit` per member until it returns `false`.
/// `None` when the bytes are not a readable `.tar.gz`, hold more than
/// [`MAX_ENTRIES`] members or unpack to more than [`MAX_UNPACKED`] bytes
/// before the walk ends.
fn walk(bytes: &[u8], visit: impl FnMut(&Entry, &mut dyn Read) -> bool) -> Option<()> {
    walk_within(bytes, MAX_UNPACKED, visit)
}

fn walk_within(
    bytes: &[u8],
    max_unpacked: u64,
    mut visit: impl FnMut(&Entry, &mut dyn Read) -> bool,
) -> Option<()> {
    let over = Rc::new(Cell::new(false));
    let gz = Capped {
        inner: GzDecoder::new(bytes),
        left: max_unpacked,
        over: Rc::clone(&over),
    };
    let mut archive = tar::Archive::new(gz);
    let entries = archive.entries().ok()?;
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ENTRIES {
            return None;
        }
        let mut entry = entry.ok()?;
        let path = entry.path().ok()?.to_string_lossy().into_owned();
        let e = Entry {
            path,
            size: entry.header().size().ok()?,
            kind: kind(entry.header().entry_type()),
        };
        if !visit(&e, &mut entry) {
            return Some(());
        }
    }
    // The members seen so far may not be all of them.
    (!over.get()).then_some(())
}

/// Every member, in archive order; `None` when unreadable.
pub fn list(bytes: &[u8]) -> Option<Vec<Entry>> {
    let mut out = Vec::new();
    walk(bytes, |e, _| {
        out.push(e.clone());
        true
    })?;
    Some(out)
}

/// The text of the first regular-file member at `path`, at most
/// [`MAX_READ`] bytes; `None` when absent, not a regular file, larger, not
/// UTF-8, or the archive is unreadable up to it.
pub fn read(bytes: &[u8], path: &str) -> Option<String> {
    let mut found: Option<Option<String>> = None;
    walk(bytes, |e, r| {
        if e.path != path {
            return true;
        }
        found = Some(if e.kind != "file" || e.size > MAX_READ {
            None
        } else {
            let mut text = String::new();
            r.take(MAX_READ)
                .read_to_string(&mut text)
                .ok()
                .map(|_| text)
        });
        false
    })?;
    found.flatten()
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

    fn paths(bytes: &[u8], max: u64) -> Option<Vec<String>> {
        let mut out = Vec::new();
        walk_within(bytes, max, |e, _| {
            out.push(e.path.clone());
            true
        })?;
        Some(out)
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
        let mut seen = Vec::new();
        let r = walk_within(&bytes, 1024, |e, _| {
            seen.push(e.path.clone());
            false
        });
        assert_eq!((r, seen), (Some(()), vec!["a".to_owned()]));
    }
}
