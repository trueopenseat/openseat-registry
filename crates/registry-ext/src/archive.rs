//! `archive.list` and `archive.read`: the script's only view of an upload,
//! read by the host. The script never sees bytes (Starlark has none): it
//! gets the member list and members that are UTF-8 text. Nothing is
//! extracted or executed (INV-2).
//!
//! Spike scope: `.tar.gz` over the whole archive in memory, as
//! `ArchiveReader` gives it today; story 4.2 moves this onto ranged reads.

use flate2::read::GzDecoder;
use serde_json::{Value, json};
use std::io::Read;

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

/// Walks the archive, calling `visit` per member until it returns `false`.
/// `None` when the bytes are not a readable `.tar.gz` or hold more than
/// [`MAX_ENTRIES`] members.
fn walk(bytes: &[u8], mut visit: impl FnMut(&Entry, &mut dyn Read) -> bool) -> Option<()> {
    let gz = GzDecoder::new(bytes).take(MAX_UNPACKED);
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
    Some(())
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
