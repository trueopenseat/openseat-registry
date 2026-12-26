//! Tarballs from outside, read within bounds. Every reader of one goes
//! through here: the `tar` crate by itself takes a member's extension
//! headers (a long name or link, extended attributes) into memory whole,
//! so a small archive could take gigabytes before its reader saw a path.

use flate2::read::MultiGzDecoder;
use std::cell::Cell;
use std::io::Read;
use std::rc::Rc;

/// Most bytes between two members of a tarball: the headers that give the
/// second a long name, link or other attributes, which the tar reader
/// takes into memory whole. A path is read to 4096 bytes.
const MAX_BETWEEN: u64 = 256 << 10;
/// Most bytes of headers in all: for each member read what one with a long
/// path and a few attributes needs, and this much more.
const MAX_HEADERS: u64 = 8 << 20;
const HEADERS_PER_MEMBER: u64 = 4096;

/// Whether to read on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Go {
    On,
    /// The reader has what it wanted: the rest is not read.
    Stop,
}

/// Why a tarball is refused; `limit` when it passed one, else it is broken
/// or its reader refused it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub limit: bool,
    pub why: String,
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self { limit: false, why }
    }
}

pub fn over(why: impl Into<String>) -> Refused {
    Refused {
        limit: true,
        why: why.into(),
    }
}

/// What is still allowed of a tarball, counted as its bytes are read,
/// whatever its headers claim.
struct Meter {
    /// Between members rather than in one.
    between: Cell<bool>,
    header: Cell<u64>,
    headers: Cell<u64>,
    data: Cell<u64>,
    over: Cell<bool>,
}

/// A reader that fails past its [`Meter`]'s bounds.
pub struct Metered<R> {
    reader: R,
    meter: Rc<Meter>,
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let m = &self.meter;
        let most = if m.between.get() {
            m.header.get().min(m.headers.get())
        } else {
            m.data.get()
        };
        if most == 0 && !out.is_empty() {
            m.over.set(true);
            return Err(std::io::Error::other("a limit"));
        }
        let len = out.len().min(usize::try_from(most).unwrap_or(usize::MAX));
        let n = self.reader.read(&mut out[..len])?;
        let left = |c: &Cell<u64>| c.set(c.get() - n as u64);
        if m.between.get() {
            left(&m.header);
            left(&m.headers);
        } else {
            left(&m.data);
        }
        Ok(n)
    }
}

/// Gives `each` every member of a gzipped tarball (all its gzip members)
/// of at most `members` members whose data unpacks to at most `unpacked`
/// bytes. As [`members_of`].
pub fn members<R: Read>(
    reader: R,
    members: usize,
    unpacked: u64,
    each: impl FnMut(&mut tar::Entry<'_, Metered<MultiGzDecoder<R>>>) -> Result<Go, Refused>,
) -> Result<(), Refused> {
    members_of(MultiGzDecoder::new(reader), members, unpacked, each)
}

/// Gives `each` every member of a tarball of at most `members` members
/// whose data comes to at most `unpacked` bytes, until it stops; what
/// `each` leaves of a member's data is read past. A sparse member is
/// refused: its header claims bytes the tarball does not hold. A pax
/// global header (`git archive`'s) is given as a member of its kind.
pub fn members_of<R: Read>(
    reader: R,
    members: usize,
    unpacked: u64,
    mut each: impl FnMut(&mut tar::Entry<'_, Metered<R>>) -> Result<Go, Refused>,
) -> Result<(), Refused> {
    let meter = Rc::new(Meter {
        between: Cell::new(true),
        header: Cell::new(MAX_BETWEEN),
        headers: Cell::new(MAX_HEADERS),
        data: Cell::new(unpacked),
        over: Cell::new(false),
    });
    let failed = |e: std::io::Error| match (meter.over.get(), meter.between.get()) {
        (true, true) => {
            Refused::from("the headers of the tarball's members are too large".to_owned())
        }
        (true, false) => over(format!("the tarball unpacks to more than {unpacked} bytes")),
        _ => Refused::from(format!("not a gzipped tarball: {e}")),
    };
    let mut ar = tar::Archive::new(Metered {
        reader,
        meter: Rc::clone(&meter),
    });
    let mut entries = ar.entries().map_err(failed)?;
    let mut seen = 0usize;
    loop {
        meter.between.set(true);
        meter.header.set(MAX_BETWEEN);
        meter
            .headers
            .set(meter.headers.get().saturating_add(HEADERS_PER_MEMBER));
        let Some(e) = entries.next() else {
            return Ok(());
        };
        let mut e = e.map_err(failed)?;
        meter.between.set(false);
        seen += 1;
        if seen > members {
            return Err(over(format!("the tarball has more than {members} members")));
        }
        if e.header().entry_type() == tar::EntryType::GNUSparse {
            return Err(Refused::from(
                "a member of kind GNUSparse is neither file, directory nor link".to_owned(),
            ));
        }
        let go = each(&mut e).map_err(|r| {
            if meter.over.get() {
                failed(std::io::Error::other(r.why))
            } else {
                r
            }
        })?;
        if go == Go::Stop {
            return Ok(());
        }
        std::io::copy(&mut e, &mut std::io::sink()).map_err(failed)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use tar::EntryType;

    /// A gzipped tarball of (kind, name, body size) members.
    fn tarball(members: &[(EntryType, &str, usize)]) -> Vec<u8> {
        let gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (kind, name, size) in members {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*kind);
            h.set_mode(0o644);
            h.set_size(*size as u64);
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_cksum();
            let body = std::io::repeat(b'a').take(*size as u64);
            b.append(&h, body).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    fn read(tar: &[u8], most: usize, unpacked: u64) -> Result<Vec<usize>, Refused> {
        let mut names = Vec::new();
        members(tar, most, unpacked, |e| {
            names.push(e.path_bytes().len());
            Ok(Go::On)
        })?;
        Ok(names)
    }

    const LONG: (EntryType, &str) = (EntryType::GNULongName, "././@LongLink");

    #[test]
    fn headers_are_bounded_for_a_member_and_in_all() {
        let of = |n: usize| tarball(&[(LONG.0, LONG.1, n), (EntryType::Regular, "x", 0)]);
        assert_eq!(read(&of(200 << 10), 9, 9).unwrap(), [200 << 10]);
        let e = read(&of(64 << 20), 9, 9).unwrap_err();
        assert!(e.why.contains("headers"), "{e:?}");
        assert!(!e.limit);
        let pair = [(LONG.0, LONG.1, 200 << 10), (EntryType::Regular, "x", 0)];
        assert_eq!(read(&tarball(&pair.repeat(40)), 99, 9).unwrap().len(), 40);
        let e = read(&tarball(&pair.repeat(60)), 99, 9).unwrap_err();
        assert!(e.why.contains("headers"), "{e:?}");
    }

    #[test]
    fn data_and_members_are_bounded_as_they_are_read() {
        let two = tarball(&[
            (EntryType::Regular, "a", 600),
            (EntryType::Directory, "b", 400),
        ]);
        assert_eq!(read(&two, 2, 1_000).unwrap(), [1, 1]);
        let e = read(&two, 2, 999).unwrap_err();
        assert!(e.limit && e.why.contains("999 bytes"), "{e:?}");
        let e = read(&two, 1, 1_000).unwrap_err();
        assert!(e.limit && e.why.contains("1 members"), "{e:?}");
        assert!(read(b"no gzip", 9, 9).unwrap_err().why.contains("not a"));
    }

    #[test]
    fn a_reader_that_stops_reads_no_more() {
        let two = tarball(&[(EntryType::Regular, "a", 1), (EntryType::Regular, "b", 99)]);
        let mut seen = 0;
        members(&two[..], 9, 1, |_| {
            seen += 1;
            Ok(Go::Stop)
        })
        .unwrap();
        assert_eq!(seen, 1);
    }

    #[test]
    fn a_sparse_member_is_refused() {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::GNUSparse);
        h.set_size(0);
        let gnu = h.as_gnu_mut().unwrap();
        gnu.name[0] = b's';
        gnu.sparse[0].offset.copy_from_slice(b"77777777777\0");
        gnu.sparse[0].numbytes.copy_from_slice(b"00000000000\0");
        gnu.realsize.copy_from_slice(b"77777777777\0");
        h.set_cksum();
        let gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        b.append(&h, std::io::empty()).unwrap();
        let tar = b.into_inner().unwrap().finish().unwrap();
        assert!(read(&tar, 9, u64::MAX).unwrap_err().why.contains("Sparse"));
    }
}
