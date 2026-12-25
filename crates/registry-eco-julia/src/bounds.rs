//! Bounds on what an untrusted file makes a reader do before it is
//! refused: the bytes of a tarball, and what TOML text parses to.

use std::cell::Cell;
use std::io::{Error, Read};
use std::rc::Rc;

/// Most bytes between two members of a tarball: the headers that give the
/// second a long name, link or other attributes, which the tar reader
/// takes into memory whole. A path is read to 4096 bytes.
const MAX_BETWEEN: u64 = 256 << 10;

/// What is still allowed of a tarball: in all, and before the next member.
pub(crate) struct Meter {
    all: Cell<u64>,
    between: Cell<Option<u64>>,
    over: Cell<Option<&'static str>>,
}

impl Meter {
    /// Meters `reader` for a tarball of at most `members` members that
    /// unpack to at most `unpacked` bytes.
    pub(crate) fn new<R: Read>(reader: R, members: usize, unpacked: u64) -> (Rc<Self>, Metered<R>) {
        // Per member: two headers, a long name's block and the padding.
        let headers = (members as u64).saturating_mul(2048) + (1 << 20);
        let meter = Rc::new(Self {
            all: Cell::new(unpacked.saturating_add(headers)),
            between: Cell::new(None),
            over: Cell::new(None),
        });
        (Rc::clone(&meter), Metered { reader, meter })
    }

    /// The next member of `entries`, `unread` bytes of the one before it
    /// still to pass. `Err` says what is wrong with the tarball.
    pub(crate) fn next<'a, R: Read>(
        &self,
        entries: &mut tar::Entries<'a, R>,
        unread: u64,
    ) -> Option<Result<tar::Entry<'a, R>, String>> {
        self.between.set(Some(unread.saturating_add(MAX_BETWEEN)));
        let next = entries.next();
        self.between.set(None);
        Some(next?.map_err(|e| match self.over.get() {
            Some(m) => m.to_owned(),
            None => e.to_string(),
        }))
    }
}

/// A reader that fails past its [`Meter`]'s bounds.
pub(crate) struct Metered<R> {
    reader: R,
    meter: Rc<Meter>,
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let (all, between) = (self.meter.all.get(), self.meter.between.get());
        let most = all.min(between.unwrap_or(u64::MAX));
        if most == 0 && !out.is_empty() {
            let why = if all == 0 {
                "the tarball unpacks too large"
            } else {
                "a member's headers are too large"
            };
            self.meter.over.set(Some(why));
            return Err(Error::other(why));
        }
        let len = out.len().min(usize::try_from(most).unwrap_or(usize::MAX));
        let n = self.reader.read(&mut out[..len])?;
        self.meter.all.set(all - n as u64);
        self.meter.between.set(between.map(|b| b - n as u64));
        Ok(n)
    }
}

/// How many values, tables and lines TOML text can hold at most: each
/// needs one of these signs. Those in strings and comments count too.
pub(crate) fn marks(text: &str) -> usize {
    let mark = |b: &u8| matches!(b, b'=' | b'.' | b',' | b'[' | b'{' | b'\n');
    text.as_bytes().iter().filter(|b| mark(b)).count()
}

/// How many tables and arrays TOML text can hold at most.
pub(crate) fn tables(text: &str) -> usize {
    let mark = |b: &u8| matches!(b, b'.' | b'[' | b'{');
    text.as_bytes().iter().filter(|b| mark(b)).count()
}

/// TOML text of at most `most` [`marks`] (a table takes hundreds of bytes
/// of memory for the two of `.a`).
pub(crate) fn toml(text: &str, most: usize) -> Result<toml::Table, String> {
    if marks(text) > most {
        return Err(format!("it holds more than {most} values and lines"));
    }
    text.parse()
        .map_err(|e: toml::de::Error| e.message().to_owned())
}
