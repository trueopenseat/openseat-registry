//! Bounds on what an untrusted file makes a reader do before it is
//! refused: the bytes of a tarball, and what TOML text parses to.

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

/// Why a tarball is refused; `limit` when it passed one, else it is broken
/// or its reader refused it.
pub(crate) struct Refused {
    pub limit: bool,
    pub why: String,
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self { limit: false, why }
    }
}

pub(crate) fn over(why: impl Into<String>) -> Refused {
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
pub(crate) struct Metered<R> {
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

/// Gives `each` every member of a gzipped tarball of at most `members`
/// members whose data unpacks to at most `unpacked` bytes; what `each`
/// leaves of a member's data is read past. A sparse member is refused: its
/// header claims bytes the tarball does not hold.
pub(crate) fn members<R: Read>(
    reader: R,
    members: usize,
    unpacked: u64,
    mut each: impl FnMut(&mut tar::Entry<'_, Metered<MultiGzDecoder<R>>>) -> Result<(), Refused>,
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
        reader: MultiGzDecoder::new(reader),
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
        match e.header().entry_type() {
            tar::EntryType::GNUSparse => {
                return Err(Refused::from(
                    "a member of kind GNUSparse is neither file, directory nor link".to_owned(),
                ));
            }
            // `git archive`'s pax global header (the commit id): no member.
            tar::EntryType::XGlobalHeader => {}
            _ => each(&mut e).map_err(|r| {
                if meter.over.get() {
                    failed(std::io::Error::other(r.why))
                } else {
                    r
                }
            })?,
        }
        std::io::copy(&mut e, &mut std::io::sink()).map_err(failed)?;
    }
}

/// What parsing TOML text can take memory for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Toml {
    /// The parts the parser cuts the text into before it reads any: each
    /// sign, line end and run of blanks or of other characters is one
    /// (those in strings and comments count too, though they are none).
    pub tokens: usize,
    /// How many tables and arrays there can be: each needs a `.`, `[` or
    /// `{`, and takes hundreds of bytes.
    pub tables: usize,
}

impl Toml {
    pub(crate) fn of(text: &str) -> Self {
        let (mut tokens, mut tables) = (0, 0);
        // 0: a sign, never one with its neighbour; 1: blanks; 2: the rest.
        let mut last = 0;
        for b in text.bytes() {
            let kind = match b {
                b'.' | b'[' | b'{' => {
                    tables += 1;
                    0
                }
                b'=' | b',' | b']' | b'}' | b'"' | b'\'' | b'#' | b'\r' | b'\n' => 0,
                b' ' | b'\t' => 1,
                _ => 2,
            };
            tokens += usize::from(kind == 0 || kind != last);
            last = kind;
        }
        Self { tokens, tables }
    }

    /// Refuses more than `most`.
    pub(crate) fn within(self, most: Self) -> Result<(), String> {
        if self.tokens > most.tokens {
            return Err(format!("it has more than {} parts", most.tokens));
        }
        if self.tables > most.tables {
            return Err(format!("it holds more than {} tables", most.tables));
        }
        Ok(())
    }
}

/// TOML text of at most `most`.
pub(crate) fn toml(text: &str, most: Toml) -> Result<toml::Table, String> {
    Toml::of(text).within(most)?;
    parse(text)
}

pub(crate) fn parse(text: &str) -> Result<toml::Table, String> {
    text.parse()
        .map_err(|e: toml::de::Error| e.message().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_needs_a_sign_and_a_value_two_tokens() {
        let at = |t: &str| (Toml::of(t).tokens, Toml::of(t).tables);
        assert_eq!(at("a = 1\n"), (6, 0));
        assert_eq!(at("a.b.c={d=[1,2]}"), (15, 4));
        assert_eq!(at("]}]}"), (4, 0));
        assert_eq!(at("a a a "), (6, 0));
        assert_eq!(at("\"\"\"\""), (4, 0));
        let most = Toml {
            tokens: 6,
            tables: 0,
        };
        assert!(toml("a = 1\n", most).is_ok());
        assert!(toml("a = 1\n\n", most).is_err());
        assert!(toml("a.b=1", most).is_err());
    }
}
