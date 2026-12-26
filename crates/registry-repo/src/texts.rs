//! Texts kept on disk (E09 story 3). A root whose documents are derived
//! from its packages' parts (Julia's registry tarball) would hold every
//! package's text at once, several times over, and a registry within its
//! limits writes far more text than it is itself. So the parts lie in one
//! temporary file, without a name, and are read one at a time.

use bytes::Bytes;
use futures_util::StreamExt as _;
use registry_blob::ByteStream;
use registry_types::Digest;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::{Read as _, Result, Seek as _, SeekFrom, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Where a text lies in its [`Texts`].
pub(crate) type Place = (u64, usize);

/// A temporary file of texts, made with the first one and gone with the
/// last user.
#[derive(Debug, Default)]
pub(crate) struct Texts {
    file: Mutex<Option<File>>,
    end: AtomicU64,
}

impl Texts {
    pub(crate) fn add(&self, text: &[u8]) -> Result<Place> {
        let at = self.reserve(text.len());
        self.write(at, text)?;
        Ok((at, text.len()))
    }

    /// Room for a text that comes in pieces, for [`Self::write`].
    pub(crate) fn reserve(&self, len: usize) -> u64 {
        self.end.fetch_add(len as u64, Ordering::Relaxed)
    }

    pub(crate) fn write(&self, at: u64, text: &[u8]) -> Result<()> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let file = match &mut *file {
            Some(f) => f,
            none => none.insert(tempfile::tempfile()?),
        };
        file.seek(SeekFrom::Start(at))?;
        file.write_all(text)
    }

    fn read(&self, (at, len): Place) -> Result<Vec<u8>> {
        let mut out = vec![0; len];
        if let Some(file) = &mut *self.file.lock().unwrap_or_else(PoisonError::into_inner) {
            file.seek(SeekFrom::Start(at))?;
            file.read_exact(&mut out)?;
        }
        Ok(out)
    }
}

/// The `len` bytes at `offset` of the text at `whole`; `None` when it has
/// none there (a corrupt layout is a miss).
pub(crate) fn within(whole: Place, offset: usize, len: usize) -> Option<Place> {
    let end = offset.checked_add(len)?;
    (end <= whole.1).then_some((whole.0 + offset as u64, len))
}

/// The parts of a repository's packages, in package order, each read when
/// it is asked for: what a type derives its root from
/// ([`crate::types::RepoType::derive_root`]).
#[derive(Clone, Debug, Default)]
pub struct PartTexts {
    pub(crate) texts: Arc<Texts>,
    parts: Vec<(String, Place)>,
}

impl PartTexts {
    /// Those of `parts`, by package, in their order.
    pub fn of(parts: impl IntoIterator<Item = (String, Vec<u8>)>) -> Result<Self> {
        let mut out = Self::default();
        for (package, text) in parts {
            out.add(package, &text)?;
        }
        Ok(out)
    }

    /// Adds a part, after the ones there.
    pub fn add(&mut self, package: String, text: &[u8]) -> Result<()> {
        let at = self.texts.add(text)?;
        self.push(package, at);
        Ok(())
    }

    /// In package order, as an aggregate document is.
    pub(crate) fn sort(&mut self) {
        self.parts.sort();
    }

    pub(crate) fn push(&mut self, package: String, at: Place) {
        self.parts.push((package, at));
    }

    /// Reads the parts one after another.
    pub fn iter(&self) -> impl Iterator<Item = Result<Vec<u8>>> + '_ {
        (0..self.parts.len()).map(|n| self.read(n))
    }

    /// The `n`th part (from 0; none there: empty).
    pub fn read(&self, n: usize) -> Result<Vec<u8>> {
        self.parts
            .get(n)
            .map_or_else(|| Ok(Vec::new()), |(_, at)| self.texts.read(*at))
    }

    /// Each part's package, with its place in the parts joined by
    /// `separator`.
    pub(crate) fn places(&self, separator: &str) -> impl Iterator<Item = (&str, u64, usize)> {
        let mut at = 0;
        self.parts.iter().map(move |(package, (_, len))| {
            let here = at;
            at += (len + separator.len()) as u64;
            (package.as_str(), here, *len)
        })
    }

    /// The digest and size of the parts joined by `separator`.
    pub(crate) fn joined(&self, separator: &str) -> Result<(Digest, u64)> {
        let mut hash = Sha256::new();
        let mut size = 0;
        for n in 0..self.parts.len() {
            if n > 0 {
                hash.update(separator);
                size += separator.len();
            }
            let text = self.read(n)?;
            hash.update(&text);
            size += text.len();
        }
        Ok((Digest::from_bytes(hash.finalize().into()), size as u64))
    }

    /// The parts joined by `separator`, one after another.
    pub(crate) fn stream(self, separator: String) -> ByteStream {
        let n = self.parts.len();
        futures_util::stream::iter((0..n).map(move |n| {
            let mut text = self.read(n)?;
            if n > 0 {
                text.splice(0..0, separator.bytes());
            }
            Ok(Bytes::from(text))
        }))
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_blob::digest_of;

    #[tokio::test]
    async fn parts_are_joined_as_their_places_say() {
        let texts: [&[u8]; 4] = [b"one", b"", b"three", b"4"];
        let all = texts.iter().enumerate();
        let parts = PartTexts::of(all.map(|(n, t)| (format!("p{n}"), t.to_vec()))).unwrap();
        let body = texts.join(&b"--"[..]);
        assert_eq!(
            parts.joined("--").unwrap(),
            (digest_of(&body), body.len() as u64)
        );
        for ((name, at, len), text) in parts.places("--").zip(texts) {
            let at = usize::try_from(at).unwrap();
            assert_eq!(&body[at..at + len], text, "{name}");
        }
        let read: Vec<_> = parts.iter().map(|t| t.unwrap()).collect();
        assert_eq!(read, texts);
        let sent: Vec<_> = parts
            .stream("--".into())
            .map(|b| b.unwrap())
            .collect()
            .await;
        assert_eq!(sent.concat(), body);
    }
}
