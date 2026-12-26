//! Texts kept on disk (E09 story 3). A root whose documents are derived
//! from its packages' parts (Julia's registry tarball) would hold every
//! package's text at once, several times over, and a registry within its
//! limits writes far more text than it is itself. So the parts lie in one
//! temporary file, without a name, and are read one at a time. The file is
//! in a directory of the server's own data: an installation need not have
//! any other place to write.

use crate::index_turn::Turn;
use bytes::Bytes;
use futures_util::StreamExt as _;
use registry_blob::ByteStream;
use registry_types::Digest;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read as _, Result, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// A file without a name in `dir`, which is made when it is not there, but
/// not what it is in: a data directory that vanished (a lost mount) is not
/// to come back empty and with other permissions.
pub fn scratch_file(dir: &Path) -> Result<File> {
    match tempfile::tempfile_in(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(dir) {
                // Another made it meanwhile.
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            tempfile::tempfile_in(dir)
        }
        made => made,
    }
}

/// Where a text lies in its [`Texts`].
pub(crate) type Place = (u64, usize);

/// How much of the file one step reads or writes, about.
const STEP: usize = 1 << 20;

/// A temporary file of texts, made with the first one and gone with the
/// last user.
#[derive(Debug)]
pub(crate) struct Texts {
    /// Of a first sync's: the turn it has. Whatever makes texts or reads
    /// them for it, or renders beside that, takes as much as the index did,
    /// and can go on for a while when the sync is stopped: the turn goes
    /// with the last of them.
    pub(crate) turn: Option<Arc<Turn>>,
    dir: Arc<Path>,
    file: Mutex<Option<File>>,
    end: AtomicU64,
    failed: OnceLock<String>,
}

impl Texts {
    fn new(dir: &Path, turn: Option<Arc<Turn>>) -> Arc<Self> {
        Arc::new(Self {
            turn,
            dir: dir.into(),
            file: Mutex::default(),
            end: AtomicU64::default(),
            failed: OnceLock::new(),
        })
    }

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
        let mut write = || {
            let file = match &mut *file {
                Some(f) => f,
                none => none.insert(scratch_file(&self.dir)?),
            };
            file.seek(SeekFrom::Start(at))?;
            file.write_all(text)
        };
        write().map_err(|e| self.fail(&e))
    }

    fn read(&self, (at, len): Place) -> Result<Vec<u8>> {
        let mut out = vec![0; len];
        if let Some(file) = &mut *self.file.lock().unwrap_or_else(PoisonError::into_inner) {
            file.seek(SeekFrom::Start(at))
                .and_then(|_| file.read_exact(&mut out))
                .map_err(|e| self.fail(&e))?;
        }
        Ok(out)
    }

    fn fail(&self, e: &std::io::Error) -> std::io::Error {
        let what = format!("a temporary file in {}: {e}", self.dir.display());
        self.failed.get_or_init(|| what.clone());
        std::io::Error::new(e.kind(), what)
    }

    /// What failed first, whoever was told: a type that derives a root, or
    /// the blob store that a document is streamed to, reports it as its own
    /// failure.
    pub(crate) fn failed(&self) -> Option<std::io::Error> {
        self.failed.get().cloned().map(std::io::Error::other)
    }

    /// [`Self::write`] off the threads that answer requests.
    pub(crate) async fn write_aside(self: &Arc<Self>, at: u64, text: Vec<u8>) -> Result<()> {
        let this = self.clone();
        aside(move || this.write(at, &text)).await
    }

    /// A text that comes in pieces, whole and by itself, of `len` bytes.
    pub(crate) async fn take_in(self: &Arc<Self>, len: usize, mut text: ByteStream) -> Taken {
        let start = self.reserve(len);
        let (mut at, mut held) = (start, Vec::new());
        while let Some(piece) = text.next().await {
            held.extend_from_slice(&piece.map_err(NotTaken::Unread)?);
            if held.len() >= STEP {
                let piece = std::mem::take(&mut held);
                let len = piece.len() as u64;
                self.write_aside(at, piece).await.map_err(NotTaken::Disk)?;
                at += len;
            }
        }
        self.write_aside(at, held).await.map_err(NotTaken::Disk)?;
        Ok((start, len))
    }
}

/// Why a text was not taken in: its source, or the disk.
pub(crate) enum NotTaken {
    Unread(std::io::Error),
    Disk(std::io::Error),
}

type Taken = std::result::Result<Place, NotTaken>;

/// Work on the disk, off the threads that answer requests.
pub(crate) async fn aside<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(done) => done,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => Err(std::io::Error::other(e)),
    }
}

/// The `len` bytes at `offset` of the text at `whole`; `None` when it has
/// none there (a corrupt layout is a miss).
pub(crate) fn within(whole: Place, offset: usize, len: usize) -> Option<Place> {
    let end = offset.checked_add(len)?;
    (end <= whole.1).then_some((whole.0 + offset as u64, len))
}

/// Parts by their digests: what a root's assembly need not read back. A
/// cache and no more: which parts there are, the store says.
#[derive(Debug)]
pub(crate) struct Kept {
    pub(crate) texts: Arc<Texts>,
    pub(crate) at: HashMap<Digest, Place>,
}

impl Kept {
    /// None yet; their file will be in `dir`. `turn`: of the sync they are
    /// for.
    pub(crate) fn new(dir: &Path, turn: Option<Arc<Turn>>) -> Self {
        Self {
            texts: Texts::new(dir, turn),
            at: HashMap::new(),
        }
    }

    pub(crate) async fn get(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        let Some(at) = self.at.get(digest).copied() else {
            return Ok(None);
        };
        let texts = self.texts.clone();
        aside(move || texts.read(at)).await.map(Some)
    }
}

/// The parts of a repository's packages, in package order, each read when
/// it is asked for: what a type derives its root from
/// ([`crate::types::RepoType::derive_root`]).
#[derive(Clone, Debug)]
pub struct PartTexts {
    pub(crate) texts: Arc<Texts>,
    parts: Vec<(String, Place)>,
}

impl PartTexts {
    pub(crate) fn within(texts: Arc<Texts>) -> Self {
        Self {
            texts,
            parts: Vec::new(),
        }
    }

    /// None yet; their file will be in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self {
            texts: Texts::new(dir, None),
            parts: Vec::new(),
        }
    }

    /// Those of `parts`, by package, in their order, on disk in `dir`.
    pub fn of(dir: &Path, parts: impl IntoIterator<Item = (String, Vec<u8>)>) -> Result<Self> {
        let mut out = Self::new(dir);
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

    /// [`Self::add`] off the threads that answer requests.
    pub(crate) async fn keep(&mut self, package: String, text: Vec<u8>) -> Result<()> {
        let len = text.len();
        let at = self.texts.reserve(len);
        self.texts.write_aside(at, text).await?;
        self.push(package, (at, len));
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

    /// The parts joined by `separator`, some at a time, read off the
    /// threads that answer requests.
    pub(crate) fn stream(self, separator: String) -> ByteStream {
        let parts = Arc::new(self);
        futures_util::stream::try_unfold(0, move |from| {
            let (parts, separator) = (parts.clone(), separator.clone());
            async move {
                if from == parts.parts.len() {
                    return Ok(None);
                }
                aside(move || {
                    let (mut out, mut n) = (Vec::new(), from);
                    while n < parts.parts.len() && (n == from || out.len() < STEP) {
                        if n > 0 {
                            out.extend_from_slice(separator.as_bytes());
                        }
                        out.append(&mut parts.read(n)?);
                        n += 1;
                    }
                    Ok(Some((Bytes::from(out), n)))
                })
                .await
            }
        })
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
        let dir = tempfile::tempdir().unwrap();
        let named = all.map(|(n, t)| (format!("p{n}"), t.to_vec()));
        let parts = PartTexts::of(dir.path(), named).unwrap();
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

    /// Texts longer than a step, one that comes in pieces among them.
    #[tokio::test]
    async fn long_texts_are_taken_in_and_sent_whole() {
        let dir = tempfile::tempdir().unwrap();
        let mut parts = PartTexts::new(dir.path());
        let long: Vec<u8> = (0u32..800_000).flat_map(u32::to_le_bytes).collect();
        let pieces: Vec<_> = long.chunks(300_000).map(Bytes::copy_from_slice).collect();
        let pieces = futures_util::stream::iter(pieces.into_iter().map(Ok)).boxed();
        let taken = parts.texts.clone().take_in(long.len(), pieces).await;
        parts.keep("a".into(), b"short".to_vec()).await.unwrap();
        parts.push("b".into(), taken.unwrap_or_else(|_| panic!("taken")));
        parts.keep("c".into(), long.clone()).await.unwrap();
        let body = [b"short", &long[..], &long[..]].join(&b"\n"[..]);
        let sent: Vec<_> = parts
            .stream("\n".into())
            .map(|b| b.unwrap())
            .collect()
            .await;
        assert!(sent.len() > 1, "not at once");
        assert!(sent.concat() == body);
        assert_eq!(dir.path().read_dir().unwrap().count(), 0, "without a name");
    }

    #[test]
    fn a_vanished_data_directory_is_not_made_again() {
        let data = tempfile::tempdir().unwrap();
        scratch_file(&data.path().join("tmp")).unwrap();
        scratch_file(&data.path().join("tmp")).unwrap();
        let gone = data.path().join("gone");
        let e = scratch_file(&gone.join("tmp")).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(!gone.exists());
    }

    /// A directory that cannot be written is named, also by who asks later.
    #[tokio::test]
    async fn a_failure_names_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let no_dir = dir.path().join("tmp");
        std::fs::write(&no_dir, "a file in its place").unwrap();
        let mut parts = PartTexts::new(&no_dir);
        let e = parts.keep("a".into(), vec![1]).await.unwrap_err();
        assert!(e.to_string().contains(&*no_dir.to_string_lossy()), "{e}");
        let again = parts.texts.failed().unwrap();
        assert_eq!(again.to_string(), e.to_string());
    }
}
