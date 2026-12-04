//! A streaming `multipart/form-data` reader (RFC 7578) for the legacy
//! upload API (twine, `uv publish`): small fields are read into memory up
//! to a bound, a file part is handed on chunk by chunk, so an upload is
//! never held whole here.

use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use registry_types::{Error, RegistryCode};

/// The most bytes of one part's headers.
const MAX_HEADERS: usize = 16 << 10;

fn invalid(problem: impl Into<String>) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the upload form is not valid")
        .with_detail(serde_json::json!({ "field": "body", "problem": problem.into() }))
}

/// The boundary of a `multipart/form-data` content type.
pub fn boundary(content_type: &str) -> Option<String> {
    let mut parts = content_type.split(';');
    if !parts
        .next()?
        .trim()
        .eq_ignore_ascii_case("multipart/form-data")
    {
        return None;
    }
    for p in parts {
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() && v.len() <= 200 {
                return Some(v.to_owned());
            }
        }
    }
    None
}

/// One part's `Content-Disposition`: its field name and file name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartHead {
    pub name: String,
    pub filename: Option<String>,
}

/// The parameters of a `Content-Disposition` value (`name="x"`, quoted
/// strings with `\` escapes, or tokens).
fn disposition(value: &str) -> Option<PartHead> {
    let (kind, mut rest) = value.split_once(';').unwrap_or((value, ""));
    if !kind.trim().eq_ignore_ascii_case("form-data") {
        return None;
    }
    let mut name = None;
    let mut filename = None;
    loop {
        rest = rest.trim_start_matches([';', ' ', '\t']);
        if rest.is_empty() {
            break;
        }
        let (key, after) = rest.split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        let after = after.trim_start();
        let (val, next) = if let Some(q) = after.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = q.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            out.push(n);
                        }
                    }
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    c => out.push(c),
                }
            }
            (out, &q[end?..])
        } else {
            let end = after.find(';').unwrap_or(after.len());
            (after[..end].trim().to_owned(), &after[end..])
        };
        match key.as_str() {
            "name" => name = Some(val),
            "filename" => filename = Some(val),
            _ => {}
        }
        rest = next;
    }
    Some(PartHead {
        name: name?,
        filename,
    })
}

/// Reads a multipart body part by part.
pub struct Multipart<S> {
    stream: S,
    buf: BytesMut,
    /// `\r\n--<boundary>`.
    delim: Vec<u8>,
    state: State,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before the first delimiter.
    Preamble,
    /// Right after a delimiter: headers or the end follow.
    Between,
    /// Inside a part's body.
    Body,
    End,
}

impl<S, E> Multipart<S>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    pub fn new(stream: S, boundary: &str) -> Self {
        let mut buf = BytesMut::new();
        // The body starts with `--<boundary>`: a leading CRLF makes the
        // first delimiter look like every other one.
        buf.extend_from_slice(b"\r\n");
        Self {
            stream,
            buf,
            delim: format!("\r\n--{boundary}").into_bytes(),
            state: State::Preamble,
        }
    }

    /// Reads more of the body; `false` at its end.
    async fn fill(&mut self) -> Result<bool, Error> {
        match self.stream.next().await {
            Some(Ok(b)) => {
                self.buf.extend_from_slice(&b);
                Ok(true)
            }
            Some(Err(e)) => Err(invalid(format!("the body could not be read: {e}"))),
            None => Ok(false),
        }
    }

    fn find(&self, needle: &[u8]) -> Option<usize> {
        self.buf.windows(needle.len()).position(|w| w == needle)
    }

    /// The next part's head, after skipping what is left of the current
    /// one; `None` after the last part.
    pub async fn next_part(&mut self) -> Result<Option<PartHead>, Error> {
        loop {
            match self.state {
                State::End => return Ok(None),
                State::Body => while self.chunk().await?.is_some() {},
                State::Preamble => {
                    if let Some(i) = self.find(&self.delim.clone()) {
                        let _ = self.buf.split_to(i + self.delim.len());
                        self.state = State::Between;
                    } else {
                        let keep = self.delim.len().saturating_sub(1);
                        if self.buf.len() > keep {
                            let _ = self.buf.split_to(self.buf.len() - keep);
                        }
                        if !self.fill().await? {
                            return Err(invalid("no multipart boundary"));
                        }
                    }
                }
                State::Between => {
                    while self.buf.len() < 2 {
                        if !self.fill().await? {
                            return Err(invalid("the body ends inside a delimiter"));
                        }
                    }
                    if self.buf.starts_with(b"--") {
                        self.state = State::End;
                        return Ok(None);
                    }
                    // RFC 2046: a delimiter is followed by optional
                    // whitespace and CRLF. Anything else means the bytes
                    // were no delimiter: refused, never cut there.
                    let eol = loop {
                        if let Some(i) = self.find(b"\r\n") {
                            break i;
                        }
                        if self.buf.len() > MAX_HEADERS {
                            return Err(invalid("a part's headers are too long"));
                        }
                        if !self.fill().await? {
                            return Err(invalid("the body ends inside a delimiter"));
                        }
                    };
                    if !self.buf[..eol].iter().all(|b| matches!(b, b' ' | b'\t')) {
                        return Err(invalid(
                            "a boundary inside a part is followed by other bytes",
                        ));
                    }
                    let end = loop {
                        if let Some(i) = self.find(b"\r\n\r\n") {
                            break i;
                        }
                        if self.buf.len() > MAX_HEADERS {
                            return Err(invalid("a part's headers are too long"));
                        }
                        if !self.fill().await? {
                            return Err(invalid("the body ends inside a part's headers"));
                        }
                    };
                    let head = self.buf.split_to(end + 4);
                    let text = String::from_utf8_lossy(&head);
                    let mut found = None;
                    for line in text.split("\r\n").skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-disposition")
                        {
                            found = disposition(v.trim());
                        }
                    }
                    self.state = State::Body;
                    return found
                        .map(Some)
                        .ok_or_else(|| invalid("a part has no form-data Content-Disposition"));
                }
            }
        }
    }

    /// The next bytes of the current part's body; `None` at its end.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        if self.state != State::Body {
            return Ok(None);
        }
        loop {
            let delim = self.delim.len();
            if let Some(i) = self.find(&self.delim.clone()) {
                if i > 0 {
                    return Ok(Some(self.buf.split_to(i).freeze()));
                }
                let _ = self.buf.split_to(delim);
                self.state = State::Between;
                return Ok(None);
            }
            // Everything but a possible start of the delimiter is body.
            if self.buf.len() >= delim {
                let n = self.buf.len() - (delim - 1);
                return Ok(Some(self.buf.split_to(n).freeze()));
            }
            if !self.fill().await? {
                return Err(invalid("the body ends inside a part"));
            }
        }
    }

    /// The current part's body as text, at most `max` bytes.
    pub async fn text(&mut self, max: usize) -> Result<String, Error> {
        let mut out = Vec::new();
        while let Some(c) = self.chunk().await? {
            out.extend_from_slice(&c);
            if out.len() > max {
                return Err(invalid(format!("a form field is longer than {max} bytes")));
            }
        }
        String::from_utf8(out).map_err(|_| invalid("a form field is not UTF-8"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(parts: &[(&str, Option<&str>, &[u8])], b: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, file, data) in parts {
            out.extend_from_slice(format!("--{b}\r\n").as_bytes());
            match file {
                Some(f) => out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
                ),
                None => out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                ),
            }
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{b}--\r\n").as_bytes());
        out
    }

    async fn read_all(raw: Vec<u8>, b: &str, chunk: usize) -> Vec<(PartHead, Vec<u8>)> {
        let chunks: Vec<Result<Bytes, std::io::Error>> = raw
            .chunks(chunk)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let mut m = Multipart::new(futures_util::stream::iter(chunks), b);
        let mut out = Vec::new();
        while let Some(h) = m.next_part().await.unwrap() {
            let mut data = Vec::new();
            while let Some(c) = m.chunk().await.unwrap() {
                data.extend_from_slice(&c);
            }
            out.push((h, data));
        }
        out
    }

    #[tokio::test]
    async fn parts_read_whatever_the_chunking() {
        let b = "----x7";
        // A file whose bytes hold CRLF, dashes and most of the delimiter.
        let file: Vec<u8> = b"\r\n--\r\n------x\r\n------x"
            .iter()
            .copied()
            .chain(0..=255u8)
            .collect();
        let raw = body(
            &[
                (":action", None, b"file_upload"),
                ("name", None, b"Acme_Utils"),
                ("content", Some("a b.whl"), &file),
            ],
            b,
        );
        for chunk in [1, 2, 3, 7, 64, 100_000] {
            let got = read_all(raw.clone(), b, chunk).await;
            assert_eq!(got.len(), 3, "chunk {chunk}");
            assert_eq!(got[0].0.name, ":action");
            assert_eq!(got[0].1, b"file_upload");
            assert_eq!(got[1].1, b"Acme_Utils");
            assert_eq!(got[2].0.filename.as_deref(), Some("a b.whl"));
            assert_eq!(got[2].1, file, "chunk {chunk}");
        }
    }

    #[tokio::test]
    async fn broken_bodies_are_refused() {
        let b = "B";
        let mut raw = body(&[("name", None, b"x")], b);
        raw.truncate(raw.len() - 8);
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![Ok(Bytes::from(raw))];
        let mut m = Multipart::new(futures_util::stream::iter(chunks), b);
        m.next_part().await.unwrap();
        let e = m.text(100).await.unwrap_err();
        assert_eq!(e.code, RegistryCode::RequestInvalid);
        let chunks: Vec<Result<Bytes, std::io::Error>> =
            vec![Ok(Bytes::from_static(b"no boundary here"))];
        let mut m = Multipart::new(futures_util::stream::iter(chunks), b);
        assert!(m.next_part().await.is_err());
    }

    #[tokio::test]
    async fn a_delimiter_followed_by_other_bytes_is_refused() {
        let b = "B";
        let raw = b"--B\r\nContent-Disposition: form-data; name=\"content\"; filename=\"a.whl\"\r\n\r\nPK\r\n--BX\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n9\r\n--B--\r\n";
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![Ok(Bytes::from_static(raw))];
        let mut m = Multipart::new(futures_util::stream::iter(chunks), b);
        assert_eq!(m.next_part().await.unwrap().unwrap().name, "content");
        while m.chunk().await.unwrap().is_some() {}
        let e = m.next_part().await.unwrap_err();
        assert_eq!(e.code, RegistryCode::RequestInvalid);
        // Transport padding before the CRLF is allowed.
        let raw = b"--B \t\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--";
        let got = read_all(raw.to_vec(), b, 3).await;
        assert_eq!(got[0].1, b"1");
    }

    #[test]
    fn dispositions_and_boundaries_parse() {
        assert_eq!(
            boundary("multipart/form-data; boundary=\"abc\""),
            Some("abc".into())
        );
        assert_eq!(boundary("multipart/form-data;boundary=x"), Some("x".into()));
        assert_eq!(boundary("application/json"), None);
        assert_eq!(
            disposition("form-data; name=\"content\"; filename=\"a\\\"b.whl\""),
            Some(PartHead {
                name: "content".into(),
                filename: Some("a\"b.whl".into())
            })
        );
        assert_eq!(
            disposition("form-data; name=version").unwrap().name,
            "version"
        );
        assert_eq!(disposition("attachment; name=\"x\""), None);
        assert_eq!(disposition("form-data; filename=\"x\""), None);
    }
}
