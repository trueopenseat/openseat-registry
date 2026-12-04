//! Wheel and sdist builders for tests: small, valid distributions that
//! pip, uv and twine accept. Never part of a release build's behaviour.

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::Digest as _;
use std::io::Write;

/// A distribution to build.
#[derive(Clone, Debug)]
pub struct Dist {
    pub name: String,
    pub version: String,
    pub requires_python: Option<String>,
    pub requires_dist: Vec<String>,
    pub metadata_version: String,
    /// Extra text in the module, to make other bytes of the same file.
    pub payload: String,
    pub metadata: bool,
}

/// URL-safe base64 without padding (wheel RECORD hashes).
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// A zip of stored (uncompressed) members.
pub fn zip(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in members {
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let crc = crc.sum();
        let offset = out.len() as u32;
        let size = data.len() as u32;
        let nlen = name.len() as u16;
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21u16.to_le_bytes()); // date 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&nlen.to_le_bytes());
        central.extend_from_slice(&[0; 8]); // extra, comment, disk, internal attrs
        central.extend_from_slice(&0o100644u32.wrapping_shl(16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    let n = members.len() as u16;
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]);
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

impl Dist {
    pub fn new(name: &str, version: &str) -> Self {
        Self {
            name: name.to_owned(),
            version: version.to_owned(),
            requires_python: None,
            requires_dist: Vec::new(),
            metadata_version: "2.3".to_owned(),
            payload: String::new(),
            metadata: true,
        }
    }

    #[must_use]
    pub fn requires_python(mut self, spec: &str) -> Self {
        self.requires_python = Some(spec.to_owned());
        self
    }

    #[must_use]
    pub fn requires(mut self, req: &str) -> Self {
        self.requires_dist.push(req.to_owned());
        self
    }

    /// Other bytes, same names.
    #[must_use]
    pub fn payload(mut self, text: &str) -> Self {
        self.payload = text.to_owned();
        self
    }

    /// A wheel without `METADATA`.
    #[must_use]
    pub fn no_metadata(mut self) -> Self {
        self.metadata = false;
        self
    }

    /// The name as filenames escape it (`-` and `.` runs to `_`).
    pub fn escaped(&self) -> String {
        let mut out = String::new();
        let mut run = false;
        for c in self.name.chars() {
            if matches!(c, '-' | '_' | '.') {
                if !run {
                    out.push('_');
                }
                run = true;
            } else {
                out.push(c);
                run = false;
            }
        }
        out
    }

    pub fn wheel_name(&self) -> String {
        format!("{}-{}-py3-none-any.whl", self.escaped(), self.version)
    }

    pub fn sdist_name(&self) -> String {
        format!(
            "{}-{}.tar.gz",
            self.escaped().to_ascii_lowercase(),
            self.version
        )
    }

    /// The core metadata text.
    pub fn metadata_text(&self) -> String {
        let mut m = format!(
            "Metadata-Version: {}\nName: {}\nVersion: {}\nSummary: A test distribution\n",
            self.metadata_version, self.name, self.version
        );
        if let Some(rp) = &self.requires_python {
            m.push_str(&format!("Requires-Python: {rp}\n"));
        }
        for r in &self.requires_dist {
            m.push_str(&format!("Requires-Dist: {r}\n"));
        }
        m
    }

    /// The module the distribution installs.
    pub fn module(&self) -> String {
        self.escaped().to_ascii_lowercase()
    }

    pub fn wheel(&self) -> Vec<u8> {
        let di = format!("{}-{}.dist-info", self.escaped(), self.version);
        let mut members: Vec<(String, Vec<u8>)> = vec![(
            format!("{}/__init__.py", self.module()),
            format!(
                "VERSION = {:?}\nPAYLOAD = {:?}\n",
                self.version, self.payload
            )
            .into_bytes(),
        )];
        if self.metadata {
            members.push((format!("{di}/METADATA"), self.metadata_text().into_bytes()));
        }
        members.push((
            format!("{di}/WHEEL"),
            b"Wheel-Version: 1.0\nGenerator: openseat-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n".to_vec(),
        ));
        let mut record = String::new();
        for (name, data) in &members {
            record.push_str(&format!(
                "{name},sha256={},{}\n",
                b64(&sha2::Sha256::digest(data)),
                data.len()
            ));
        }
        record.push_str(&format!("{di}/RECORD,,\n"));
        members.push((format!("{di}/RECORD"), record.into_bytes()));
        zip(&members)
    }

    pub fn sdist(&self) -> Vec<u8> {
        let top = format!("{}-{}", self.escaped().to_ascii_lowercase(), self.version);
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut b = tar::Builder::new(gz);
        let mut add = |path: String, data: Vec<u8>| {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            h.set_cksum();
            b.append_data(&mut h, path, &data[..]).expect("tar member");
        };
        if self.metadata {
            add(format!("{top}/PKG-INFO"), self.metadata_text().into_bytes());
        }
        add(
            format!("{top}/pyproject.toml"),
            format!(
                "[project]\nname = {:?}\nversion = {:?}\n# {}\n",
                self.name, self.version, self.payload
            )
            .into_bytes(),
        );
        let gz = b.into_inner().expect("tar end");
        let mut gz = gz;
        gz.flush().expect("gzip flush");
        gz.finish().expect("gzip end")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_url_safe_unpadded() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg");
        assert_eq!(b64(b"fo"), "Zm8");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(&[0xfb, 0xff]), "-_8");
    }
}
