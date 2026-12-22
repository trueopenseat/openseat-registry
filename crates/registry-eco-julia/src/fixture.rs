//! Package tarballs for tests: small Julia packages Pkg installs. Never
//! part of a release build's behaviour.

use flate2::Compression;
use flate2::write::GzEncoder;

/// One tar member.
#[derive(Clone, Debug)]
pub enum Member {
    File {
        path: String,
        mode: u32,
        bytes: Vec<u8>,
    },
    Dir {
        path: String,
    },
    Symlink {
        path: String,
        target: String,
    },
    /// A hard link; `mode` is its own header's (Tar.jl gives the copy
    /// that mode).
    HardLink {
        path: String,
        target: String,
        mode: u32,
    },
    /// A regular file whose name is written as given, unchecked (`../x`).
    Raw {
        path: String,
        bytes: Vec<u8>,
    },
}

/// A gzipped tar of `members`, in order.
pub fn tgz(members: &[Member]) -> Vec<u8> {
    let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for m in members {
        let mut h = tar::Header::new_gnu();
        h.set_mtime(1_700_000_000);
        match m {
            Member::File { path, mode, bytes } => {
                h.set_entry_type(tar::EntryType::Regular);
                h.set_mode(*mode);
                h.set_size(bytes.len() as u64);
                b.append_data(&mut h, path, bytes.as_slice()).unwrap();
            }
            Member::Dir { path } => {
                h.set_entry_type(tar::EntryType::Directory);
                h.set_mode(0o755);
                h.set_size(0);
                b.append_data(&mut h, path, std::io::empty()).unwrap();
            }
            Member::Symlink { path, target } => {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_mode(0o777);
                h.set_size(0);
                b.append_link(&mut h, path, target).unwrap();
            }
            Member::Raw { path, bytes } => {
                h.set_entry_type(tar::EntryType::Regular);
                h.set_mode(0o644);
                h.set_size(bytes.len() as u64);
                let name = &mut h.as_old_mut().name;
                name[..path.len()].copy_from_slice(path.as_bytes());
                h.set_cksum();
                b.append(&h, bytes.as_slice()).unwrap();
            }
            Member::HardLink { path, target, mode } => {
                h.set_entry_type(tar::EntryType::Link);
                h.set_mode(*mode);
                h.set_size(0);
                b.append_link(&mut h, path, target).unwrap();
            }
        }
    }
    b.into_inner().unwrap().finish().unwrap()
}

pub fn file(path: &str, text: &str) -> Member {
    Member::File {
        path: path.to_owned(),
        mode: 0o644,
        bytes: text.as_bytes().to_vec(),
    }
}

/// A package to build.
#[derive(Clone, Debug)]
pub struct Pkg {
    pub name: String,
    pub uuid: String,
    pub version: String,
    /// `[deps]`: name → UUID.
    pub deps: Vec<(String, String)>,
    /// `[compat]`: name → spec.
    pub compat: Vec<(String, String)>,
    /// Extra text in the source, to make other bytes of the same version.
    pub payload: String,
    /// Members added after the project file and source.
    pub extra: Vec<Member>,
}

impl Pkg {
    pub fn new(name: &str, uuid: &str, version: &str) -> Self {
        Self {
            name: name.to_owned(),
            uuid: uuid.to_owned(),
            version: version.to_owned(),
            deps: Vec::new(),
            compat: Vec::new(),
            payload: String::new(),
            extra: Vec::new(),
        }
    }

    pub fn dep(mut self, name: &str, uuid: &str, compat: Option<&str>) -> Self {
        self.deps.push((name.to_owned(), uuid.to_owned()));
        if let Some(c) = compat {
            self.compat.push((name.to_owned(), c.to_owned()));
        }
        self
    }

    pub fn compat(mut self, name: &str, spec: &str) -> Self {
        self.compat.push((name.to_owned(), spec.to_owned()));
        self
    }

    pub fn payload(mut self, p: &str) -> Self {
        self.payload = p.to_owned();
        self
    }

    pub fn with(mut self, m: Member) -> Self {
        self.extra.push(m);
        self
    }

    pub fn filename(&self) -> String {
        crate::tarball_name(&self.name, &self.version)
    }

    pub fn project_toml(&self) -> String {
        let mut t = format!(
            "name = \"{}\"\nuuid = \"{}\"\nversion = \"{}\"\n",
            self.name, self.uuid, self.version
        );
        if !self.deps.is_empty() {
            t.push_str("\n[deps]\n");
            for (n, u) in &self.deps {
                t.push_str(&format!("{n} = \"{u}\"\n"));
            }
        }
        if !self.compat.is_empty() {
            t.push_str("\n[compat]\n");
            for (n, c) in &self.compat {
                t.push_str(&format!("{n} = \"{c}\"\n"));
            }
        }
        t
    }

    /// The module source: `greet()` returns `"<name> <version><payload>"`,
    /// and each dep is `using`'d.
    pub fn source(&self) -> String {
        let mut s = format!("module {}\n", self.name);
        for (n, _) in &self.deps {
            s.push_str(&format!("using {n}\n"));
        }
        s.push_str(&format!(
            "greet() = \"{} {}{}\"\nend\n",
            self.name, self.version, self.payload
        ));
        s
    }

    pub fn members(&self) -> Vec<Member> {
        let mut m = vec![
            file("Project.toml", &self.project_toml()),
            Member::Dir {
                path: "src".to_owned(),
            },
            file(&format!("src/{}.jl", self.name), &self.source()),
        ];
        m.extend(self.extra.iter().cloned());
        m
    }

    pub fn tarball(&self) -> Vec<u8> {
        tgz(&self.members())
    }
}
