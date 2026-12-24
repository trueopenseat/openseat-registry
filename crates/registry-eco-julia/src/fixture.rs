//! Package tarballs for tests: small Julia packages Pkg installs. Never
//! part of a release build's behaviour.

use flate2::Compression;
use flate2::write::GzEncoder;

pub mod general;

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

/// The General registry's UUID (what a proxy of `pkg.julialang.org`
/// serves its mirror under).
pub const GENERAL_UUID: &str = "23338594-aafe-5451-b93e-139f81909106";

/// The tree hash of a tarball as Pkg checks it.
pub fn tree_hash_of(tgz: &[u8]) -> String {
    crate::tree::walk(tgz)
        .expect("a hashable tarball")
        .tree_hash
}

/// An artifact tarball of `members`: (its tree hash, its bytes).
pub fn artifact(members: &[Member]) -> (String, Vec<u8>) {
    let bytes = tgz(members);
    (tree_hash_of(&bytes), bytes)
}

/// An `Artifacts.toml` naming one platform-independent artifact `name`,
/// downloadable (as Pkg falls back to) only from `url`.
pub fn artifacts_toml(name: &str, hash: &str, url: &str, sha256: &str) -> String {
    format!(
        "[{name}]\ngit-tree-sha1 = \"{hash}\"\n\n    [[{name}.download]]\n    url = \"{url}\"\n    sha256 = \"{sha256}\"\n"
    )
}

fn tq(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A registry an upstream Pkg server serves, laid out as General is: a
/// `Registry.toml` with a `repo`, packages under `<L>/<Name>/` whose
/// `Package.toml` names a git `repo`, and `Deps.toml` and `Compat.toml`
/// keyed by version ranges, compressed as General's are (consecutive
/// versions sharing their entries under one range, the newest group open
/// to its major version).
#[derive(Clone, Debug)]
pub struct UpstreamRegistry {
    pub name: String,
    pub uuid: String,
    /// Each package's versions, in the order added (oldest first), and
    /// whether each is yanked.
    pub packages: Vec<(Pkg, bool)>,
}

impl Default for UpstreamRegistry {
    fn default() -> Self {
        Self::general()
    }
}

impl UpstreamRegistry {
    pub fn general() -> Self {
        Self {
            name: "General".to_owned(),
            uuid: GENERAL_UUID.to_owned(),
            packages: Vec::new(),
        }
    }

    pub fn add(&mut self, p: Pkg) {
        self.packages.push((p, false));
    }

    pub fn yank(&mut self, name: &str, version: &str) {
        for (p, y) in &mut self.packages {
            if p.name == name && p.version == version {
                *y = true;
            }
        }
    }

    /// The versions of `name`, oldest first.
    fn versions(&self, name: &str) -> Vec<&(Pkg, bool)> {
        let mut v: Vec<&(Pkg, bool)> = self
            .packages
            .iter()
            .filter(|(p, _)| p.name == name)
            .collect();
        v.sort_by(|a, b| crate::name::compare_upstream(&a.0.version, &b.0.version));
        v
    }

    /// Range-keyed text of `entries` per version (General's compression).
    fn compressed(
        vers: &[&(Pkg, bool)],
        entries: impl Fn(&Pkg) -> Vec<(String, String)>,
    ) -> String {
        // (low version, high version, the entries they share)
        type Group = (String, String, Vec<(String, String)>);
        let mut groups: Vec<Group> = Vec::new();
        for (p, _) in vers {
            let e = entries(p);
            let base = crate::name::base_version(&p.version);
            match groups.last_mut() {
                Some((_, hi, last)) if *last == e => *hi = base,
                _ => groups.push((base.clone(), base, e)),
            }
        }
        let n = groups.len();
        let mut out = String::new();
        for (i, (lo, hi, e)) in groups.into_iter().enumerate() {
            if e.is_empty() {
                continue;
            }
            let key = if i + 1 == n && lo != hi {
                // The newest group, open to its major (`"0.3.1-0"`).
                format!("{lo}-{}", hi.split('.').next().unwrap_or("0"))
            } else if lo == hi {
                lo
            } else {
                format!("{lo}-{hi}")
            };
            out.push_str(&format!("[{}]\n", tq(&key)));
            for (k, v) in e {
                out.push_str(&format!("{k} = {v}\n"));
            }
            out.push('\n');
        }
        out
    }

    /// Every file of the registry, by path.
    pub fn files(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        let mut names: Vec<&str> = self.packages.iter().map(|(p, _)| p.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        let mut files = std::collections::BTreeMap::new();
        let mut reg = format!(
            "name = {}\nuuid = {}\nrepo = \"https://github.com/JuliaRegistries/General.git\"\n\ndescription = \"\"\"\nA fixture of the General registry.\n\"\"\"\n\n[packages]\n",
            tq(&self.name),
            tq(&self.uuid)
        );
        for n in names {
            let vers = self.versions(n);
            let p0 = &vers[0].0;
            let dir = crate::name::registry_path(n);
            reg.push_str(&format!(
                "{} = {{ name = {}, path = {} }}\n",
                tq(&p0.uuid),
                tq(n),
                tq(&dir)
            ));
            files.insert(
                format!("{dir}/Package.toml"),
                format!(
                    "name = {}\nuuid = {}\nrepo = \"https://github.com/fixture/{n}.jl.git\"\n",
                    tq(n),
                    tq(&p0.uuid)
                )
                .into_bytes(),
            );
            let mut v = String::new();
            for (p, yanked) in &vers {
                v.push_str(&format!(
                    "[{}]\ngit-tree-sha1 = {}\n",
                    tq(&p.version),
                    tq(&tree_hash_of(&p.tarball()))
                ));
                if *yanked {
                    v.push_str("yanked = true\n");
                }
                v.push('\n');
            }
            files.insert(format!("{dir}/Versions.toml"), v.into_bytes());
            let deps = Self::compressed(&vers, |p| {
                p.deps.iter().map(|(n, u)| (n.clone(), tq(u))).collect()
            });
            if !deps.is_empty() {
                files.insert(format!("{dir}/Deps.toml"), deps.into_bytes());
            }
            let compat = Self::compressed(&vers, |p| {
                p.compat
                    .iter()
                    .filter_map(|(n, c)| {
                        let r = crate::compat::registry_value(&crate::compat::ranges(c).ok()?);
                        let t = match r {
                            serde_json::Value::String(s) => tq(&s),
                            serde_json::Value::Array(a) => format!(
                                "[{}]",
                                a.iter()
                                    .filter_map(|x| x.as_str())
                                    .map(tq)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            _ => return None,
                        };
                        Some((n.clone(), t))
                    })
                    .collect()
            });
            if !compat.is_empty() {
                files.insert(format!("{dir}/Compat.toml"), compat.into_bytes());
            }
        }
        files.insert("Registry.toml".to_owned(), reg.into_bytes());
        files
    }

    /// The registry tarball and its tree hash (`/registry/<uuid>/<hash>`).
    pub fn tarball(&self) -> (String, Vec<u8>) {
        packed(&self.files())
    }
}

/// A registry tarball of `files`, and its tree hash.
fn packed(files: &std::collections::BTreeMap<String, Vec<u8>>) -> (String, Vec<u8>) {
    let hash = crate::tree::tree_of_files(
        files
            .iter()
            .map(|(p, b)| (p.as_str(), crate::tree::MODE_FILE, b.as_slice())),
    )
    .unwrap();
    (hash, crate::render::tarball(files).unwrap())
}
