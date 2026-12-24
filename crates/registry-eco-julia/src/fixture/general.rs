//! A generated upstream registry of General's size (E09 story 3): the
//! same bytes for the same [`Scale`] on every machine, so a first sync is
//! measured on one input everywhere.
//!
//! It carries the shapes General's files have: range keys of every form
//! (`"0.3-0.5"`, `"1"`, `"0.2.1-0"`, `"*"`, `"0-*"`), compat values as one
//! range or several, JLL packages under `jll/` with build versions
//! (`1.2.3+0`), yanked versions, weak dependencies, a `repo` in every
//! `Package.toml`, and a few packages holding many versions while most
//! hold a few. How often each occurs is this generator's choice, not a
//! measurement of General. Its tree hashes name no tree: no package of it
//! can be fetched.

use super::{GENERAL_UUID, tq};
use crate::name;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// How large a registry to generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scale {
    pub packages: usize,
    /// Versions over all packages, at least one each.
    pub versions: usize,
    pub seed: u64,
}

/// SplitMix64: a small generator whose output is the same everywhere.
struct Rng(u64);

impl Rng {
    fn of(seed: u64, stream: u64) -> Self {
        let mut r = Self(seed ^ stream.wrapping_mul(0xa076_1d64_78bd_642f));
        r.next();
        r
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Below `n` (`n` > 0).
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap_or(0)
    }

    /// True `n` times in `of`.
    fn chance(&mut self, n: usize, of: usize) -> bool {
        self.below(of) < n
    }

    fn tree_hash(&mut self) -> String {
        let (a, b, c) = (self.next(), self.next(), self.next() >> 32);
        format!("{a:016x}{b:016x}{c:08x}")
    }
}

/// `name = value` lines of one version, the value as TOML text.
pub type Entries = BTreeMap<String, String>;

/// One version of a generated package, and what its registry says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub version: String,
    pub tree: String,
    pub yanked: bool,
    pub deps: Entries,
    pub compat: Entries,
    pub weakdeps: Entries,
    pub weakcompat: Entries,
}

/// One generated package.
#[derive(Clone, Debug)]
pub struct Package {
    pub name: String,
    pub uuid: String,
    /// Its directory in the registry.
    pub path: String,
    /// Oldest first.
    pub versions: Vec<Version>,
    /// Its files, by name.
    pub files: BTreeMap<&'static str, String>,
    /// The range keys its files use, by form.
    pub range_keys: BTreeMap<&'static str, usize>,
}

/// What a generated registry holds, counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    pub packages: usize,
    pub versions: usize,
    pub jll_packages: usize,
    pub build_versions: usize,
    pub yanked: usize,
    pub packages_with_weakdeps: usize,
    pub most_versions: usize,
    pub median_versions: usize,
    pub files: usize,
    pub unpacked_bytes: usize,
    pub range_keys: BTreeMap<&'static str, usize>,
}

/// A generated registry's files by path, and what they hold.
#[derive(Clone, Debug)]
pub struct Registry {
    pub files: BTreeMap<String, Vec<u8>>,
    pub shape: Shape,
}

impl Registry {
    /// The registry tarball and its tree hash.
    pub fn tarball(&self) -> (String, Vec<u8>) {
        super::packed(&self.files)
    }
}

/// Standard libraries, as packages depend on them.
const STDLIBS: [(&str, &str); 5] = [
    ("Dates", "ade2ca70-3891-5945-98fb-dc099432e06a"),
    ("Libdl", "8f399da3-3557-5675-b5ff-fb832c97cbdb"),
    ("LinearAlgebra", "37e2e46d-f89d-539d-a4ee-838fcccc9c8e"),
    ("Random", "9a3f8284-a2c9-5f02-9a11-845980a1fd5c"),
    ("Test", "8dfed614-e22c-5e08-85e1-65c5234f0b40"),
];

const HEADS: [&str; 26] = [
    "Abstract", "Bayes", "Chain", "Data", "Elliptic", "Fast", "Geo", "Hyper", "Image", "Json",
    "Kernel", "Linear", "Matrix", "Nested", "Optim", "Poly", "Quantum", "Random", "Sparse",
    "Tensor", "Unit", "Vector", "Wave", "Xml", "Yao", "Zip",
];
const TAILS: [&str; 16] = [
    "Arrays",
    "Bench",
    "Core",
    "Diff",
    "Equations",
    "Flow",
    "Graphs",
    "Hooks",
    "Interfaces",
    "Kit",
    "Models",
    "Plots",
    "Solvers",
    "Tools",
    "Utils",
    "Views",
];

type Base = [u64; 3];

/// A run of consecutive base versions sharing their entries.
struct Group {
    /// Of the package's base versions: the first, and one past the last.
    from: usize,
    to: usize,
}

fn dotted(b: Base) -> String {
    format!("{}.{}.{}", b[0], b[1], b[2])
}

/// The range key naming exactly the versions of `g`, in the form General
/// uses for such a run, and that form's name.
fn key_of(bases: &[Base], g: &Group, rng: &mut Rng) -> (&'static str, String) {
    let (lo, hi) = (bases[g.from], bases[g.to - 1]);
    let starts = |n: usize| g.from == 0 || bases[g.from - 1][..n] != lo[..n];
    let ends = |n: usize| g.to == bases.len() || bases[g.to][..n] != hi[..n];
    if g.from == 0 && g.to == bases.len() && rng.chance(1, 2) {
        return if rng.chance(1, 2) {
            ("any", "*".to_owned())
        } else {
            ("zero_to_any", "0-*".to_owned())
        };
    }
    if starts(1) && ends(1) && lo[0] == hi[0] {
        return ("major", lo[0].to_string());
    }
    if starts(2) && ends(2) {
        let (a, b) = (
            format!("{}.{}", lo[0], lo[1]),
            format!("{}.{}", hi[0], hi[1]),
        );
        return if a == b {
            ("minor", a)
        } else {
            ("minor_to_minor", format!("{a}-{b}"))
        };
    }
    if lo == hi {
        ("version", dotted(lo))
    } else if ends(1) {
        ("version_to_major", format!("{}-{}", dotted(lo), hi[0]))
    } else {
        (
            "version_to_version",
            format!("{}-{}", dotted(lo), dotted(hi)),
        )
    }
}

fn section(out: &mut String, key: &str, entries: &Entries) {
    if entries.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    let _ = writeln!(out, "[{}]", tq(key));
    for (n, v) in entries {
        let _ = writeln!(out, "{n} = {v}");
    }
}

/// A compat value: one range, or an array of them.
fn compat_value(rng: &mut Rng) -> String {
    let m = rng.below(20);
    match rng.below(4) {
        0 => tq(&format!("0.{m}")),
        1 => tq(&format!("{}.{m}.0-{}", 1 + m % 3, 1 + m % 3)),
        2 => format!("[{}, {}]", tq(&format!("0.{m}-0.{}", m + 2)), tq("1")),
        _ => tq(&format!("0.{m}.{}-0", 1 + m % 5)),
    }
}

/// The generator: every package is a function of the scale and its index.
pub struct Generator {
    scale: Scale,
    /// Versions of each package.
    counts: Vec<usize>,
}

impl Generator {
    pub fn new(scale: Scale) -> Self {
        assert!(scale.packages > 0 && scale.versions >= scale.packages);
        // One version each, the rest shared out as 1/(rank + 60): a few
        // packages hold hundreds, most a few. Whole numbers only.
        let weight = |rank: usize| 1_000_000_000_000u128 / (rank as u128 + 60);
        let total: u128 = (0..scale.packages).map(weight).sum();
        let extra = scale.versions - scale.packages;
        let mut by_rank: Vec<usize> = (0..scale.packages)
            .map(|r| 1 + usize::try_from(extra as u128 * weight(r) / total).unwrap_or(0))
            .collect();
        let short = scale.versions - by_rank.iter().sum::<usize>();
        for n in by_rank.iter_mut().take(short) {
            *n += 1;
        }
        // Which package has which rank: a shuffle.
        let mut rng = Rng::of(scale.seed, u64::MAX);
        for i in (1..by_rank.len()).rev() {
            by_rank.swap(i, rng.below(i + 1));
        }
        Self {
            scale,
            counts: by_rank,
        }
    }

    fn rng(&self, i: usize) -> Rng {
        Rng::of(self.scale.seed, i as u64)
    }

    /// Every eighth package is a JLL.
    fn is_jll(i: usize) -> bool {
        i % 8 == 7
    }

    /// The name and UUID of package `i`.
    fn id(&self, i: usize) -> (String, String) {
        let head = HEADS[i % HEADS.len()];
        let tail = TAILS[(i / HEADS.len()) % TAILS.len()];
        let jll = if Self::is_jll(i) { "_jll" } else { "" };
        let n = format!("{head}{tail}{i}{jll}");
        let uuid = name::uuid_v5(GENERAL_UUID, &n);
        (n, uuid)
    }

    fn version_texts(rng: &mut Rng, count: usize, jll: bool) -> Vec<(String, Base)> {
        let mut b: Base = if rng.chance(7, 10) {
            [0, 1, 0]
        } else {
            [1, 0, 0]
        };
        let mut build = 0;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            if i > 0 {
                if jll && rng.chance(6, 10) {
                    build += 1;
                } else {
                    build = 0;
                    b = match rng.below(100) {
                        0..5 => [b[0] + 1, 0, 0],
                        5..40 => [b[0], b[1] + 1, 0],
                        _ => [b[0], b[1], b[2] + 1],
                    };
                }
            }
            let text = if jll {
                format!("{}+{build}", dotted(b))
            } else {
                dotted(b)
            };
            out.push((text, b));
        }
        out
    }

    /// Up to six runs of the base versions, cut anywhere or at a new minor.
    fn groups(rng: &mut Rng, bases: &[Base]) -> Vec<Group> {
        let mut cuts = vec![0, bases.len()];
        for _ in 0..rng.below(6) {
            if bases.len() < 2 {
                break;
            }
            let mut c = 1 + rng.below(bases.len() - 1);
            if rng.chance(1, 2) {
                while c < bases.len() && bases[c][..2] == bases[c - 1][..2] {
                    c += 1;
                }
            }
            cuts.push(c);
        }
        cuts.sort_unstable();
        cuts.dedup();
        cuts.windows(2)
            .map(|w| Group {
                from: w[0],
                to: w[1],
            })
            .collect()
    }

    /// Package `i`.
    pub fn package(&self, i: usize) -> Package {
        let mut rng = self.rng(i);
        let (pname, uuid) = self.id(i);
        let jll = Self::is_jll(i);
        let texts = Self::version_texts(&mut rng, self.counts[i], jll);
        let mut bases: Vec<Base> = texts.iter().map(|(_, b)| *b).collect();
        bases.dedup();
        let groups = Self::groups(&mut rng, &bases);

        // What the first run depends on; each later run changes it.
        let other = |rng: &mut Rng| (i > 0).then(|| self.id(rng.below(i)));
        let mut deps = Entries::new();
        let mut compat = Entries::new();
        for _ in 0..rng.below(8) {
            if rng.chance(1, 4) {
                let (n, u) = STDLIBS[rng.below(STDLIBS.len())];
                deps.insert(n.to_owned(), tq(u));
            } else if let Some((n, u)) = other(&mut rng) {
                compat.insert(n.clone(), compat_value(&mut rng));
                deps.insert(n, tq(&u));
            }
        }
        let weak = rng.chance(1, 12);
        // What every version says goes under one key for them all.
        let julia = Entries::from([(
            "julia".to_owned(),
            tq(["1.6.0-1", "1", "1.10.0-1"][rng.below(3)]),
        )]);

        let mut keys: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut text: BTreeMap<&'static str, String> = BTreeMap::new();
        // Per run: deps, compat, weakdeps, weakcompat.
        let mut said: Vec<[Entries; 4]> = Vec::new();
        for (g, run) in groups.iter().enumerate() {
            if g > 0 {
                if rng.chance(1, 2)
                    && let Some(gone) = deps.keys().next().cloned()
                {
                    deps.remove(&gone);
                    compat.remove(&gone);
                }
                if let Some((n, u)) = other(&mut rng) {
                    compat.insert(n.clone(), compat_value(&mut rng));
                    deps.insert(n, tq(&u));
                }
            }
            let (mut weakdeps, mut weakcompat) = (Entries::new(), Entries::new());
            // Extensions are new: the newest run has them.
            if weak
                && g + 1 == groups.len()
                && let Some((n, u)) = other(&mut rng)
                && !deps.contains_key(&n)
            {
                weakcompat.insert(n.clone(), compat_value(&mut rng));
                weakdeps.insert(n, tq(&u));
            }
            let (form, key) = key_of(&bases, run, &mut rng);
            let mut all = compat.clone();
            if groups.len() == 1 {
                all.extend(julia.clone());
            } else if g == 0 {
                let (form, key) = if rng.chance(1, 2) {
                    ("any", "*")
                } else {
                    ("zero_to_any", "0-*")
                };
                *keys.entry(form).or_default() += 1;
                section(text.entry("Compat.toml").or_default(), key, &julia);
            }
            for (file, entries) in [
                ("Deps.toml", &deps),
                ("Compat.toml", &all),
                ("WeakDeps.toml", &weakdeps),
                ("WeakCompat.toml", &weakcompat),
            ] {
                if !entries.is_empty() {
                    *keys.entry(form).or_default() += 1;
                    section(text.entry(file).or_default(), &key, entries);
                }
            }
            let mut whole = compat.clone();
            whole.extend(julia.clone());
            said.push([deps.clone(), whole, weakdeps, weakcompat]);
        }

        let mut versions = Vec::with_capacity(texts.len());
        let mut listed = String::new();
        for (v, base) in &texts {
            let at = bases.partition_point(|b| b < base);
            let run = groups.partition_point(|g| g.to <= at);
            let [deps, compat, weakdeps, weakcompat] = said[run].clone();
            let (tree, yanked) = (rng.tree_hash(), rng.chance(1, 200));
            if !listed.is_empty() {
                listed.push('\n');
            }
            let _ = writeln!(listed, "[{}]\ngit-tree-sha1 = {}", tq(v), tq(&tree));
            if yanked {
                listed.push_str("yanked = true\n");
            }
            versions.push(Version {
                version: v.clone(),
                tree,
                yanked,
                deps,
                compat,
                weakdeps,
                weakcompat,
            });
        }
        text.insert("Versions.toml", listed);
        text.insert(
            "Package.toml",
            format!(
                "name = {}\nuuid = {}\nrepo = \"https://github.com/fixture/{pname}.jl.git\"\n",
                tq(&pname),
                tq(&uuid)
            ),
        );
        let dir = name::registry_path(&pname);
        Package {
            path: if jll { format!("jll/{dir}") } else { dir },
            name: pname,
            uuid,
            versions,
            files: text,
            range_keys: keys,
        }
    }

    /// The whole registry.
    pub fn registry(&self) -> Registry {
        let mut shape = Shape {
            packages: self.scale.packages,
            ..Shape::default()
        };
        let mut files = BTreeMap::new();
        let mut packages: BTreeMap<String, String> = BTreeMap::new();
        for i in 0..self.scale.packages {
            let p = self.package(i);
            shape.versions += p.versions.len();
            shape.jll_packages += usize::from(Self::is_jll(i));
            shape.build_versions += p
                .versions
                .iter()
                .filter(|v| v.version.contains('+'))
                .count();
            shape.yanked += p.versions.iter().filter(|v| v.yanked).count();
            shape.packages_with_weakdeps += usize::from(p.files.contains_key("WeakDeps.toml"));
            for (form, n) in p.range_keys {
                *shape.range_keys.entry(form).or_default() += n;
            }
            for (f, text) in p.files {
                files.insert(format!("{}/{f}", p.path), text.into_bytes());
            }
            packages.insert(
                p.uuid.clone(),
                format!(
                    "{} = {{ name = {}, path = {} }}\n",
                    p.uuid,
                    tq(&p.name),
                    tq(&p.path)
                ),
            );
        }
        let mut reg = format!(
            "name = \"General\"\nuuid = {}\nrepo = \"https://github.com/JuliaRegistries/General.git\"\n\ndescription = \"\"\"\nA generated registry of General's size.\n\"\"\"\n\n[packages]\n",
            tq(GENERAL_UUID)
        );
        for line in packages.values() {
            reg.push_str(line);
        }
        files.insert("Registry.toml".to_owned(), reg.into_bytes());
        let mut counts = self.counts.clone();
        counts.sort_unstable();
        shape.most_versions = counts.last().copied().unwrap_or(0);
        shape.median_versions = counts[counts.len() / 2];
        shape.files = files.len();
        shape.unpacked_bytes = files.values().map(Vec::len).sum();
        Registry { files, shape }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::parse_registry;
    use serde_json::Value;

    const SMALL: Scale = Scale {
        packages: 400,
        versions: 4_700,
        seed: 1,
    };

    fn entries(v: &Value) -> Entries {
        v.as_object()
            .into_iter()
            .flatten()
            .map(|(n, x)| {
                let text = match x {
                    Value::String(s) => tq(s),
                    Value::Array(a) => format!(
                        "[{}]",
                        a.iter()
                            .map(|s| tq(s.as_str().unwrap()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    other => panic!("{other}"),
                };
                (n.clone(), text)
            })
            .collect()
    }

    /// The proxy's own parser reads every generated version with exactly
    /// the entries it was generated with: the range keys name the versions
    /// they are meant to.
    #[test]
    fn the_generated_registry_parses_to_what_was_generated() {
        let g = Generator::new(SMALL);
        let r = g.registry();
        let index = parse_registry(&r.tarball().1).unwrap();
        assert_eq!(index.len(), SMALL.packages);
        let mut versions = 0;
        for i in 0..SMALL.packages {
            let p = g.package(i);
            let got: Vec<Version> = index[&p.name]
                .iter()
                .map(|e| {
                    assert_eq!(e.meta["uuid"], p.uuid.as_str());
                    Version {
                        version: e.version.clone(),
                        tree: e.meta["git_tree_sha1"].as_str().unwrap().to_owned(),
                        yanked: e.yanked.is_some(),
                        deps: entries(&e.meta["deps"]),
                        compat: entries(&e.meta["compat"]),
                        weakdeps: entries(&e.meta["weakdeps"]),
                        weakcompat: entries(&e.meta["weakcompat"]),
                    }
                })
                .collect();
            versions += got.len();
            for v in &p.versions {
                assert!(got.contains(v), "{} {v:?}\n{:#?}", p.name, p.files);
            }
            assert_eq!(got.len(), p.versions.len(), "{}", p.name);
        }
        assert_eq!(versions, SMALL.versions);
    }

    /// The shapes the story asks for are all there, and the sizes are the
    /// ones asked for.
    #[test]
    fn the_generated_registry_has_generals_shapes() {
        let shape = Generator::new(SMALL).registry().shape;
        assert_eq!(
            (shape.packages, shape.versions),
            (SMALL.packages, SMALL.versions)
        );
        for form in [
            "any",
            "zero_to_any",
            "major",
            "minor",
            "minor_to_minor",
            "version",
            "version_to_major",
            "version_to_version",
        ] {
            assert!(
                shape.range_keys.get(form).copied().unwrap_or(0) > 0,
                "{form}: {:?}",
                shape.range_keys
            );
        }
        assert!(shape.build_versions > 0 && shape.yanked > 0);
        assert!(shape.packages_with_weakdeps > 0 && shape.jll_packages > 0);
        // At General's size a few packages hold hundreds, most a few.
        let mut counts = Generator::new(Scale {
            packages: 15_083,
            versions: 176_539,
            seed: 1,
        })
        .counts;
        counts.sort_unstable();
        assert_eq!(counts.iter().sum::<usize>(), 176_539);
        assert!(counts[counts.len() - 1] > 100 && counts[counts.len() / 2] < 10);
    }

    /// The same scale gives the same registry on every machine: its tree
    /// hash is pinned, so a report names one input. Another seed gives
    /// another registry.
    #[test]
    fn the_same_scale_gives_the_same_registry() {
        let hash = |s: Scale| Generator::new(s).registry().tarball().0;
        assert_eq!(hash(SMALL), "ec4b56bd3595f4d190a3a983245f467bafb2eff6");
        assert_ne!(hash(Scale { seed: 2, ..SMALL }), hash(SMALL));
    }
}
