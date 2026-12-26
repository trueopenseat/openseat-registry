//! A generated upstream registry of General's size and shape (E09 story
//! 3): the same bytes for the same [`Scale`] on every machine, so a first
//! sync is measured on one input everywhere.
//!
//! It is drawn from counted figures of the real General and held to them
//! by a test: `general-figures.json`, numbers only, taken on the day and
//! from the registry it names by `scripts/julia-general-figures.py`. From
//! there come how many versions the packages have, how their versions step,
//! how many dependencies and compat entries a version has, how often a
//! version adds, drops or changes one, and the lengths of names. An entry
//! that stays the same over a run of versions is written once under the
//! run's range, compressed as General's own tool does it, so the range
//! keys come out of the histories in General's forms.
//!
//! Not General's: every name, UUID, version history and tree hash. A tree
//! hash names no tree, so no package of it can be fetched. It has no
//! pre-release versions (General had 21) and none of the files outside the
//! packages' directories.

use super::{GENERAL_UUID, tq};
use crate::name;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The figures of the real General, as counted.
pub const FIGURES: &str = include_str!("general-figures.json");

/// How large a registry to generate. Its versions follow from the
/// packages: at General's own number of packages, General's own versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scale {
    pub packages: usize,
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

    /// An index into `weights`, by weight.
    fn weighted(&mut self, weights: impl Iterator<Item = usize> + Clone) -> usize {
        let mut at = self.below(weights.clone().sum::<usize>().max(1));
        for (i, w) in weights.enumerate() {
            if at < w {
                return i;
            }
            at -= w;
        }
        0
    }

    fn tree_hash(&mut self) -> String {
        let (a, b, c) = (self.next(), self.next(), self.next() >> 32);
        format!("{a:016x}{b:016x}{c:08x}")
    }
}

/// The percentiles a [`Spread`] holds.
const DRAWN: [usize; 13] = [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 95, 99, 100];

/// A distribution by its values at [`DRAWN`].
#[derive(Clone, Debug)]
struct Spread([usize; 13]);

impl Spread {
    fn read(v: &Value) -> Self {
        let mut out = [0; 13];
        for (o, x) in out.iter_mut().zip(v.as_array().unwrap()) {
            *o = count(x);
        }
        Self(out)
    }

    /// One value of it: between two percentiles in proportion, in the last
    /// hundredth nearer its low end, as a long tail is.
    fn draw(&self, rng: &mut Rng) -> usize {
        const ONE: usize = 10_000;
        let u = rng.below(100 * ONE);
        let i = (0..12).rev().find(|i| u >= DRAWN[*i] * ONE).unwrap_or(0);
        let mut part = (u - DRAWN[i] * ONE) / (DRAWN[i + 1] - DRAWN[i]);
        if i == 11 {
            part = part * part / ONE;
        }
        let scaled = self.0[i] * ONE + part * (self.0[i + 1] - self.0[i]);
        // Rounded up as often as it is over.
        (scaled + rng.below(ONE)) / ONE
    }
}

fn count(v: &Value) -> usize {
    usize::try_from(v.as_u64().unwrap()).unwrap()
}

/// How one file's entries begin and change over a package's versions.
#[derive(Clone, Debug)]
struct History {
    first: Spread,
    /// Per kind of step (major, minor, patch), in 10 000 steps: how often
    /// entries are added, and, of the steps that have any, dropped and
    /// given another value.
    chance: [[usize; 3]; 3],
    /// How many then.
    many: [Spread; 3],
}

/// Packages of about as many versions as each other.
#[derive(Clone, Debug)]
struct Class {
    steps: [usize; 3],
    builds_per_10000: usize,
    first_versions: Vec<(usize, Base)>,
    /// One per [`FILES`].
    files: Vec<History>,
}

/// JLL packages, or the others.
#[derive(Clone, Debug)]
struct Kind {
    /// (versions, packages that have as many).
    sizes: Vec<(usize, usize)>,
    classes: Vec<Class>,
}

#[derive(Clone, Debug)]
struct Tables {
    jlls: Kind,
    packages: Kind,
    name_lengths: Spread,
    entry_name_lengths: Spread,
    value_forms: Vec<(String, usize)>,
    arrays_per_10000: usize,
    spaced_per_10000: usize,
    yanked_per_million: usize,
    /// Packages that name one tree in several versions, and the versions
    /// beyond the first of each tree.
    shared_trees: (usize, usize),
}

impl Tables {
    fn read() -> Self {
        let all: Value = serde_json::from_str(FIGURES).unwrap();
        let t = &all["tables"];
        let three = |v: &Value| [count(&v[0]), count(&v[1]), count(&v[2])];
        let list = |v: &Value| v.as_array().unwrap().clone();
        let kind = |v: &Value| Kind {
            sizes: list(&v["sizes"])
                .iter()
                .map(|x| (count(&x[0]), count(&x[1])))
                .collect(),
            classes: list(&v["classes"])
                .iter()
                .map(|c| Class {
                    steps: three(&c["steps"]),
                    builds_per_10000: count(&c["builds_per_10000"]),
                    first_versions: list(&c["first_versions"])
                        .iter()
                        .map(|x| {
                            let at = |i: usize| x[i].as_u64().unwrap();
                            (count(&x[0]), [at(1), at(2), at(3)])
                        })
                        .collect(),
                    files: list(&c["files"])
                        .iter()
                        .map(|f| History {
                            first: Spread::read(&f["first"]),
                            chance: [0, 1, 2].map(|s| three(&f["chance"][s])),
                            many: [0, 1, 2].map(|k| Spread::read(&f["many"][k])),
                        })
                        .collect(),
                })
                .collect(),
        };
        Self {
            jlls: kind(&t["jlls"]),
            packages: kind(&t["packages"]),
            name_lengths: Spread::read(&t["name_lengths"]),
            entry_name_lengths: Spread::read(&t["entry_name_lengths"]),
            value_forms: t["compat_value_forms"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(f, n)| (f.clone(), count(n)))
                .collect(),
            arrays_per_10000: count(&t["compat_arrays_per_10000"]),
            spaced_per_10000: count(&t["spaced_keys_per_10000"]),
            yanked_per_million: count(&t["yanked_per_million"]),
            shared_trees: {
                let shared = &all["measured"]["shared_trees"];
                (count(&shared["packages"]), count(&shared["versions"]))
            },
        }
    }
}

/// The range-keyed files of a package.
pub const FILES: [&str; 4] = [
    "Deps.toml",
    "Compat.toml",
    "WeakDeps.toml",
    "WeakCompat.toml",
];

/// `major.minor.patch`.
type Base = [u64; 3];

/// An entry, and the run of base versions that have it.
#[derive(Clone, Debug)]
pub struct Run {
    /// Its first and last base version, as indexes.
    pub from: usize,
    pub to: usize,
    pub name: String,
    /// The value as TOML text.
    pub value: String,
}

/// One version of a generated package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub version: String,
    /// The index of its base version: builds of one share it.
    pub base: usize,
    pub tree: String,
    pub yanked: bool,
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
    /// The entries of each of [`FILES`].
    pub entries: [Vec<Run>; 4],
    /// Its files, by name.
    pub files: BTreeMap<&'static str, String>,
    /// The sections of each of [`FILES`]: the key's form, its entries.
    pub sections: [Vec<(String, usize)>; 4],
}

impl Package {
    /// What file `f` of [`FILES`] says of base version `base`.
    pub fn said(&self, f: usize, base: usize) -> BTreeMap<String, String> {
        self.entries[f]
            .iter()
            .filter(|r| r.from <= base && base <= r.to)
            .map(|r| (r.name.clone(), r.value.clone()))
            .collect()
    }
}

/// A generated registry's files by path, and its figures, laid out as
/// `measured` of [`FIGURES`].
#[derive(Clone, Debug)]
pub struct Registry {
    pub files: BTreeMap<String, Vec<u8>>,
    pub figures: Value,
}

impl Registry {
    /// The registry tarball and its tree hash.
    pub fn tarball(&self) -> (String, Vec<u8>) {
        super::packed(&self.files)
    }
}

const HEADS: [&str; 26] = [
    "Abstract", "Bayes", "Chain", "Data", "Elliptic", "Fast", "Geo", "Hyper", "Image", "Json",
    "Kernel", "Linear", "Matrix", "Nested", "Optim", "Poly", "Quantum", "Random", "Sparse",
    "Tensor", "Unit", "Vector", "Wave", "Xml", "Yao", "Zip",
];

/// The key naming exactly the base versions `from..=to`: each bound as
/// short as it can be, as General's tool writes them. A run of one version
/// or one minor is `whole` when written out as that. The key, and its form.
fn key_of(bases: &[Base], from: usize, to: usize, whole: bool, spaced: bool) -> (String, String) {
    let (lo, hi) = (bases[from], bases[to]);
    let starts = |n: usize| from == 0 || bases[from - 1][..n] != lo[..n];
    let ends = |n: usize| to + 1 == bases.len() || bases[to + 1][..n] != hi[..n];
    let mut depth = (
        (1..=3).find(|n| starts(*n)).unwrap_or(3),
        (1..=3).find(|n| ends(*n)).unwrap_or(3),
    );
    if whole && from == to {
        depth = (3, 3);
    } else if whole && lo[..2] == hi[..2] && starts(2) && ends(2) {
        depth = (2, 2);
    }
    let text = |b: Base, n: usize| {
        let parts: Vec<String> = b[..n].iter().map(u64::to_string).collect();
        parts.join(".")
    };
    let form = |n: usize| ["major", "minor", "patch"][n - 1];
    let (a, b) = (text(lo, depth.0), text(hi, depth.1));
    if a == b {
        return (a, form(depth.0).to_owned());
    }
    let dash = if spaced { " - " } else { "-" };
    (
        format!("{a}{dash}{b}"),
        format!("{}-{}", form(depth.0), form(depth.1)),
    )
}

/// What a package's four files are drawn with.
struct Outline {
    bases: Vec<Base>,
    /// Packages it can name.
    names: Vec<usize>,
    /// One place in the spreads for all four: a package that starts with
    /// many dependencies starts with as many compat entries.
    place: u64,
    /// Whether its ranges have spaces around the dash.
    spaced: bool,
}

/// The generator: every package is a function of the scale and its index.
pub struct Generator {
    scale: Scale,
    tables: Tables,
    /// Each package: whether it is a JLL, its versions, name and UUID.
    packages: Vec<(bool, usize, String, String)>,
    /// The packages by the length of their names.
    by_length: BTreeMap<usize, Vec<usize>>,
    /// The packages whose last versions name the tree of the one before
    /// them, and how many versions do.
    repeated: BTreeMap<usize, usize>,
}

impl Generator {
    pub fn new(scale: Scale) -> Self {
        let tables = Tables::read();
        // General's own packages in order of size, of which a smaller
        // registry has every so many.
        let mut sizes: Vec<(bool, usize)> = Vec::new();
        for (jll, kind) in [(false, &tables.packages), (true, &tables.jlls)] {
            for (versions, packages) in &kind.sizes {
                sizes.extend(std::iter::repeat_n((jll, *versions), *packages));
            }
        }
        let several = sizes.iter().filter(|(_, versions)| *versions > 1).count();
        let n = scale.packages;
        assert!(n > 0 && n <= sizes.len(), "at most General's packages");
        let mut chosen: Vec<(bool, usize)> = (0..n).map(|i| sizes[i * sizes.len() / n]).collect();
        let mut rng = Rng::of(scale.seed, u64::MAX);
        for i in (1..n).rev() {
            chosen.swap(i, rng.below(i + 1));
        }
        let mut by_length: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut packages = Vec::with_capacity(n);
        for (i, (jll, versions)) in chosen.into_iter().enumerate() {
            let pname = Self::name(
                &mut rng,
                i,
                jll,
                tables.name_lengths.draw(&mut rng_of(scale, i)),
            );
            by_length.entry(pname.len()).or_default().push(i);
            let uuid = name::uuid_v5(GENERAL_UUID, &pname);
            packages.push((jll, versions, pname, uuid));
        }
        // As many of the packages with several versions as in General, one
        // at least: a tree in two versions is not to be missed by a test.
        let those: Vec<usize> = (0..n).filter(|i| packages[*i].1 > 1).collect();
        let shared = (tables.shared_trees.0 * those.len()).div_ceil(several);
        let more = tables.shared_trees.1 - tables.shared_trees.0;
        let repeated = (0..shared)
            .map(|k| {
                let i = those[k * those.len() / shared];
                let two = k % tables.shared_trees.0.div_ceil(more) == 0 && packages[i].1 > 2;
                (i, 1 + usize::from(two))
            })
            .collect();
        Self {
            scale,
            tables,
            packages,
            by_length,
            repeated,
        }
    }

    /// A name of `length` letters (four at least): a word, cut or repeated
    /// to fit, and the package's index in letters, which makes it its own.
    fn name(rng: &mut Rng, i: usize, jll: bool, length: usize) -> String {
        let end = if jll { "_jll" } else { "" };
        let word = HEADS[rng.below(HEADS.len())];
        let room = length.saturating_sub(3 + end.len()).max(1);
        let mut n: String = word.chars().cycle().take(room).collect();
        for d in [i / 676, i / 26 % 26, i % 26] {
            n.push(char::from(b'a' + u8::try_from(d).unwrap()));
        }
        n + end
    }

    fn version_texts(rng: &mut Rng, class: &Class, count: usize, jll: bool) -> Vec<(String, Base)> {
        let firsts = &class.first_versions;
        let mut b = firsts[rng.weighted(firsts.iter().map(|(n, _)| *n))].1;
        let mut build = 0;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            if i > 0 {
                if jll && rng.chance(class.builds_per_10000, 10_000) {
                    build += 1;
                } else {
                    build = 0;
                    b = match rng.weighted(class.steps.iter().copied()) {
                        0 => [b[0] + 1, 0, 0],
                        1 => [b[0], b[1] + 1, 0],
                        _ => [b[0], b[1], b[2] + 1],
                    };
                }
            }
            let text = format!("{}.{}.{}", b[0], b[1], b[2]);
            out.push((if jll { format!("{text}+{build}") } else { text }, b));
        }
        out
    }

    /// A compat value: one range, or an array of two.
    fn compat_value(&self, rng: &mut Rng, spaced: bool) -> String {
        let one = |rng: &mut Rng, over: u64| {
            let forms = &self.tables.value_forms;
            let form = &forms[rng.weighted(forms.iter().map(|(_, n)| *n))].0;
            let a = over + [0, 0, 0, 1, 2][rng.below(5)];
            let (m, p) = (rng.below(24), rng.below(9));
            let (n, r) = (m + 1 + rng.below(8), rng.below(9));
            let (lo, hi) = form.split_once('-').unwrap_or((form, ""));
            let lo = match lo {
                "any" => "*".to_owned(),
                "major" => a.to_string(),
                "minor" => format!("{a}.{m}"),
                _ => format!("{a}.{m}.{p}"),
            };
            let hi = match hi {
                "" => return tq(&lo),
                "any" => "*".to_owned(),
                "major" if form.starts_with("major") => (a + 1).to_string(),
                "major" => a.to_string(),
                "minor" => format!("{a}.{n}"),
                _ => format!("{a}.{n}.{r}"),
            };
            tq(&format!("{lo}{}{hi}", if spaced { " - " } else { "-" }))
        };
        if rng.chance(self.tables.arrays_per_10000, 10_000) {
            format!("[{}, {}]", one(rng, 0), one(rng, 3))
        } else {
            one(rng, 0)
        }
    }

    /// The entries of file `f` over the base versions.
    fn history(&self, rng: &mut Rng, class: &Class, p: &Outline, f: usize) -> Vec<Run> {
        let (h, bases) = (&class.files[f], &p.bases);
        let first = h.first.draw(&mut Rng(p.place));
        // Weak dependencies are not dependencies too.
        let names = &p.names[if f < 2 { 0 } else { p.names.len() / 2 }..];
        let is_compat = f % 2 == 1;
        // Whether a step adds, drops or changes something is one roll for
        // all four files, against each file's own chance: a release of
        // General that touches its dependencies touches their compat, and
        // more than half say nothing new at all.
        let mut steps = Rng(p.place ^ 0x636f_6d6d_6f6e);
        let mut done = Vec::new();
        // Name, value, since; the last changed last.
        let mut now: Vec<(String, String, usize)> = Vec::new();
        // A dropped name does not come back.
        let mut unused = names.iter();
        let value = |rng: &mut Rng, uuid: &str| {
            if is_compat {
                self.compat_value(rng, p.spaced)
            } else {
                tq(uuid)
            }
        };
        for at in 0..bases.len() {
            let mut more = first;
            if at > 0 {
                let [adds, drops, changes] = [(); 3].map(|()| steps.below(10_000));
                let (a, b) = (bases[at - 1], bases[at]);
                let kind = if a[0] != b[0] {
                    0
                } else {
                    usize::from(a[1] == b[1]) + 1
                };
                let [mut add, drop, change] = h.chance[kind];
                if f >= 2 {
                    // Weak dependencies are newer than most packages: none
                    // is added in the first third, and more after it.
                    add = if at * 3 >= bases.len() {
                        add * 3 / 2
                    } else {
                        0
                    };
                }
                if now.len() > (12 + 2 * first).min(32) {
                    // A package does not grow without end.
                    add /= 3;
                }
                if drops < drop {
                    for _ in 0..h.many[1].draw(rng).min(now.len()) {
                        let (name, value, from) = now.remove(rng.below(now.len()));
                        done.push(Run {
                            from,
                            to: at - 1,
                            name,
                            value,
                        });
                    }
                }
                if changes < change {
                    let mut changed = Vec::new();
                    for _ in 0..h.many[2].draw(rng).min(now.len()) {
                        // What changed lately changes again, more often.
                        let i = if rng.chance(6, 10) {
                            now.len() - 1
                        } else {
                            rng.below(now.len())
                        };
                        let (name, old, from) = now.remove(i);
                        let mut new = value(rng, "");
                        while new == old {
                            new = value(rng, "");
                        }
                        changed.push((name.clone(), new, at));
                        done.push(Run {
                            from,
                            to: at - 1,
                            name,
                            value: old,
                        });
                    }
                    now.append(&mut changed);
                }
                more = if adds < add { h.many[0].draw(rng) } else { 0 };
            }
            for _ in 0..more {
                if at == 0 && f == 1 && now.is_empty() {
                    now.push(("julia".to_owned(), value(rng, ""), at));
                } else if let Some(i) = unused.next() {
                    let (_, _, n, uuid) = &self.packages[*i];
                    now.push((n.clone(), value(rng, uuid), at));
                }
            }
        }
        done.extend(now.into_iter().map(|(name, value, from)| Run {
            from,
            to: bases.len() - 1,
            name,
            value,
        }));
        done
    }

    /// Other packages for package `i` to name, their names of the lengths
    /// that General's dependencies have.
    fn others(&self, rng: &mut Rng, i: usize, most: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for _ in 0..most {
            let length = self.tables.entry_name_lengths.draw(rng);
            let same = self
                .by_length
                .range(length..)
                .next()
                .or_else(|| self.by_length.range(..length).next_back());
            if let Some((_, those)) = same {
                let other = those[rng.below(those.len())];
                if other != i && !out.contains(&other) {
                    out.push(other);
                }
            }
        }
        out
    }

    /// Package `i`.
    pub fn package(&self, i: usize) -> Package {
        let mut rng = Rng::of(self.scale.seed, i as u64);
        let (jll, count, pname, uuid) = &self.packages[i];
        let kind = if *jll {
            &self.tables.jlls
        } else {
            &self.tables.packages
        };
        let size = [1, 4, 11, 29, 99]
            .iter()
            .position(|most| count <= most)
            .unwrap_or(5);
        let class = &kind.classes[size.min(kind.classes.len() - 1)];
        let texts = Self::version_texts(&mut rng, class, *count, *jll);
        let mut bases: Vec<Base> = texts.iter().map(|(_, b)| *b).collect();
        bases.dedup();
        let spaced = rng.chance(self.tables.spaced_per_10000, 10_000);
        let outline = Outline {
            names: self.others(&mut rng, i, 40 + 2 * bases.len()),
            place: rng.next(),
            bases: bases.clone(),
            spaced,
        };

        let mut text: BTreeMap<&'static str, String> = BTreeMap::new();
        let mut sections: [Vec<(String, usize)>; 4] = Default::default();
        let entries = [0, 1, 2, 3].map(|f| self.history(&mut rng, class, &outline, f));
        for (f, runs) in entries.iter().enumerate() {
            let mut by_run: BTreeMap<(usize, usize), BTreeMap<&str, &str>> = BTreeMap::new();
            for r in runs {
                by_run
                    .entry((r.from, r.to))
                    .or_default()
                    .insert(&r.name, &r.value);
            }
            for ((from, to), entries) in by_run {
                let whole = rng.chance(1, 4);
                let (key, form) = key_of(&bases, from, to, whole, spaced);
                let out = text.entry(FILES[f]).or_default();
                if !out.is_empty() {
                    out.push('\n');
                }
                let _ = writeln!(out, "[{}]", tq(&key));
                for (n, v) in &entries {
                    let _ = writeln!(out, "{n} = {v}");
                }
                sections[f].push((form, entries.len()));
            }
        }

        let mut versions = Vec::with_capacity(texts.len());
        let mut listed = String::new();
        let mut trees: Vec<(String, bool)> = texts
            .iter()
            .map(|_| {
                (
                    rng.tree_hash(),
                    rng.chance(self.tables.yanked_per_million, 1_000_000),
                )
            })
            .collect();
        let repeats = self.repeated.get(&i).copied().unwrap_or(0);
        for at in trees.len() - repeats..trees.len() {
            trees[at].0 = trees[at - 1].0.clone();
        }
        for ((v, base), (tree, yanked)) in texts.into_iter().zip(trees) {
            if !listed.is_empty() {
                listed.push('\n');
            }
            let _ = writeln!(listed, "[{}]\ngit-tree-sha1 = {}", tq(&v), tq(&tree));
            if yanked {
                listed.push_str("yanked = true\n");
            }
            versions.push(Version {
                version: v,
                base: bases.partition_point(|b| *b < base),
                tree,
                yanked,
            });
        }
        text.insert("Versions.toml", listed);
        text.insert(
            "Package.toml",
            format!(
                "name = {}\nuuid = {}\nrepo = \"https://github.com/fixture/{pname}.jl.git\"\n",
                tq(pname),
                tq(uuid)
            ),
        );
        let dir = name::registry_path(pname);
        Package {
            path: if *jll { format!("jll/{dir}") } else { dir },
            name: pname.clone(),
            uuid: uuid.clone(),
            versions,
            entries,
            files: text,
            sections,
        }
    }

    /// The package of the most versions: about as many versions, and
    /// entries in each, as General's largest.
    pub fn largest(&self) -> Package {
        let most = (0..self.packages.len()).max_by_key(|i| self.packages[*i].1);
        self.package(most.unwrap_or_default())
    }

    /// The whole registry.
    pub fn registry(&self) -> Registry {
        let mut files = BTreeMap::new();
        let mut packages: BTreeMap<String, String> = BTreeMap::new();
        let mut counted = Counted::default();
        for i in 0..self.scale.packages {
            let p = self.package(i);
            counted.add(&p, self.packages[i].0);
            packages.insert(
                p.uuid.clone(),
                format!(
                    "{} = {{ name = {}, path = {} }}\n",
                    p.uuid,
                    tq(&p.name),
                    tq(&p.path)
                ),
            );
            for (f, text) in p.files {
                *counted.bytes.entry(f).or_default() += text.len();
                files.insert(format!("{}/{f}", p.path), text.into_bytes());
            }
        }
        let mut reg = format!(
            "name = \"General\"\nuuid = {}\nrepo = \"https://github.com/JuliaRegistries/General.git\"\n\ndescription = \"\"\"\nA generated registry of General's size.\n\"\"\"\n\n[packages]\n",
            tq(GENERAL_UUID)
        );
        for line in packages.values() {
            reg.push_str(line);
        }
        counted.bytes.insert("Registry.toml", reg.len());
        files.insert("Registry.toml".to_owned(), reg.into_bytes());
        let figures = counted.figures(files.len());
        Registry { files, figures }
    }
}

fn rng_of(scale: Scale, i: usize) -> Rng {
    Rng::of(scale.seed ^ 0x6e61_6d65, i as u64)
}

/// What the figures are counted from.
#[derive(Default)]
struct Counted {
    packages: usize,
    jlls: usize,
    builds: usize,
    yanked: usize,
    /// Packages that name one tree in several versions, and the versions
    /// beyond the first of each tree.
    shared_trees: (usize, usize),
    bytes: BTreeMap<&'static str, usize>,
    keys: BTreeMap<String, usize>,
    /// Per version: the bytes of its entries as compact JSON, and how many
    /// each file has.
    entry_bytes: Vec<usize>,
    /// Pairs of consecutive base versions, and those of them that say the
    /// same in all four files.
    steps: usize,
    unchanged: usize,
    per_version: [Vec<usize>; 4],
    per_section: [Vec<usize>; 4],
    per_package: [Vec<usize>; 4],
}

impl Counted {
    fn add(&mut self, p: &Package, jll: bool) {
        self.packages += 1;
        self.jlls += usize::from(jll);
        self.builds += p
            .versions
            .iter()
            .filter(|v| v.version.contains('+'))
            .count();
        self.yanked += p.versions.iter().filter(|v| v.yanked).count();
        let trees: BTreeSet<&str> = p.versions.iter().map(|v| v.tree.as_str()).collect();
        let repeats = p.versions.len() - trees.len();
        self.shared_trees.0 += usize::from(repeats > 0);
        self.shared_trees.1 += repeats;
        let bases = p.versions.last().map_or(0, |v| v.base + 1);
        // `[{},{},{},{}]`.
        let mut bytes = vec![13; bases];
        // Whether a base version says other than the one before it.
        let mut changed = vec![false; bases];
        for f in 0..4 {
            let mut n = vec![0; bases];
            for r in &p.entries[f] {
                // `"name":value`, and a comma after the first.
                let size = r.name.len() + 3 + r.value.len() - r.value.matches(", ").count();
                changed[r.from] = true;
                if let Some(next) = changed.get_mut(r.to + 1) {
                    *next = true;
                }
                for b in r.from..=r.to {
                    bytes[b] += size + usize::from(n[b] > 0);
                    n[b] += 1;
                }
            }
            self.per_version[f].extend(p.versions.iter().map(|v| n[v.base]));
            self.per_package[f].push(p.sections[f].len());
            for (form, entries) in &p.sections[f] {
                *self.keys.entry(form.clone()).or_default() += 1;
                self.per_section[f].push(*entries);
            }
        }
        self.steps += bases.saturating_sub(1);
        self.unchanged += changed.iter().skip(1).filter(|c| !**c).count();
        self.entry_bytes
            .extend(p.versions.iter().map(|v| bytes[v.base]));
    }

    fn figures(mut self, files: usize) -> Value {
        let sections = [0, 1, 2, 3].map(|f| self.per_section[f].len());
        let mut of = serde_json::Map::new();
        for (f, name) in FILES.iter().enumerate() {
            of.insert(
                name.trim_end_matches(".toml").to_owned(),
                json!({
                    "entries_per_version": summary(&mut self.per_version[f]),
                    "sections_per_package": summary(&mut self.per_package[f]),
                    "entries_per_section": summary(&mut self.per_section[f]),
                    "sections": sections[f],
                }),
            );
        }
        json!({
            "packages": self.packages,
            "versions": self.entry_bytes.len(),
            "jll_packages": self.jlls,
            "build_versions": self.builds,
            "yanked": self.yanked,
            "shared_trees": {
                "packages": self.shared_trees.0,
                "versions": self.shared_trees.1,
            },
            "registry_files": files,
            "bytes": self.bytes,
            "range_keys": self.keys,
            "unchanged_steps_per_mille": 1000 * self.unchanged / self.steps.max(1),
            "entry_bytes_per_version": summary(&mut self.entry_bytes),
            "files": of,
        })
    }
}

/// The mean, in thousandths, and the 10th, 25th, 50th, 75th, 90th and 99th
/// percentile.
fn summary(xs: &mut [usize]) -> Value {
    xs.sort_unstable();
    let last = xs.len().saturating_sub(1);
    let at = [10, 25, 50, 75, 90, 99].map(|p| xs.get(last * p / 100).copied().unwrap_or(0));
    json!({
        "mean_per_mille": 1000 * xs.iter().sum::<usize>() / xs.len().max(1),
        "percentiles": at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::parse_registry;

    const SMALL: Scale = Scale {
        packages: 400,
        seed: 1,
    };

    fn entries(v: &Value) -> BTreeMap<String, String> {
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
            let got = &index[&p.name];
            assert_eq!(got.len(), p.versions.len(), "{}", p.name);
            versions += got.len();
            for v in &p.versions {
                let e = got.iter().find(|e| e.version == v.version).unwrap();
                assert_eq!(e.meta["uuid"], p.uuid.as_str());
                assert_eq!(e.meta["git_tree_sha1"], v.tree.as_str());
                assert_eq!(e.yanked.is_some(), v.yanked);
                for (f, key) in ["deps", "compat", "weakdeps", "weakcompat"]
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(
                        entries(&e.meta[key]),
                        p.said(f, v.base),
                        "{} {} {key}\n{:#?}",
                        p.name,
                        v.version,
                        p.files
                    );
                }
            }
        }
        assert_eq!(r.figures["versions"], versions);
    }

    /// Two figures as far apart as `per_cent`, or by `least`, at most.
    fn near(what: &str, got: &Value, want: &Value, per_cent: u64, least: u64) {
        let (g, w) = (got.as_u64().unwrap(), want.as_u64().unwrap());
        let room = (w * per_cent / 100).max(least);
        assert!(g.abs_diff(w) <= room, "{what}: {g}, General has {w}");
    }

    /// At General's size the generated registry has General's figures: the
    /// load run's times and memory depend on them, so a change that makes
    /// the registry lighter fails here.
    #[test]
    fn at_full_size_the_registry_has_generals_figures() {
        let all: Value = serde_json::from_str(FIGURES).unwrap();
        let want = &all["measured"];
        let r = Generator::new(Scale {
            packages: count(&want["packages"]),
            seed: 9,
        })
        .registry();
        let got = &r.figures;
        for exact in ["packages", "versions", "jll_packages"] {
            assert_eq!(got[exact], want[exact], "{exact}");
        }
        let shared = |v: &Value, of: &str| v["shared_trees"][of].clone();
        assert_eq!(shared(got, "packages"), shared(want, "packages"));
        near(
            "shared_trees",
            &shared(got, "versions"),
            &shared(want, "versions"),
            0,
            2,
        );
        for (what, per_cent) in [
            ("build_versions", 5),
            ("yanked", 20),
            ("registry_files", 5),
            ("unchanged_steps_per_mille", 5),
        ] {
            near(what, &got[what], &want[what], per_cent, 0);
        }
        for (file, bytes) in got["bytes"].as_object().unwrap() {
            let weak = file.starts_with("Weak");
            near(
                file,
                bytes,
                &want["bytes"][file],
                if weak { 25 } else { 10 },
                0,
            );
        }
        // Every form of range key General has, and no other, each within
        // three hundredths of all keys of its share.
        let keys = |v: &Value| -> BTreeMap<String, u64> {
            let v = v["range_keys"].as_object().unwrap();
            v.iter()
                .map(|(k, n)| (k.clone(), n.as_u64().unwrap()))
                .collect()
        };
        let (g, w) = (keys(got), keys(want));
        assert_eq!(g.keys().collect::<Vec<_>>(), w.keys().collect::<Vec<_>>());
        let (all_g, all_w) = (g.values().sum::<u64>(), w.values().sum::<u64>());
        near("range keys", &json!(all_g), &json!(all_w), 5, 0);
        for (form, n) in &w {
            let (a, b) = (g[form] * 1000 / all_g, n * 1000 / all_w);
            assert!(a.abs_diff(b) <= 30, "{form}: {a} in 1000, General has {b}");
        }
        let spread = |what: &str, g: &Value, w: &Value, mean: u64, least: u64| {
            near(what, &g["mean_per_mille"], &w["mean_per_mille"], mean, 0);
            for (i, (g, w)) in g["percentiles"]
                .as_array()
                .unwrap()
                .iter()
                .zip(w["percentiles"].as_array().unwrap())
                .enumerate()
            {
                // The far tail of the weak ones is the least like General's.
                let room = if what.starts_with("Weak") { 35 } else { 25 };
                near(&format!("{what} percentile {i}"), g, w, room, least);
            }
        };
        let what = "entry_bytes_per_version";
        spread(what, &got[what], &want[what], 5, 60);
        for name in ["Deps", "Compat", "WeakDeps", "WeakCompat"] {
            let (g, w) = (&got["files"][name], &want["files"][name]);
            let mean = if name.starts_with("Weak") { 25 } else { 8 };
            for what in [
                "entries_per_version",
                "sections_per_package",
                "entries_per_section",
            ] {
                spread(&format!("{name} {what}"), &g[what], &w[what], mean, 2);
            }
        }
    }

    /// Lookups by tree hash are tested on what General has, whatever the
    /// scale.
    #[test]
    fn the_smallest_registry_has_a_tree_in_two_versions() {
        let r = Generator::new(Scale {
            packages: 40,
            seed: 9,
        })
        .registry();
        assert_eq!(r.figures["shared_trees"]["packages"], 1);
    }

    /// The same scale gives the same registry on every machine: its tree
    /// hash is pinned, so a report names one input. Another seed gives
    /// another registry.
    #[test]
    fn the_same_scale_gives_the_same_registry() {
        let hash = |s: Scale| Generator::new(s).registry().tarball().0;
        assert_eq!(hash(SMALL), "d5c040092f638ba4d6e8261bf6b30268dd3953cd");
        assert_ne!(hash(Scale { seed: 2, ..SMALL }), hash(SMALL));
    }
}
