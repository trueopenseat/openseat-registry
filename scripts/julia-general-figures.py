#!/usr/bin/env python3
"""Counts what shapes a Julia registry has, as numbers only.

    python3 -I scripts/julia-general-figures.py <unpacked registry> \
        --taken YYYY-MM-DD --tree-hash <40 hex> \
        > crates/registry-eco-julia/src/fixture/general-figures.json

The generated registry of the General-scale first sync (E09 story 3,
`fixture/general.rs`) is drawn from these figures and held to them. The
output holds counts, shares and lengths: no name, UUID or other text of the
registry. `tables` is what the generator draws from, `measured` what its
result is tested against.
"""

import argparse
import json
import os
import re
import tomllib
from collections import Counter, defaultdict

FILES = ["Deps", "Compat", "WeakDeps", "WeakCompat"]
# Percentiles of every table drawn from, and of every figure tested.
DRAWN = [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 95, 99, 100]
TESTED = [10, 25, 50, 75, 90, 99]
# The packages' classes: at most this many versions; JLL packages end at
# the fourth, having few with more.
SIZES = [1, 4, 11, 29, 99, 1 << 30]


def percentiles(xs, points):
    s = sorted(xs)
    return [s[(len(s) - 1) * p // 100] for p in points] if s else [0] * len(points)


def summary(xs):
    return {
        "mean_per_mille": round(1000 * sum(xs) / max(1, len(xs))),
        "percentiles": percentiles(xs, TESTED),
    }


def form(key):
    def bound(b):
        return "any" if b in ("", "*") else ["major", "minor", "patch"][b.count(".")]

    lo, dash, hi = key.replace(" ", "").partition("-")
    return f"{bound(lo)}-{bound(hi)}" if dash else bound(lo)


def key_range(key):
    def bound(b):
        return () if b in ("", "*") else tuple(map(int, b.split(".")))

    lo, dash, hi = key.replace(" ", "").partition("-")
    return bound(lo), bound(hi if dash else lo)


def read(root):
    with open(f"{root}/Registry.toml", "rb") as f:
        packages = tomllib.load(f)["packages"]
    for p in packages.values():
        d = f"{root}/{p['path']}"
        with open(f"{d}/Versions.toml", "rb") as f:
            listed = tomllib.load(f)
        base = {v: tuple(int(x) for x in re.split("[-+]", v)[0].split(".")) for v in listed}
        bases = sorted(set(base.values()))
        said, keys = [], []
        for name in FILES:
            per, ks = [{} for _ in bases], []
            path = f"{d}/{name}.toml"
            if os.path.exists(path):
                with open(path, "rb") as f:
                    for key, entries in tomllib.load(f).items():
                        ks.append((key, len(entries)))
                        lo, hi = key_range(key)
                        for b, m in zip(bases, per):
                            if b[: len(lo)] >= lo and b[: len(hi)] <= hi:
                                m.update(entries)
            said.append(per)
            keys.append(ks)
        yield {
            "name": p["name"],
            "jll": p["name"].endswith("_jll"),
            "versions": sorted(listed, key=lambda v: (base[v], v)),
            "yanked": sum(bool(x.get("yanked")) for x in listed.values()),
            "repeats": len(listed) - len({x["git-tree-sha1"] for x in listed.values()}),
            "base": base,
            "bases": bases,
            "said": said,
            "keys": keys,
        }


def step(a, b):
    return 0 if a[0] != b[0] else 1 if a[1] != b[1] else 2


def table(ps):
    steps, first = [0, 0, 0], Counter()
    for p in ps:
        first[p["bases"][0]] += 1
        for a, b in zip(p["bases"], p["bases"][1:]):
            steps[step(a, b)] += 1
    files = []
    for i in range(4):
        # Per kind of step: entries added, removed, given another value;
        # a removal or change is counted among the steps with an entry.
        did, seen, filled = [[0] * 3 for _ in range(3)], [0] * 3, [0] * 3
        many = [[], [], []]
        for p in ps:
            for a, b, x, y in zip(p["bases"], p["bases"][1:], p["said"][i], p["said"][i][1:]):
                s = step(a, b)
                seen[s] += 1
                filled[s] += bool(x)
                changed = sum(1 for n in x.keys() & y.keys() if x[n] != y[n])
                for k, n in enumerate((len(y.keys() - x.keys()), len(x.keys() - y.keys()), changed)):
                    if n:
                        did[s][k] += 1
                        many[k].append(n)
        files.append(
            {
                "first": percentiles([len(p["said"][i][0]) for p in ps], DRAWN),
                "chance": [
                    [round(10000 * did[s][k] / max(1, (seen if k == 0 else filled)[s])) for k in range(3)]
                    for s in range(3)
                ],
                "many": [percentiles(m, DRAWN) for m in many],
            }
        )
    versions = sum(len(p["versions"]) for p in ps)
    return {
        "steps": steps,
        "builds_per_10000": round(10000 * (versions - sum(len(p["bases"]) for p in ps)) / max(1, versions - len(ps))),
        "first_versions": [[n, *v] for v, n in sorted(first.items(), key=lambda x: (-x[1], x[0]))[:20]],
        "files": files,
    }


def size_class(p):
    n = next(i for i, m in enumerate(SIZES) if len(p["versions"]) <= m)
    return min(n, 3) if p["jll"] else n


def main():
    a = argparse.ArgumentParser()
    a.add_argument("registry")
    a.add_argument("--taken", required=True)
    a.add_argument("--tree-hash", required=True)
    a = a.parse_args()
    ps = list(read(a.registry))

    tables = {}
    for kind, jll in (("packages", False), ("jlls", True)):
        classes = defaultdict(list)
        for p in ps:
            if p["jll"] == jll:
                classes[size_class(p)].append(p)
        tables[kind] = {
            "sizes": sorted(Counter(len(p["versions"]) for p in ps if p["jll"] == jll).items()),
            "classes": [table(classes[c]) for c in sorted(classes)],
        }

    forms, values, spaced, ranged = Counter(), Counter(), 0, 0
    lengths, arrays, value_count = [], 0, 0
    # Pairs of consecutive base versions that say the same in all files.
    steps = [
        all(said[n] == said[n + 1] for said in p["said"]) for p in ps for n in range(len(p["bases"]) - 1)
    ]
    per = [[] for _ in FILES]
    meta = []
    for p in ps:
        at = {b: n for n, b in enumerate(p["bases"])}
        size = [
            len(json.dumps([p["said"][i][n] for i in range(4)], separators=(",", ":")))
            for n in range(len(p["bases"]))
        ]
        for v in p["versions"]:
            n = at[p["base"][v]]
            meta.append(size[n])
            for i in range(4):
                per[i].append(len(p["said"][i][n]))
        for i in range(4):
            for key, _ in p["keys"][i]:
                forms[form(key)] += 1
                ranged += "-" in key
                spaced += " " in key
        for m in p["said"][1]:
            for v in m.values():
                value_count += 1
                arrays += isinstance(v, list)
                for r in v if isinstance(v, list) else [v]:
                    values[form(r)] += 1
        for m in p["said"][0]:
            lengths.extend(map(len, m))
    bytes_of, files = Counter(), 0
    for d, _, names in os.walk(a.registry):
        for n in names:
            files += 1
            bytes_of[n if n in [f"{f}.toml" for f in FILES] + ["Versions.toml", "Package.toml", "Registry.toml"] else "other"] += os.path.getsize(f"{d}/{n}")

    json.dump(
        {
            "source": "The Julia General registry (github.com/JuliaRegistries/General) as pkg.julialang.org served it; counts, shares and lengths only",
            "taken": a.taken,
            "tree_hash": a.tree_hash,
            "made_by": "scripts/julia-general-figures.py",
            "drawn_percentiles": DRAWN,
            "tested_percentiles": TESTED,
            "tables": {
                **tables,
                "name_lengths": percentiles([len(p["name"]) for p in ps], DRAWN),
                "entry_name_lengths": percentiles(lengths, DRAWN),
                "compat_value_forms": dict(values.most_common()),
                "compat_arrays_per_10000": round(10000 * arrays / value_count),
                "spaced_keys_per_10000": round(10000 * spaced / ranged),
                "yanked_per_million": round(1e6 * sum(p["yanked"] for p in ps) / sum(len(p["versions"]) for p in ps)),
            },
            "measured": {
                "packages": len(ps),
                "versions": sum(len(p["versions"]) for p in ps),
                "jll_packages": sum(p["jll"] for p in ps),
                "build_versions": sum("+" in v for p in ps for v in p["versions"]),
                "pre_release_versions": sum("-" in v.split("+")[0] for p in ps for v in p["versions"]),
                "yanked": sum(p["yanked"] for p in ps),
                # Packages that name one tree in several versions, and the
                # versions beyond the first of each tree.
                "shared_trees": {
                    "packages": sum(p["repeats"] > 0 for p in ps),
                    "versions": sum(p["repeats"] for p in ps),
                },
                "registry_files": files,
                "bytes": dict(sorted(bytes_of.items())),
                "range_keys": dict(forms.most_common()),
                "unchanged_steps_per_mille": round(1000 * sum(steps) / len(steps)),
                "entry_bytes_per_version": summary(meta),
                "files": {
                    f: {
                        "entries_per_version": summary(per[i]),
                        "sections_per_package": summary([len(p["keys"][i]) for p in ps]),
                        "entries_per_section": summary([n for p in ps for _, n in p["keys"][i]]),
                        "sections": sum(len(p["keys"][i]) for p in ps),
                    }
                    for i, f in enumerate(FILES)
                },
            },
        },
        open(1, "w", closefd=False),
        indent=1,
    )
    print()


if __name__ == "__main__":
    main()
