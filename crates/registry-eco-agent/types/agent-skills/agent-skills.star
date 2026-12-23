# agent-skills: the Agent Skills repository type (E10 story 10.2). A
# skill is uploaded as a zip of its directory, `<name>/SKILL.md` plus
# whatever it carries (`scripts/`, `references/`, `assets/`); its YAML
# front matter is checked against the Agent Skills specification
# (agentskills.io/specification) and recorded as facts.
#
# Bundled with the registry and loaded at start; an operator replaces it
# without a release by loading a script of the same name from
# `[extensions.repo_types.agent-skills]` or `PUT /api/v1/repo-types/agent-skills`.
#
# Archive content is hostile: nothing read from it sizes a loop or an
# allocation; every walk is the host's (at most 10 000 members, 256 MiB
# inflated, a repeated path unreadable), and every list kept in facts is
# cut at MAX_LISTED. Member paths are canonical and unique even
# case-folded, and every file is inflated once to check its declared size,
# as the `agent-plugin` type does (story 10.1 code review F250-F255).

MEDIA_TYPE = "application/vnd.openseat.agent.skill"
INDEX = "skills/index.json"
MAX_ARCHIVE = 268435456
MAX_SKILL_MD = 1048576
MAX_NAME = 64
MAX_DESCRIPTION = 1024
MAX_COMPATIBILITY = 500
MAX_METADATA = 64
MAX_LISTED = 500
MAX_MEMBERS = 10000
MAX_INFLATED = 268435456
MAX_RATIO = 50
# The front matter keys the specification defines.
FIELDS = ["name", "description", "license", "compatibility", "metadata", "allowed-tools"]
LOWER = "abcdefghijklmnopqrstuvwxyz0123456789-"

repo_type(
    name = "agent-skills",
    api = 1,
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": MAX_NAME, "extra": "-", "code": "agent-skills.invalid_name"},
    routes = [
        {"method": "GET", "pattern": INDEX, "kind": "index_doc", "key": INDEX},
        {"method": "GET", "pattern": "skills/{package}/index.json", "kind": "index_doc", "key": "skills/{package}/index.json"},
        {"method": "GET", "pattern": "skills/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "skills/{package}/{version}/{filename}", "kind": "upload"},
    ],
    # Every skill's newest version, joined by the host from each part.
    # Story 10.3 (F283): the index stays within 16 MiB, the host refusing
    # a new skill that would pass it.
    aggregates = [{"key": INDEX, "media_type": "application/json", "separator": ",", "prefix": "{\"skills\":[", "suffix": "]}", "max_bytes": 16777216}],
)

def _unsafe(path):
    """Why the member path is refused, or None: relative and canonical, so
    the member read is the file a client extracts under that name."""
    p = path
    if p.endswith("/"):
        p = p[:len(p) - 1]
    if p == "" or p.startswith("/") or "\\" in p:
        return "a path outside the skill"
    for s in p.split("/"):
        if s == "..":
            return "a path outside the skill"
        if s == "" or s == ".":
            return "a path not in canonical form (no `./`, `//` or `.` segment)"
        if ":" in s:
            return "a path with a colon (a drive or stream on Windows)"
    return None

def _walk(size):
    """(files, root) of the archive, or (code, message). `files` lists the
    regular files; `root` is the one top-level directory, `<root>/SKILL.md`
    a file. `size` is the upload's size (None in `facts`)."""
    if archive.format() != "zip":
        return ("agent-skills.not_zip", "an agent skill is a .zip of its directory")
    walk = archive.entries(limit = MAX_MEMBERS + 1)
    if walk["end"] != "complete" or len(walk["entries"]) > MAX_MEMBERS:
        return ("agent-skills.unreadable", "the zip cannot be read whole within the host's bounds (10 000 members, 256 MiB inflated, no repeated path)")
    files = []
    folded = {}
    tops = {}
    inflated = 0
    for e in walk["entries"]:
        inflated += e["size"]
        why = _unsafe(e["path"])
        if why != None:
            return ("agent-skills.unsafe_path", "the zip holds " + why + ": " + e["path"][:200])
        if e["type"] == "link" or e["type"] == "other":
            return ("agent-skills.unsafe_path", "the zip holds a link or a special file: " + e["path"][:200])
        key = name.fold(e["path"])
        if key.endswith("/"):
            key = key[:len(key) - 1]
        if key in folded:
            return ("agent-skills.unsafe_path", "the zip holds two paths that differ only in case or Unicode form: " + e["path"][:200])
        folded[key] = True
        tops[e["path"].split("/")[0]] = True
        if e["type"] == "file":
            files.append(e["path"])
    if inflated > MAX_INFLATED:
        return ("agent-skills.too_large", "the zip inflates to more than 256 MiB")
    if size != None and inflated > MAX_RATIO * size:
        return ("agent-skills.zip_bomb", "the zip inflates to more than 50 times its size")
    if size != None:
        check = archive.entries(limit = MAX_MEMBERS + 1, verify = True)
        if check["end"] != "complete":
            return ("agent-skills.unreadable", "a member of the zip cannot be read whole: its bytes are not the size and checksum the zip declares, or it is encrypted or compressed other than by deflate")
    if len(tops) != 1 and "__MACOSX" in tops:
        return ("agent-skills.missing_skill", "the zip must hold one directory, the skill's, and it also holds __MACOSX/, which macOS Finder adds; zip the skill directory without it")
    if len(tops) == 1 and (list(tops)[0] + "/SKILL.md") not in files and [p for p in files if p.count("/") == 1 and name.fold(p.split("/")[1]) == "skill.md"]:
        # Stricter than skills-ref 0.1.1, which also reads a `skill.md`
        # (code review 10.2 F292): the specification names SKILL.md.
        return ("agent-skills.missing_skill", "the skill's file is named SKILL.md, in upper case: the registry does not read a skill.md or other spelling (stricter than skills-ref)")
    if len(tops) != 1 or (list(tops)[0] + "/SKILL.md") not in files:
        return ("agent-skills.missing_skill", "the zip must hold one directory, the skill's, with SKILL.md in it (<name>/SKILL.md)")
    return (files, list(tops)[0])

def _chars(s):
    """The length of `s` in characters (Starlark counts characters), as
    the specification counts."""
    return len(s)

def _skill(size):
    """(front matter, files, root), or (code, message)."""
    w = _walk(size)
    if type(w[0]) == "string":
        return w
    files, root = w[0], w[1]
    text = archive.read(root + "/SKILL.md", max = MAX_SKILL_MD)
    fm = None
    if text != None:
        fm = parse.yaml_frontmatter(text)
    if fm == None:
        return ("agent-skills.bad_frontmatter", "SKILL.md must be UTF-8 text opening with YAML front matter between `---` lines (anchors, tags and several documents are not read)")
    return (fm["meta"], files, root)

def _check(meta, root, package):
    """(code, message) of the first field the specification refuses, or
    None."""
    unknown = sorted([k for k in meta if k not in FIELDS])
    if unknown:
        return ("agent-skills.unknown_field", "SKILL.md front matter has fields the specification does not define: " + ", ".join([k[:64] for k in unknown[:10]]))
    n = meta.get("name")
    if type(n) != "string" or n == "":
        return ("agent-skills.invalid_name", "SKILL.md front matter `name` is required, a non-empty string")
    if _chars(n) > MAX_NAME:
        return ("agent-skills.invalid_name", "SKILL.md `name` is at most 64 characters")
    # Code review 10.2 F292: stricter than skills-ref 0.1.1 by design, and
    # each message names its rule (that validator strips surrounding
    # whitespace and takes any lowercase Unicode letter).
    if n.strip() != n:
        return ("agent-skills.invalid_name", "SKILL.md `name` has no surrounding whitespace (stricter than skills-ref)")
    for c in n.elems():
        if c not in LOWER:
            return ("agent-skills.invalid_name", "SKILL.md `name` holds only ASCII lowercase letters a-z, digits and hyphens, no other letter (stricter than skills-ref)")
    if n.startswith("-") or n.endswith("-") or "--" in n:
        return ("agent-skills.invalid_name", "SKILL.md `name` neither starts nor ends with a hyphen, nor holds two in a row")
    if n != root:
        return ("agent-skills.name_mismatch", "SKILL.md `name` must be its directory's name, `%s`" % root[:64])
    if n != package:
        return ("agent-skills.name_mismatch", "SKILL.md `name` must be `%s`, the uploaded skill's name" % package)
    d = meta.get("description")
    if type(d) != "string" or d.strip() == "":
        return ("agent-skills.invalid_description", "SKILL.md front matter `description` is required, a non-empty string")
    if _chars(d) > MAX_DESCRIPTION:
        return ("agent-skills.invalid_description", "SKILL.md `description` is at most 1024 characters")
    if "license" in meta and type(meta["license"]) != "string":
        return ("agent-skills.invalid_license", "SKILL.md `license` is a YAML string, not a list or a mapping (stricter than skills-ref)")
    if "compatibility" in meta:
        c = meta["compatibility"]
        if type(c) != "string" or c == "" or _chars(c) > MAX_COMPATIBILITY:
            return ("agent-skills.invalid_compatibility", "SKILL.md `compatibility`, when given, is a string of 1 to 500 characters, never empty (stricter than skills-ref)")
    if "metadata" in meta:
        m = meta["metadata"]
        if type(m) != "dict" or len(m) > MAX_METADATA or [v for v in m.values() if type(v) != "string"]:
            return ("agent-skills.invalid_metadata", "SKILL.md `metadata` maps at most 64 names to YAML strings, not to lists or mappings (stricter than skills-ref)")
    if "allowed-tools" in meta:
        t = meta["allowed-tools"]
        if type(t) != "string" and not (type(t) == "list" and not [x for x in t if type(x) != "string"]):
            return ("agent-skills.invalid_allowed_tools", "SKILL.md `allowed-tools` is a space-separated string of tools")
    return None

def validate(upload):
    if upload["size"] > MAX_ARCHIVE:
        fail("agent-skills.too_large", "an agent skill archive is at most 256 MiB")
    expected = "%s-%s.zip" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("agent-skills.invalid_filename", "the file must be named " + expected + " (a skill's name is lower case)")
    if semver.parse(upload["version"]) == None:
        fail("agent-skills.invalid_version", "an agent skill version is a semantic version")
    r = _skill(upload["size"])
    if type(r[0]) == "string":
        fail(r[0], r[1])
    bad = _check(r[0], r[2], upload["package"])
    if bad != None:
        fail(bad[0], bad[1])
    return artifact(
        package = upload["package"],
        version = upload["version"],
        filename = upload["filename"],
        media_type = MEDIA_TYPE,
        purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]),
    )

def facts(a):
    r = _skill(None)
    if type(r[0]) == "string":
        fail(r[0], r[1])
    meta, files, root = r[0], r[1], r[2]
    scripts = sorted([p[len(root) + 1:] for p in files if p.startswith(root + "/scripts/")])
    extra = {
        "description": meta["description"],
        "has_scripts": len(scripts) > 0,
        "scripts": scripts[:MAX_LISTED],
        "files": len(files),
    }
    if len(scripts) > MAX_LISTED:
        extra["truncated"] = ["scripts"]
    if "compatibility" in meta:
        extra["compatibility"] = meta["compatibility"]
    if "metadata" in meta:
        extra["metadata"] = {k[:128]: v[:1024] for k, v in meta["metadata"].items()}
    tools = meta.get("allowed-tools")
    if type(tools) == "string":
        tools = tools.split()
    if tools != None:
        extra["allowed_tools"] = [t[:256] for t in tools[:MAX_LISTED]]
    f = {"purl": a["purl"], "name": a["package"], "version": a["version"], "extra": extra}
    if "license" in meta:
        extra["license"] = meta["license"][:200]
        if meta["license"] != "":
            f["licence"] = meta["license"][:200]
    return f

def _url(ctx, package, f):
    base = ctx["public_url"]
    if base.endswith("/"):
        base = base[:len(base) - 1]
    return "%s%s/skills/%s/%s/%s" % (base, ctx["base_path"], package, f["version"], f["filename"])

def render_package(ctx, package, files):
    versions = []
    newest = None
    for f in files:
        x = f["facts"].get("extra", {})
        versions.append({
            "version": f["version"],
            "filename": f["filename"],
            "url": _url(ctx, package, f),
            "sha256": f["sha256"],
            "size": f["size"],
            "yanked": f["yanked"],
            "has_scripts": x.get("has_scripts", False),
        })
        v = semver.parse(f["version"])
        if f["yanked"] or v == None:
            continue
        # The newest release; a prerelease only when there is no release.
        if newest != None:
            pre, newest_pre = v["pre"] != "", semver.parse(newest["version"])["pre"] != ""
            if pre != newest_pre:
                if pre:
                    continue
            else:
                c = semver.compare(f["version"], newest["version"])
                if c < 0 or (c == 0 and f["version"] <= newest["version"]):
                    continue
        newest = f
    docs = [doc(key = "skills/%s/index.json" % package, media_type = "application/json", json = {"name": package, "versions": versions})]
    if newest != None:
        x = newest["facts"].get("extra", {})
        entry = {
            "name": package,
            "version": newest["version"],
            "description": x.get("description", ""),
            "url": _url(ctx, package, newest),
            "sha256": newest["sha256"],
            "has_scripts": x.get("has_scripts", False),
        }
        if x.get("license"):
            entry["license"] = x["license"]
        docs.append(doc(key = INDEX, media_type = "application/json", json = entry, variant = "part"))
    return docs

def render_root(ctx, names):
    # The index is the host's aggregate of the packages' parts.
    return []
