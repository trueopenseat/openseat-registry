# agent-plugin: the agent plugin repository type (E10 story 10.1), in its
# 1.0 format `claude-code`: Claude Code plugins uploaded as zip archives
# with `.claude-plugin/plugin.json`, served from the repository's own
# `.claude-plugin/marketplace.json` as same-origin `archive` entries
# pinned by sha256.
#
# Bundled with the registry and loaded at start; an operator replaces it
# without a release by loading a script of the same name from
# `[extensions.repo_types.agent-plugin]` or `PUT /api/v1/repo-types/agent-plugin`.
#
# Archive content is hostile: nothing read from it sizes a loop or an
# allocation. Every walk is the host's (at most 10 000 members, 256 MiB
# inflated, a repeated path unreadable), and every list kept in facts is
# cut at MAX_LISTED. What the facts describe is what a client extracts:
# member paths are canonical and unique even case-folded, every file is
# inflated once to check its declared size, and a hook or MCP file a
# client would load is read whole or the upload is refused (code review
# 10.1: F250-F255).

MEDIA_TYPE = "application/vnd.openseat.agent.plugin"
MARKETPLACE = ".claude-plugin/marketplace.json"
MANIFEST = ".claude-plugin/plugin.json"
# Claude Code's largest archive download (Host a marketplace, download limits).
MAX_ARCHIVE = 268435456
MAX_MANIFEST = 65536
MAX_CONFIG = 262144
# The most hook or MCP files plugin.json may name.
MAX_CONFIG_FILES = 16
MAX_DESCRIPTION = 512
MAX_LISTED = 500
# The host's own bound on the members of one archive.
MAX_MEMBERS = 10000
# The host's bound on the bytes one walk inflates.
MAX_INFLATED = 268435456
# Claude Code's largest compression ratio of an archive.
MAX_RATIO = 50

repo_type(
    name = "agent-plugin",
    api = 1,
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": 64, "extra": "._-", "code": "agent-plugin.invalid_name"},
    routes = [
        {"method": "GET", "pattern": MARKETPLACE, "kind": "index_doc", "key": MARKETPLACE},
        {"method": "GET", "pattern": "plugins/{package}/index.json", "kind": "index_doc", "key": "plugins/{package}/index.json"},
        {"method": "GET", "pattern": "plugins/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "plugins/{package}/{version}/{filename}", "kind": "upload"},
    ],
    # The marketplace: one entry per plugin, joined by the host from each
    # package's part. `{org}`, `{repo}` and `{repo_id}` are the host's:
    # the repository id's suffix makes the marketplace name unique per
    # repository (a user registers one per name, and `a-b`/`c` and
    # `a`/`b-c` would otherwise meet).
    aggregates = [{
        "key": MARKETPLACE,
        "media_type": "application/json",
        "separator": ",",
        "prefix": "{\"name\":\"{org}-{repo}-{repo_id}\",\"owner\":{\"name\":\"{org}\"},\"metadata\":{\"description\":\"Agent plugins of {org}/{repo}, vetted by OpenSeat Registry\"},\"plugins\":[",
        "suffix": "]}",
    }],
)

def _unsafe(path):
    """Why the stored member path `path` is refused, or None. A path is
    relative and canonical (no `./`, empty or `..` segment, backslash or
    colon; a directory ends in one `/`), so the member the registry reads
    is the file a client extracts under the same name."""
    p = path
    if p.endswith("/"):
        p = p[:len(p) - 1]
    if p == "" or p.startswith("/") or "\\" in p:
        return "a path outside the plugin"
    for s in p.split("/"):
        if s == "..":
            return "a path outside the plugin"
        if s == "" or s == ".":
            return "a path not in canonical form (no `./`, `//` or `.` segment)"
        if ":" in s:
            return "a path with a colon (a drive or stream on Windows)"
    return None

def _ref(root, path):
    """The member path a plugin.json path names under the plugin root,
    resolved as a client resolves it (`./` and empty segments dropped),
    or None when it would leave the plugin."""
    if path.startswith("/") or "\\" in path:
        return None
    segs = []
    for s in path.split("/"):
        if s == "" or s == ".":
            continue
        if s == ".." or ":" in s:
            return None
        segs.append(s)
    if not segs:
        return None
    return root + "/".join(segs)

def _walk(size):
    """(members, folded, root) of the archive, or (code, message) of why
    not. `size` is the upload's size in bytes (None in `facts`, which runs
    on an archive `validate` accepted).
    `members` maps each file's path to "file"; `folded` maps its
    folded path (`name.fold`) to the path (what a case-insensitive file system
    opens); `root` is "" or the one top-level directory holding
    `.claude-plugin/plugin.json`."""
    if archive.format() != "zip":
        return ("agent-plugin.not_zip", "an agent plugin is a .zip archive")
    # One listing of every member, within the host's bounds; anything
    # short of a complete walk (past 10 000 members, a repeated path, a
    # corrupt zip) is refused.
    walk = archive.entries(limit = MAX_MEMBERS + 1)
    if walk["end"] != "complete" or len(walk["entries"]) > MAX_MEMBERS:
        return ("agent-plugin.unreadable", "the zip cannot be read whole within the host's bounds (10 000 members, 256 MiB inflated, no repeated path)")
    members = {}
    folded = {}
    inflated = 0
    for e in walk["entries"]:
        inflated += e["size"]
        why = _unsafe(e["path"])
        if why != None:
            return ("agent-plugin.unsafe_path", "the zip holds " + why + ": " + e["path"][:200])
        if e["type"] == "link" or e["type"] == "other":
            return ("agent-plugin.unsafe_path", "the zip holds a link or a special file: " + e["path"][:200])
        # macOS and Windows extract `a/B` and `A/b`, or the NFC and NFD
        # forms of one name, as one file (code review 10.1 F255, F285).
        key = name.fold(e["path"])
        if key.endswith("/"):
            key = key[:len(key) - 1]
        if key in folded:
            return ("agent-plugin.unsafe_path", "the zip holds two paths that differ only in case or Unicode form: " + e["path"][:200])
        folded[key] = e["path"]
        if e["type"] == "file":
            members[e["path"]] = "file"
    # A zip bomb, by the sizes the zip declares: past what the host reads
    # of one archive, or inflating more than Claude Code accepts (50
    # times the archive).
    if inflated > MAX_INFLATED:
        return ("agent-plugin.too_large", "the zip inflates to more than 256 MiB")
    if size != None and inflated > MAX_RATIO * size:
        return ("agent-plugin.zip_bomb", "the zip inflates to more than 50 times its size")
    # Then every file is inflated once, so a member that lies about its
    # size (or cannot be read: encrypted, another method) is refused
    # rather than handed to scanners and clients.
    if size != None:
        check = archive.entries(limit = MAX_MEMBERS + 1, verify = True)
        if check["end"] != "complete":
            return ("agent-plugin.unreadable", "a member of the zip cannot be read whole: its bytes are not the size and checksum the zip declares, or it is encrypted or compressed other than by deflate")
    if MANIFEST in members:
        return (members, folded, "")
    # The plugin root may be one directory down (Claude Code reads both).
    tops = {}
    for p in folded.values():
        tops[p.split("/")[0]] = True
    if len(tops) == 1:
        top = list(tops)[0]
        if (top + "/" + MANIFEST) in members:
            return (members, folded, top + "/")
    if "__MACOSX" in tops:
        return ("agent-plugin.missing_manifest", "the zip has no .claude-plugin/plugin.json at its top, and more than one top-level entry: it holds __MACOSX/, which macOS Finder adds; zip the plugin directory without it")
    return ("agent-plugin.missing_manifest", "the zip has no .claude-plugin/plugin.json at its top or one directory down")

def _manifest(size):
    """(plugin.json as a dict, members, folded, root), or (code, message)."""
    w = _walk(size)
    if type(w[0]) == "string":
        return w
    members, folded, root = w[0], w[1], w[2]
    text = archive.read(root + MANIFEST, max = MAX_MANIFEST + 1)
    if text == None:
        return ("agent-plugin.bad_manifest", "plugin.json is not UTF-8 text")
    if len(text) > MAX_MANIFEST:
        return ("agent-plugin.bad_manifest", "plugin.json is larger than 64 KiB")
    m = parse.json(text)
    if type(m) != "dict":
        return ("agent-plugin.bad_manifest", "plugin.json is not a JSON object")
    return (m, members, folded, root)

def _config(folded, root, path, what):
    """(the JSON object a client loads from `path`, or None when there is
    no such file; None), or (None, (code, message)) when the file cannot
    be read whole: a hook or MCP server the facts cannot see is refused,
    never left out."""
    p = _ref(root, path)
    if p == None:
        return (None, ("agent-plugin.unsafe_path", "plugin.json names a %s file outside the plugin: %s" % (what, path[:200])))
    stored = folded.get(name.fold(p))
    if stored == None:
        return (None, None)
    text = archive.read(stored)
    if text == None or len(text) > MAX_CONFIG:
        return (None, ("agent-plugin.unreadable_config", "the %s file %s cannot be read whole: at most 256 KiB of UTF-8 text, stored or deflated, not encrypted" % (what, stored[:200])))
    v = parse.json(text)
    if type(v) != "dict":
        return (None, ("agent-plugin.unreadable_config", "the %s file %s is not a JSON object" % (what, stored[:200])))
    return (v, None)

def _sources(m, folded, root, key, default, what):
    """(the objects a client loads for plugin.json's `key`: the default
    file, an inline object, the files named, each as (kind, object)),
    or (None, (code, message))."""
    out = []
    v = m.get(key)
    if type(v) == "dict":
        out.append(("inline", v))
    named = _strings(v)
    if len(named) > MAX_CONFIG_FILES:
        return (None, ("agent-plugin.unreadable_config", "plugin.json names more than %d %s files" % (MAX_CONFIG_FILES, what)))
    for p in [default] + named:
        r = _config(folded, root, p, what)
        if r[1] != None:
            return (None, r[1])
        if r[0] != None:
            out.append(("file", r[0]))
    return (out, None)

def _plugin(size):
    """(plugin.json, members, root, hook sources, server sources), or
    (code, message)."""
    r = _manifest(size)
    if type(r[0]) == "string":
        return r
    m, members, folded, root = r[0], r[1], r[2], r[3]
    hooks = _sources(m, folded, root, "hooks", "hooks/hooks.json", "hooks")
    if hooks[1] != None:
        return hooks[1]
    servers = _sources(m, folded, root, "mcpServers", ".mcp.json", "MCP server")
    if servers[1] != None:
        return servers[1]
    return (m, members, root, hooks[0], servers[0])

def validate(upload):
    if upload["size"] > MAX_ARCHIVE:
        fail("agent-plugin.too_large", "an agent plugin archive is at most 256 MiB")
    expected = "%s-%s.zip" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("agent-plugin.invalid_filename", "the file must be named " + expected)
    if semver.parse(upload["version"]) == None:
        fail("agent-plugin.invalid_version", "an agent plugin version is a semantic version")
    # The manifest, and the hook and MCP files a client loads, read whole
    # or refused.
    r = _plugin(upload["size"])
    if type(r[0]) == "string":
        fail(r[0], r[1])
    m = r[0]
    if m.get("name") != upload["package"]:
        fail("agent-plugin.name_mismatch", "plugin.json `name` must be `%s`, the uploaded plugin's name" % upload["package"])
    if "version" not in m:
        fail("agent-plugin.missing_version", "plugin.json has no `version`; the marketplace pins the version it names")
    if m["version"] != upload["version"]:
        fail("agent-plugin.version_mismatch", "plugin.json `version` must be `%s`, the uploaded version" % upload["version"])
    return artifact(
        package = upload["package"],
        version = upload["version"],
        filename = upload["filename"],
        media_type = MEDIA_TYPE,
        purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]),
    )

def _strings(v):
    """A manifest value naming paths: a string or a list of strings."""
    if type(v) == "string":
        return [v]
    if type(v) == "list":
        return [s for s in v[:MAX_LISTED] if type(s) == "string"]
    return []

def _names(source, inner, meta):
    """The names an object of hooks or MCP servers declares. An inline
    plugin.json object is the map itself. A file is wrapped in `inner`
    (`{"hooks": {...}}`) or is the map; every other top-level key but
    `meta` is listed too, so a key named like the wrapper hides nothing."""
    kind, d = source[0], source[1]
    if kind == "inline":
        return [k for k in d]
    out = []
    w = d.get(inner)
    if type(w) == "dict":
        out = [k for k in w]
    return out + [k for k in d if k != inner and k not in meta]

def _md_names(members, root, paths):
    """Command or agent names of the paths plugin.json lists: a file's
    name without `.md`, a directory's `.md` files; paths that leave the
    plugin are not the plugin's."""
    out = []
    for path in paths:
        p = _ref(root, path)
        if p == None:
            continue
        if p in members:
            n = p.split("/")[-1]
            if n.endswith(".md"):
                n = n[:len(n) - 3]
            out.append(n)
        else:
            out += _names_under(members, "", p, ".md")
    return out

def _names_under(members, root, dir, suffix):
    """Member names under `<root><dir>/` ending in `suffix`, the suffix
    cut (a command `commands/review.md` is `review`)."""
    prefix = root + dir + "/"
    out = []
    for p in members:
        if p.startswith(prefix) and p.endswith(suffix):
            out.append(p[len(prefix):len(p) - len(suffix)])
    return out

def _sorted_cut(names):
    seen = {}
    for n in names:
        seen[n] = True
    out = sorted(seen)
    return (out[:MAX_LISTED], len(out) > MAX_LISTED)

def facts(a):
    r = _plugin(None)
    if type(r[0]) == "string":
        fail(r[0], r[1])
    m, members, root = r[0], r[1], r[2]
    # Commands: the default `commands/` directory and the paths plugin.json adds.
    commands = _names_under(members, root, "commands", ".md") + _md_names(members, root, _strings(m.get("commands")))
    agents = _names_under(members, root, "agents", ".md") + _md_names(members, root, _strings(m.get("agents")))
    skills = [s[:len(s) - len("/SKILL.md")] for s in _names_under(members, root, "skills", "") if s.endswith("/SKILL.md")]
    # Hooks: events of hooks/hooks.json, of an inline object, or of the
    # files plugin.json names; MCP servers likewise (`.mcp.json`).
    hooks = []
    for d in r[3]:
        hooks += _names(d, "hooks", ["description"])
    servers = []
    for d in r[4]:
        servers += _names(d, "mcpServers", [])
    scripts = [p for p in members if p.startswith(root) and (p.endswith(".sh") or p.endswith(".py") or p.endswith(".js") or p.endswith(".ts"))]
    description = m.get("description", "")
    if type(description) != "string":
        description = ""
    extra = {"root": root, "description": description[:MAX_DESCRIPTION]}
    truncated = []
    for name, values in [("commands", commands), ("agents", agents), ("skills", skills), ("hooks", hooks), ("mcp_servers", servers), ("scripts", scripts)]:
        kept = _sorted_cut(values)
        extra[name] = kept[0]
        if kept[1]:
            truncated.append(name)
    if truncated:
        extra["truncated"] = truncated
    f = {
        "purl": a["purl"],
        "name": a["package"],
        "version": a["version"],
        "extra": extra,
    }
    licence = m.get("license")
    if type(licence) == "string" and licence != "":
        f["licence"] = licence[:200]
    return f

def _url(ctx, package, f):
    base = ctx["public_url"]
    if base.endswith("/"):
        base = base[:len(base) - 1]
    return "%s%s/plugins/%s/%s/%s" % (base, ctx["base_path"], package, f["version"], f["filename"])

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
            "commands": x.get("commands", []),
            "hooks": x.get("hooks", []),
            "mcp_servers": x.get("mcp_servers", []),
        })
        v = semver.parse(f["version"])
        if f["yanked"] or v == None:
            continue
        # The newest release; a prerelease only when there is no release.
        # Versions equal but for build metadata go by their text.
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
    docs = [doc(
        key = "plugins/%s/index.json" % package,
        media_type = "application/json",
        json = {"name": package, "versions": versions},
    )]
    if newest != None:
        entry = {
            "name": package,
            "version": newest["version"],
            "source": {"source": "archive", "url": _url(ctx, package, newest), "sha256": newest["sha256"]},
        }
        description = newest["facts"].get("extra", {}).get("description", "")
        if description:
            entry["description"] = description[:MAX_DESCRIPTION]
        docs.append(doc(key = MARKETPLACE, media_type = "application/json", json = entry, variant = "part"))
    return docs

def render_root(ctx, names):
    # The marketplace is the host's aggregate of the packages' parts.
    return []
