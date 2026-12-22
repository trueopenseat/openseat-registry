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
# cut at MAX_LISTED.

MEDIA_TYPE = "application/vnd.openseat.agent.plugin"
MARKETPLACE = ".claude-plugin/marketplace.json"
MANIFEST = ".claude-plugin/plugin.json"
# Claude Code's largest archive download (Host a marketplace, download limits).
MAX_ARCHIVE = 268435456
MAX_MANIFEST = 65536
MAX_CONFIG = 262144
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
    # package's part. `{org}` and `{repo}` are the host's: the marketplace
    # name is unique per repository (a user registers one per name).
    aggregates = [{
        "key": MARKETPLACE,
        "media_type": "application/json",
        "separator": ",",
        "prefix": "{\"name\":\"{org}-{repo}\",\"owner\":{\"name\":\"{org}\"},\"metadata\":{\"description\":\"Agent plugins of {org}/{repo}, vetted by OpenSeat Registry\"},\"plugins\":[",
        "suffix": "]}",
    }],
)

def _plain(path):
    """The member path without leading `./`, or None when it could leave
    the plugin: absolute, a backslash, or a `..` segment."""
    p = path
    for _ in range(8):
        if p.startswith("./"):
            p = p[2:]
    if p.startswith("/") or "\\" in p or ":" in p.split("/")[0]:
        return None
    for s in p.split("/"):
        if s == "..":
            return None
    return p

def _walk(size):
    """(members, root) of the archive, or (code, message) of why not.
    `size` is the upload's size in bytes (None in `facts`, which runs on
    an archive `validate` accepted).
    `members` maps each plain path to its type; `root` is "" or the one
    top-level directory holding `.claude-plugin/plugin.json`."""
    if archive.format() != "zip":
        return ("agent-plugin.not_zip", "an agent plugin is a .zip archive")
    # One walk of every member, within the host's bounds; anything short
    # of a complete walk (past 10 000 members or 256 MiB inflated, a
    # repeated path, a corrupt zip) is refused.
    walk = archive.entries(limit = MAX_MEMBERS)
    if walk["end"] != "complete":
        return ("agent-plugin.unreadable", "the zip cannot be read whole within the host's bounds (10 000 members, 256 MiB inflated, no repeated path)")
    members = {}
    inflated = 0
    for e in walk["entries"]:
        inflated += e["size"]
        p = _plain(e["path"])
        if p == None:
            return ("agent-plugin.unsafe_path", "the zip holds a path outside the plugin: " + e["path"][:200])
        if e["type"] == "link" or e["type"] == "other":
            return ("agent-plugin.unsafe_path", "the zip holds a link or a special file: " + e["path"][:200])
        if e["type"] == "file":
            members[p] = "file"
    # A zip bomb, by the sizes the zip declares: past what the host reads
    # of one archive, or inflating more than Claude Code accepts (50
    # times the archive).
    if inflated > MAX_INFLATED:
        return ("agent-plugin.too_large", "the zip inflates to more than 256 MiB")
    if size != None and inflated > MAX_RATIO * size:
        return ("agent-plugin.zip_bomb", "the zip inflates to more than 50 times its size")
    if MANIFEST in members:
        return (members, "")
    # The plugin root may be one directory down (Claude Code reads both).
    tops = {}
    for p in members:
        tops[p.split("/")[0]] = True
    if len(tops) == 1:
        top = list(tops)[0]
        if (top + "/" + MANIFEST) in members:
            return (members, top + "/")
    return ("agent-plugin.missing_manifest", "the zip has no .claude-plugin/plugin.json at its top or one directory down")

def _manifest(size):
    """(plugin.json as a dict, members, root), or (code, message)."""
    w = _walk(size)
    if type(w[0]) == "string":
        return w
    members, root = w[0], w[1]
    text = archive.read(root + MANIFEST, max = MAX_MANIFEST + 1)
    if text == None:
        return ("agent-plugin.bad_manifest", "plugin.json is not UTF-8 text")
    if len(text) > MAX_MANIFEST:
        return ("agent-plugin.bad_manifest", "plugin.json is larger than 64 KiB")
    m = parse.json(text)
    if type(m) != "dict":
        return ("agent-plugin.bad_manifest", "plugin.json is not a JSON object")
    return (m, members, root)

def validate(upload):
    if upload["size"] > MAX_ARCHIVE:
        fail("agent-plugin.too_large", "an agent plugin archive is at most 256 MiB")
    expected = "%s-%s.zip" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("agent-plugin.invalid_filename", "the file must be named " + expected)
    if semver.parse(upload["version"]) == None:
        fail("agent-plugin.invalid_version", "an agent plugin version is a semantic version")
    r = _manifest(upload["size"])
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

def _rel(root, path):
    p = _plain(path)
    if p == None:
        return None
    return root + p

def _json_file(root, path):
    """A JSON object read from `path` under the plugin root, or None."""
    p = _rel(root, path)
    if p == None:
        return None
    text = archive.read(p, max = MAX_CONFIG)
    if text == None or len(text) >= MAX_CONFIG:
        return None
    v = parse.json(text)
    if type(v) != "dict":
        return None
    return v

def _keys(d, inner):
    """The keys of `d[inner]` when it is an object, else of `d`."""
    if type(d) != "dict":
        return []
    if type(d.get(inner)) == "dict":
        d = d[inner]
    return [k for k in d]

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
    r = _manifest(None)
    if type(r[0]) == "string":
        fail(r[0], r[1])
    m, members, root = r[0], r[1], r[2]
    # Commands: the default `commands/` directory and the paths plugin.json adds.
    commands = _names_under(members, root, "commands", ".md") + _strings(m.get("commands"))
    agents = _names_under(members, root, "agents", ".md") + _strings(m.get("agents"))
    skills = [s[:len(s) - len("/SKILL.md")] for s in _names_under(members, root, "skills", "") if s.endswith("/SKILL.md")]
    # Hooks: events of hooks/hooks.json, of an inline object, or of the
    # files plugin.json names.
    hooks = []
    hook_sources = []
    if (root + "hooks/hooks.json") in members:
        hook_sources.append(_json_file(root, "hooks/hooks.json"))
    h = m.get("hooks")
    if type(h) == "dict":
        hook_sources.append(h)
    for p in _strings(h)[:16]:
        hook_sources.append(_json_file(root, p))
    for d in hook_sources:
        hooks += _keys(d, "hooks")
    # MCP servers: `.mcp.json`, an inline object, or the files named.
    servers = []
    server_sources = []
    if (root + ".mcp.json") in members:
        server_sources.append(_json_file(root, ".mcp.json"))
    s = m.get("mcpServers")
    if type(s) == "dict":
        server_sources.append(s)
    for p in _strings(s)[:16]:
        server_sources.append(_json_file(root, p))
    for d in server_sources:
        servers += _keys(d, "mcpServers")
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
        if f["yanked"] or semver.parse(f["version"]) == None:
            continue
        if newest == None or semver.compare(f["version"], newest["version"]) > 0:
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
