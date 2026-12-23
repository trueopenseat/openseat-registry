# example-agent: a test fixture format of the `agent-plugin` family (E10
# story 10.3, R7). It proves the mechanism by which a further
# coding-agent plugin format is added without a Registry release: a
# Starlark repository type declaring `family = "agent-plugin"`, loaded
# from `[extensions.repo_types.example-agent]` or
# `PUT /api/v1/repo-types/example-agent`, serving the `agent-plugin`
# repositories whose `config.format` names it. It is not a real agent's
# format and is never bundled (PRD: Claude Code first).
#
# A plugin is a zip holding `.example-agent/agent.json`
# (`{"name", "version", "description"?}`); the catalog is `catalog.json`,
# one entry per plugin, pinned by sha256.

MEDIA_TYPE = "application/vnd.openseat.example-agent.plugin"
CATALOG = "catalog.json"
MANIFEST = ".example-agent/agent.json"
MAX_ARCHIVE = 67108864
MAX_MANIFEST = 16384
MAX_DESCRIPTION = 256

repo_type(
    name = "example-agent",
    api = 1,
    family = "agent-plugin",
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": 64, "extra": "-", "code": "example-agent.invalid_name"},
    routes = [
        {"method": "GET", "pattern": CATALOG, "kind": "index_doc", "key": CATALOG},
        {"method": "GET", "pattern": "agents/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "agents/{package}/{version}/{filename}", "kind": "upload"},
    ],
    aggregates = [{
        "key": CATALOG,
        "media_type": "application/json",
        "separator": ",",
        "prefix": "{\"catalog\":\"{org}/{repo}\",\"agents\":[",
        "suffix": "]}",
        "max_bytes": 1048576,
    }],
)

def validate(upload):
    if upload["size"] > MAX_ARCHIVE:
        fail("example-agent.too_large", "an example-agent plugin is at most 64 MiB")
    expected = "%s-%s.zip" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("example-agent.invalid_filename", "the file must be named " + expected)
    if semver.parse(upload["version"]) == None:
        fail("example-agent.invalid_version", "a version is a semantic version")
    m = _manifest()
    if m.get("name") != upload["package"]:
        fail("example-agent.name_mismatch", "agent.json `name` must be `%s`" % upload["package"])
    if m.get("version") != upload["version"]:
        fail("example-agent.version_mismatch", "agent.json `version` must be `%s`" % upload["version"])
    return artifact(
        package = upload["package"],
        version = upload["version"],
        filename = upload["filename"],
        media_type = MEDIA_TYPE,
        purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]),
    )

def _manifest():
    if archive.format() != "zip":
        fail("example-agent.not_zip", "an example-agent plugin is a .zip archive")
    text = archive.read(MANIFEST, max = MAX_MANIFEST + 1)
    if text == None:
        fail("example-agent.missing_manifest", "the zip has no " + MANIFEST)
    if len(text) > MAX_MANIFEST:
        fail("example-agent.bad_manifest", "agent.json is larger than 16 KiB")
    m = parse.json(text)
    if type(m) != "dict":
        fail("example-agent.bad_manifest", "agent.json is not a JSON object")
    return m

def facts(a):
    m = _manifest()
    description = m.get("description", "")
    if type(description) != "string":
        description = ""
    return {
        "purl": a["purl"],
        "name": a["package"],
        "version": a["version"],
        "extra": {"description": description[:MAX_DESCRIPTION]},
    }

def render_package(ctx, package, files):
    newest = None
    for f in files:
        if f["yanked"] or semver.parse(f["version"]) == None:
            continue
        if newest == None or semver.compare(f["version"], newest["version"]) > 0:
            newest = f
    if newest == None:
        return []
    base = ctx["public_url"]
    if base.endswith("/"):
        base = base[:len(base) - 1]
    entry = {
        "name": package,
        "version": newest["version"],
        "archive": "%s%s/agents/%s/%s/%s" % (base, ctx["base_path"], package, newest["version"], newest["filename"]),
        "sha256": newest["sha256"],
        "description": newest["facts"].get("extra", {}).get("description", ""),
    }
    return [doc(key = CATALOG, media_type = "application/json", json = entry, variant = "part")]

def render_root(ctx, names):
    # The catalog is the host's aggregate of the packages' parts.
    return []
