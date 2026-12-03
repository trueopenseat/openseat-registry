# The stub repository type in Starlark (spike 4.1): the twin of the native
# stub in registry-testkit (api-v1 `x-non-api-routes.stub_type_routes`),
# under another name. It parses STUB.toml through host functions and never
# executes anything (INV-2).

MEDIA_TYPE = "application/vnd.openseat.stub.archive"

repo_type(
    name = "stubstar",
    api = 1,
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": 100, "extra": "._-", "code": "stub.invalid_name"},
    routes = [
        {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"},
        {"method": "GET", "pattern": "simple/{package}/", "kind": "index_doc", "key": "simple/{package}/"},
        {"method": "GET", "pattern": "files/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
    ],
)

_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_MAX_ENTRIES = 1000
_MAX_UNPACKED = 16 * 1024 * 1024
_MAX_MANIFEST = 64 * 1024
_FIELDS = ["name", "version", "verdict", "scan_delay_ms"]
_VERDICTS = ["clean", "findings", "malicious"]

def _is_version(s):
    if s == "" or len(s) > 64 or s[0] not in _ALNUM:
        return False
    for c in s.elems():
        if c not in _ALNUM and c not in "._+-":
            return False
    return True

def _manifest():
    """STUB.toml as a dict, or (code, message) of why not. Reads no
    further than the native stub does: up to STUB.toml, at most 1000
    members and 16 MiB unpacked, and the first 64 KiB of STUB.toml."""
    if archive.format() != "tar.gz":
        return ("stub.not_an_archive", "the archive cannot be read")
    r = archive.entries(limit = _MAX_ENTRIES + 1, until = "STUB.toml", inflate = _MAX_UNPACKED)
    entries = r["entries"]
    if r["end"] == "limit" or (r["end"] == "until" and len(entries) > _MAX_ENTRIES):
        return ("stub.too_many_entries", "the archive has too many entries")
    if r["end"] == "error":
        if len(entries) >= _MAX_ENTRIES:
            return ("stub.too_many_entries", "the archive has too many entries")
        return ("stub.not_an_archive", "the archive cannot be read")
    if r["end"] == "complete":
        return ("stub.missing_manifest", "the archive has no STUB.toml")
    if entries[-1]["type"] != "file":
        return ("stub.bad_manifest", "STUB.toml is not a regular file")
    text = archive.read("STUB.toml", max = _MAX_MANIFEST, inflate = _MAX_UNPACKED)
    if text == None:
        return ("stub.bad_manifest", "STUB.toml is not text")
    m = parse.toml(text)
    if m == None:
        return ("stub.bad_manifest", "STUB.toml is not TOML")
    for k in m:
        if k not in _FIELDS:
            return ("stub.bad_manifest", "unknown field `%s`" % k)
    if type(m.get("name")) != "string" or type(m.get("version")) != "string":
        return ("stub.bad_manifest", "name and version must be strings")
    if "verdict" in m and type(m["verdict"]) != "string":
        return ("stub.bad_manifest", "verdict must be a string")
    if "scan_delay_ms" in m and (type(m["scan_delay_ms"]) != "int" or m["scan_delay_ms"] < 0):
        return ("stub.bad_manifest", "scan_delay_ms must be a whole number")
    return m

def validate(upload):
    if not _is_version(upload["version"]):
        fail("stub.invalid_version", "the version is not valid")
    expected = "%s-%s.tar.gz" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("stub.invalid_filename", "the file must be named " + expected)
    m = _manifest()
    if type(m) == "tuple":
        fail(m[0], m[1])
    n = name.normalise(m["name"])
    if n == None:
        fail("stub.invalid_name", "`%s` is not a package name" % m["name"])
    if n != upload["package"] or m["version"] != upload["version"]:
        fail("stub.manifest_mismatch", "STUB.toml names another package or version than the upload path")
    if m.get("verdict", "clean") not in _VERDICTS:
        fail("stub.bad_manifest", "verdict must be clean, findings or malicious")
    return artifact(
        package = upload["package"],
        version = upload["version"],
        filename = upload["filename"],
        media_type = MEDIA_TYPE,
        purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]),
    )

def facts(a):
    m = _manifest()
    if type(m) == "tuple":
        m = {}
    return {
        "purl": a["purl"],
        "name": a["package"],
        "version": a["version"],
        "extra": {
            "verdict": m.get("verdict", "clean"),
            "scan_delay_ms": m.get("scan_delay_ms", 0),
        },
    }

def render_package(ctx, package, files):
    out = []
    for f in files:
        out.append({
            "version": f["version"],
            "filename": f["filename"],
            "sha256": f["sha256"],
            "url": "%s/files/%s/%s/%s" % (ctx["base_path"], package, f["version"], f["filename"]),
            "yanked": f["yanked"],
        })
    return [doc(
        key = "simple/%s/" % package,
        media_type = "application/json",
        json = {"name": package, "files": out},
    )]

def render_root(ctx, names):
    return [doc(key = "simple/", media_type = "application/json", json = {"packages": names})]
