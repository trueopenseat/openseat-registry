# datapack: a third-party repository type, written from the authoring
# guide (conformance/extension-kit/AUTHORING.md) as an author outside the
# project would write it, and proven with `openseat-registry ext check`.
#
# A datapack is a .tar.gz holding `datapack.toml` (name, version, licence,
# optional description) and its data files. The index lists each pack's
# versions with their licence; the root lists the packs.

MEDIA_TYPE = "application/vnd.example.datapack+gzip"
FIELDS = ["name", "version", "licence", "description"]
MAX_MEMBERS = 5000

repo_type(
    name = "datapack",
    api = 1,
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": 64, "extra": "-", "code": "datapack.invalid_name"},
    routes = [
        {"method": "GET", "pattern": "datapacks/index.json", "kind": "index_doc", "key": "datapacks/index.json"},
        {"method": "GET", "pattern": "datapacks/{package}/index.json", "kind": "index_doc", "key": "datapacks/{package}/index.json"},
        {"method": "GET", "pattern": "files/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
    ],
)

def _meta():
    """datapack.toml as a dict, or (code, message) of why not. Archive
    content is hostile: nothing read from it sizes a loop."""
    if archive.format() != "tar.gz":
        return ("datapack.not_tar_gz", "a datapack is a .tar.gz")
    text = archive.read("datapack.toml", max = 16384)
    if text == None:
        return ("datapack.missing_meta", "the archive has no datapack.toml")
    m = parse.toml(text)
    if m == None:
        return ("datapack.bad_meta", "datapack.toml is not TOML")
    for k in m:
        if k not in FIELDS:
            return ("datapack.bad_meta", "datapack.toml has no field `%s`" % k)
    for k in ["name", "version", "licence"]:
        if type(m.get(k)) != "string" or m[k] == "":
            return ("datapack.bad_meta", "`%s` must be a non-empty string" % k)
    if type(m.get("description", "")) != "string":
        return ("datapack.bad_meta", "`description` must be a string")
    return m

def validate(upload):
    if semver.parse(upload["version"]) == None:
        fail("datapack.invalid_version", "a datapack version is a semantic version")
    expected = "%s-%s.tar.gz" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("datapack.invalid_filename", "the file must be named " + expected)
    m = _meta()
    if type(m) == "tuple":
        fail(m[0], m[1])
    if name.normalise(m["name"]) != upload["package"] or m["version"] != upload["version"]:
        fail("datapack.meta_mismatch", "datapack.toml names another pack or version than the upload")
    return artifact(
        package = upload["package"],
        version = upload["version"],
        filename = upload["filename"],
        media_type = MEDIA_TYPE,
        purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]),
    )

def facts(a):
    m = _meta()
    walk = archive.entries(limit = MAX_MEMBERS)
    files = [e for e in walk["entries"] if e["type"] == "file" and e["path"] != "datapack.toml"]
    return {
        "purl": a["purl"],
        "name": a["package"],
        "version": a["version"],
        "licence": m["licence"],
        "extra": {
            "description": m.get("description", ""),
            "data_files": len(files),
            "complete_listing": walk["end"] == "complete",
            "meta_sha256": archive.sha256("datapack.toml"),
        },
    }

def render_package(ctx, package, files):
    versions = []
    for f in files:
        versions.append({
            "version": f["version"],
            "url": "%s/files/%s/%s/%s" % (ctx["base_path"], package, f["version"], f["filename"]),
            "sha256": f["sha256"],
            "size": f["size"],
            "yanked": f["yanked"],
            "licence": f["facts"].get("licence"),
        })
    return [doc(
        key = "datapacks/%s/index.json" % package,
        media_type = "application/json",
        json = {"name": package, "versions": versions},
    )]

def render_root(ctx, names):
    return [doc(
        key = "datapacks/index.json",
        media_type = "application/json",
        json = {"datapacks": [{"name": n, "index": "%s/datapacks/%s/index.json" % (ctx["base_path"], n)} for n in names]},
    )]
