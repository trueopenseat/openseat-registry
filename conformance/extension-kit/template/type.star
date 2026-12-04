# The __TYPE__ repository type: written by `openseat-registry ext new`.
# A package is a .tar.gz holding META.toml with its `name` and `version`.
# Change it to your format, then follow AUTHORING.md: add cases to
# cases.json, run `openseat-registry ext golden .`, review golden/, and
# run `openseat-registry ext check .`.

MEDIA_TYPE = "application/vnd.example.__TYPE__+gzip"

repo_type(
    name = "__TYPE__",
    api = 1,
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": 100, "extra": "._-", "code": "__TYPE__.invalid_name"},
    routes = [
        {"method": "GET", "pattern": "index/", "kind": "index_doc", "key": "index/"},
        {"method": "GET", "pattern": "index/{package}/", "kind": "index_doc", "key": "index/{package}/"},
        {"method": "GET", "pattern": "files/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
    ],
)

def _meta():
    """META.toml as a dict, or (code, message) of why not."""
    if archive.format() != "tar.gz":
        return ("__TYPE__.not_tar_gz", "the package must be a .tar.gz")
    text = archive.read("META.toml", max = 65536)
    if text == None:
        return ("__TYPE__.missing_meta", "the archive has no META.toml")
    m = parse.toml(text)
    if m == None or type(m.get("name")) != "string" or type(m.get("version")) != "string":
        return ("__TYPE__.bad_meta", "META.toml needs a string name and version")
    return m

def validate(upload):
    expected = "%s-%s.tar.gz" % (upload["package"], upload["version"])
    if upload["filename"] != expected:
        fail("__TYPE__.invalid_filename", "the file must be named " + expected)
    m = _meta()
    if type(m) == "tuple":
        fail(m[0], m[1])
    if name.normalise(m["name"]) != upload["package"] or m["version"] != upload["version"]:
        fail("__TYPE__.meta_mismatch", "META.toml names another package or version than the upload")
    return artifact(
        package = upload["package"],
        version = upload["version"],
        filename = upload["filename"],
        media_type = MEDIA_TYPE,
        purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]),
    )

def facts(a):
    return {"purl": a["purl"], "name": a["package"], "version": a["version"]}

def render_package(ctx, package, files):
    return [doc(
        key = "index/%s/" % package,
        media_type = "application/json",
        json = {
            "name": package,
            "files": [{
                "version": f["version"],
                "url": "%s/files/%s/%s/%s" % (ctx["base_path"], package, f["version"], f["filename"]),
                "sha256": f["sha256"],
                "yanked": f["yanked"],
            } for f in files],
        },
    )]

def render_root(ctx, names):
    return [doc(key = "index/", media_type = "application/json", json = {"packages": names})]
