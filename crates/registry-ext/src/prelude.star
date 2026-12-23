# Host API v1 for repository types: the names a script can use besides the
# Starlark standard functions and `struct`. Each binds a host function
# (registry-ext `host.rs`); the script never reaches `_host` itself.

repo_type = lambda **kw: _host("repo_type", **kw)

fail = lambda code, message: _host("fail", code, message)

archive = struct(
    format = lambda: _host("archive.format"),
    list = lambda: _host("archive.list"),
    entries = lambda limit = None, until = None, inflate = None, verify = False: _host("archive.entries", limit = limit, until = until, inflate = inflate, verify = verify),
    read = lambda path, max = None, inflate = None: _host("archive.read", path, max = max, inflate = inflate),
    sha256 = lambda path: _host("archive.sha256", path),
    git_tree_hash = lambda prefix = "": _host("archive.git_tree_hash", prefix),
    text = lambda max = None: _host("archive.text", max = max),
)

parse = struct(
    toml = lambda text: _host("parse.toml", text),
    json = lambda text: _host("parse.json", text),
    dcf = lambda text: _host("parse.dcf", text),
    yaml_frontmatter = lambda text: _host("parse.yaml_frontmatter", text),
)

semver = struct(
    parse = lambda v: _host("semver.parse", v),
    compare = lambda a, b: _host("semver.compare", a, b),
)

pep440 = struct(
    normalise = lambda v: _host("pep440.normalise", v),
    compare = lambda a, b: _host("pep440.compare", a, b),
)

sha256 = lambda text: _host("sha256", text)

name = struct(
    normalise = lambda raw: _host("name.normalise", raw),
    fold = lambda text: _host("name.fold", text),
)

def artifact(package, version, filename, media_type, purl, sidecars = None):
    return {
        "package": package,
        "version": version,
        "filename": filename,
        "media_type": media_type,
        "purl": purl,
        "sidecars": sidecars,
    }

def doc(key, media_type, json = None, text = None, variant = "default"):
    return {
        "key": key,
        "variant": variant,
        "media_type": media_type,
        "json": json,
        "text": text,
    }
