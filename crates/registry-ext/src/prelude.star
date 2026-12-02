# Host API v1 for repository types: the names a script can use besides the
# Starlark standard functions and `struct`. Each binds a host function
# (registry-ext `host.rs`); the script never reaches `_host` itself.

repo_type = lambda **kw: _host("repo_type", **kw)

fail = lambda code, message: _host("fail", code, message)

archive = struct(
    list = lambda: _host("archive.list"),
    read = lambda path: _host("archive.read", path),
)

parse = struct(
    toml = lambda text: _host("parse.toml", text),
    json = lambda text: _host("parse.json", text),
)

name = struct(
    normalise = lambda raw: _host("name.normalise", raw),
)

def artifact(package, version, filename, media_type, purl):
    return {
        "package": package,
        "version": version,
        "filename": filename,
        "media_type": media_type,
        "purl": purl,
    }

def doc(key, media_type, json = None, text = None, variant = "default"):
    return {
        "key": key,
        "variant": variant,
        "media_type": media_type,
        "json": json,
        "text": text,
    }
