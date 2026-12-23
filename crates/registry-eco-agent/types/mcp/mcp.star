# mcp: MCP server metadata (E10 story 10.2). A server version is its
# `server.json` (the MCP Registry's schema, 2025-10-17 or 2025-12-11),
# uploaded to `servers/<namespace>/<name>/<version>/server.json`, and
# served to MCP-Registry clients from the host's `/v0.1/servers` API
# (json_api `mcp_servers`) over the corpus this type renders: one
# ServerResponse per published version.
#
# Metadata only: nothing here, or in the host, fetches a package, remote,
# icon or site a server.json names; vetting those packages is the job of
# their own repositories.
#
# Bundled with the registry and loaded at start; an operator replaces it
# without a release by loading a script of the same name from config or
# the admin API.

MEDIA_TYPE = "application/vnd.openseat.mcp.server+json"
CORPUS = "-/mcp/v0.1/servers/corpus"
OFFICIAL = "io.modelcontextprotocol.registry/official"
SCHEMAS = [
    "https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json",
    "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
]
MAX_JSON = 32768
# The most values and the deepest nesting one server.json may hold (its
# facts and every render that lists it stay within the host's limits).
MAX_VALUES = 1000
MAX_DEPTH = 12
# Code review 10.2 F295: the most one server's corpus part holds, below the
# host's render_package limits (200 000 values, 16 MiB of text): its
# newest versions, the latest always among them, while their values and
# bytes stay within these; older versions leave the API (their blobs and
# decisions stay). A line's `_meta` counts LINE_VALUES values and at most
# LINE_BYTES bytes (a 1024-character status message included).
BUDGET_VALUES = 150000
BUDGET_BYTES = 12 * 1024 * 1024
LINE_VALUES = 10
LINE_BYTES = 4608
VERSION_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.+_~-"
HEX = "0123456789abcdef"

# The closed shape of a server.json (the official OpenAPI's ServerJSON):
# a kind maps each key to "s" (string), "b" (bool), "any" (any JSON),
# "object" (an object of any JSON), a kind name, ["<kind>"] (a list of
# it) or {"map": kind}.
_INPUT = {"choices": ["s"], "default": "s", "description": "s", "format": "s", "isRequired": "b", "isSecret": "b", "placeholder": "s", "value": "s"}
SHAPES = {
    "server": {"$schema": "s", "name": "s", "description": "s", "title": "s", "version": "s", "websiteUrl": "s", "repository": "repository", "icons": ["icon"], "packages": ["package"], "remotes": ["transport"], "_meta": "meta"},
    "repository": {"url": "s", "source": "s", "id": "s", "subfolder": "s"},
    "icon": {"src": "s", "mimeType": "s", "sizes": ["s"], "theme": "s"},
    "package": {"registryType": "s", "registryBaseUrl": "s", "identifier": "s", "version": "s", "fileSha256": "s", "runtimeHint": "s", "transport": "transport", "runtimeArguments": ["argument"], "packageArguments": ["argument"], "environmentVariables": ["kv"]},
    "transport": {"type": "s", "url": "s", "headers": ["kv"], "variables": {"map": "input"}},
    "argument": dict(_INPUT, type = "s", name = "s", valueHint = "s", isRepeated = "b", variables = {"map": "input"}),
    "kv": dict(_INPUT, name = "s", variables = {"map": "input"}),
    "input": _INPUT,
    # The official schema's publisher-provided metadata is an object
    # (code review 10.2: a scalar there breaks every page that lists it).
    "meta": {"io.modelcontextprotocol.registry/publisher-provided": "object"},
}
# The type code of each top-level field.
CODES = {"$schema": "mcp.unsupported_schema", "websiteUrl": "mcp.invalid_website_url", "_meta": "mcp.invalid_meta"}

repo_type(
    name = "mcp",
    api = 1,
    media_types = [MEDIA_TYPE],
    purl_type = "generic",
    # MCP names are `<reverse-DNS namespace>/<name>`, case kept.
    names = {"lowercase": False, "max_len": 200, "extra": "._-", "namespace": ".-", "code": "mcp.invalid_name"},
    routes = [
        {"method": "PUT", "pattern": "servers/{ns}/{name}/{version}/server.json", "kind": "upload", "filename": "server.json", "package": "{ns}/{name}"},
        {"method": "GET", "pattern": "servers/{ns}/{name}/{version}/server.json", "kind": "blob", "filename": "server.json", "package": "{ns}/{name}"},
        {"method": "GET", "pattern": "v0.1/servers", "kind": "json_api", "name": "mcp_servers"},
        # Clients send the name URL-encoded in one segment, either case.
        {"method": "GET", "pattern": "v0.1/servers/{ns}%2F{name}/versions", "kind": "json_api", "name": "mcp_servers", "package": "{ns}/{name}"},
        {"method": "GET", "pattern": "v0.1/servers/{ns}%2f{name}/versions", "kind": "json_api", "name": "mcp_servers", "package": "{ns}/{name}"},
        {"method": "GET", "pattern": "v0.1/servers/{ns}%2F{name}/versions/{version}", "kind": "json_api", "name": "mcp_servers", "package": "{ns}/{name}"},
        {"method": "GET", "pattern": "v0.1/servers/{ns}%2f{name}/versions/{version}", "kind": "json_api", "name": "mcp_servers", "package": "{ns}/{name}"},
        # A name without a namespace is no server: the host answers it as
        # the official registry does, a 404 problem (code review 10.2).
        {"method": "GET", "pattern": "v0.1/servers/{name}/versions", "kind": "json_api", "name": "mcp_servers", "package": "{name}"},
        {"method": "GET", "pattern": "v0.1/servers/{name}/versions/{version}", "kind": "json_api", "name": "mcp_servers", "package": "{name}"},
    ],
    # Story 10.3 (F283): the corpus stays within 64 MiB, the largest the
    # host's corpus cache keeps whole; a new server that would pass it is
    # refused.
    aggregates = [{"key": CORPUS, "media_type": "application/x-ndjson", "separator": "\n", "max_bytes": 67108864}],
)

def _code(field):
    return CODES.get(field, "mcp.invalid_" + field.lower())

def _shape(s):
    """((code, message) of the first value outside the closed shape, or
    None; the number of values walked). A walk with an explicit stack
    (Starlark has no recursion): at most MAX_VALUES values, nested at most
    MAX_DEPTH, or the upload is refused (its facts and renders then stay
    within the host's limits)."""
    stack = [("", "server", s, 0)]
    for n in range(MAX_VALUES):
        if not stack:
            return (None, n)
        path, kind, v, depth = stack.pop()
        code = _code(path.split(".")[0].split("[")[0]) if path else "mcp.bad_json"
        if depth > MAX_DEPTH:
            return (("mcp.too_large", "server.json nests deeper than %d at `%s`" % (MAX_DEPTH, path[:200])), n)
        children = []
        if kind == "s" or kind == "b":
            if type(v) != ("string" if kind == "s" else "bool"):
                return ((code, "`%s` must be a %s" % (path[:200], "string" if kind == "s" else "boolean")), n)
        elif kind == "any" or kind == "object":
            # Publisher-provided metadata: any JSON, walked for its size.
            if kind == "object" and type(v) != "dict":
                return ((code, "`%s` must be an object" % path[:200]), n)
            if type(v) == "dict":
                children = [("%s.%s" % (path, k[:64]), "any", v[k]) for k in v]
            elif type(v) == "list":
                children = [("%s[%d]" % (path, i), "any", v[i]) for i in range(len(v))]
        elif type(kind) == "list":
            if type(v) != "list":
                return ((code, "`%s` must be a list" % path[:200]), n)
            children = [("%s[%d]" % (path, i), kind[0], v[i]) for i in range(len(v))]
        elif type(kind) == "dict":
            if type(v) != "dict":
                return ((code, "`%s` must be an object" % path[:200]), n)
            children = [("%s.%s" % (path, k[:64]), kind["map"], v[k]) for k in v]
        else:
            if type(v) != "dict":
                return ((code, "`%s` must be an object" % (path[:200] or "server.json")), n)
            keys = SHAPES[kind]
            for k in v:
                p = k if path == "" else path + "." + k
                if k not in keys:
                    return ((code if path else "mcp.unknown_field", "server.json has a field the MCP Registry schema does not define: `%s`" % p[:200]), n)
                children.append((p, keys[k], v[k]))
        if len(stack) + len(children) > MAX_VALUES:
            break
        stack += [(c[0], c[1], c[2], depth + 1) for c in children]
    if not stack:
        return (None, MAX_VALUES)
    return (("mcp.too_large", "server.json holds more than %d values" % MAX_VALUES), MAX_VALUES)

def _url(v, https_only = False):
    if type(v) != "string" or len(v) > 2048 or " " in v:
        return False
    if v.startswith("https://") and len(v) > 8:
        return True
    return not https_only and v.startswith("http://") and len(v) > 7

def _version_ok(v):
    if v == "" or v == "latest" or len(v) > 255:
        return False
    for c in v.elems():
        if c not in VERSION_CHARS:
            return False
    for seg in v.split("."):
        if seg == "x" or seg == "X":
            return False
    return True

def _transport(path, t, remote):
    kinds = ["streamable-http", "sse"] if remote else ["stdio", "streamable-http", "sse"]
    if t.get("type") not in kinds:
        return "`%s.type` must be one of %s" % (path, ", ".join(kinds))
    if t["type"] != "stdio" and not (type(t.get("url")) == "string" and t["url"] != ""):
        return "`%s.url` is required for a %s transport" % (path, t["type"])
    if remote and not _url(t["url"]):
        return "`%s.url` must be an http(s) URL" % path
    for i, h in enumerate(t.get("headers", [])):
        if h.get("name", "") == "":
            return "`%s.headers[%d].name` is required" % (path, i)
    return None

def _inputs(path, args):
    for i, a in enumerate(args):
        if a.get("type") not in ["positional", "named"]:
            return "`%s[%d].type` must be positional or named" % (path, i)
        if a["type"] == "named" and a.get("name", "") == "":
            return "`%s[%d].name` is required for a named argument" % (path, i)
        if a["type"] == "positional" and "value" not in a and "valueHint" not in a:
            return "`%s[%d]` needs `value` or `valueHint`" % (path, i)
    return None

def _check(s, upload):
    """(code, message) of the first field refused, or None."""
    bad = _shape(s)[0]
    if bad != None:
        return bad
    if s.get("$schema") not in SCHEMAS:
        return ("mcp.unsupported_schema", "`$schema` must name a server.json schema this registry reads: " + ", ".join(SCHEMAS))
    for req in ["name", "description", "version"]:
        if req not in s:
            return (_code(req), "server.json has no `%s`" % req)
    if s["name"] != upload["package"]:
        return ("mcp.name_mismatch", "`name` must be `%s`, the uploaded server's name" % upload["package"])
    for f in ["description", "title"]:
        if f in s and (s[f] == "" or len(s[f]) > 100):
            return (_code(f), "`%s` is 1 to 100 characters" % f)
    if not _version_ok(s["version"]):
        return ("mcp.invalid_version", "`version` is one version (not `latest`, a range or a wildcard): at most 255 letters, digits and `.+_~-`")
    if s["version"] != upload["version"]:
        return ("mcp.version_mismatch", "`version` must be `%s`, the uploaded version" % upload["version"])
    if "websiteUrl" in s and not _url(s["websiteUrl"]):
        return ("mcp.invalid_website_url", "`websiteUrl` must be an http(s) URL")
    r = s.get("repository")
    if r != None and not (_url(r.get("url")) and r.get("source", "") != ""):
        return ("mcp.invalid_repository", "`repository` needs an http(s) `url` and a `source`")
    for i, icon in enumerate(s.get("icons", [])):
        if not _url(icon.get("src"), True) or len(icon["src"]) > 255:
            return ("mcp.invalid_icons", "`icons[%d].src` must be an https URL of at most 255 characters" % i)
        if icon.get("mimeType", "image/png") not in ["image/png", "image/jpeg", "image/jpg", "image/svg+xml", "image/webp"]:
            return ("mcp.invalid_icons", "`icons[%d].mimeType` is not an image type the schema allows" % i)
        if icon.get("theme", "light") not in ["light", "dark"]:
            return ("mcp.invalid_icons", "`icons[%d].theme` is light or dark" % i)
    for i, p in enumerate(s.get("packages", [])):
        path = "packages[%d]" % i
        for req in ["registryType", "identifier"]:
            if p.get(req, "") == "":
                return ("mcp.invalid_packages", "`%s.%s` is required" % (path, req))
        if "transport" not in p:
            return ("mcp.invalid_packages", "`%s.transport` is required" % path)
        why = _transport(path + ".transport", p["transport"], False)
        if why == None and "version" in p and not _version_ok(p["version"]):
            why = "`%s.version` is one version, not `latest` or a range" % path
        if why == None and "registryBaseUrl" in p and not _url(p["registryBaseUrl"]):
            why = "`%s.registryBaseUrl` must be an http(s) URL" % path
        if why == None and "fileSha256" in p and (len(p["fileSha256"]) != 64 or [c for c in p["fileSha256"].elems() if c not in HEX]):
            why = "`%s.fileSha256` is 64 lowercase hex digits" % path
        for key in ["runtimeArguments", "packageArguments"]:
            if why == None:
                why = _inputs(path + "." + key, p.get(key, []))
        for j, e in enumerate(p.get("environmentVariables", [])):
            if why == None and e.get("name", "") == "":
                why = "`%s.environmentVariables[%d].name` is required" % (path, j)
        if why != None:
            return ("mcp.invalid_packages", why)
    for i, t in enumerate(s.get("remotes", [])):
        why = _transport("remotes[%d]" % i, t, True)
        if why != None:
            return ("mcp.invalid_remotes", why)
    return None

def _server(size):
    """(server, None) or (code, message). `size` is the upload's size in
    bytes (None in `facts`, which reads an upload `validate` accepted)."""
    if archive.format() != None:
        return ("mcp.bad_json", "an MCP server version is uploaded as its server.json, not an archive")
    # The bound is in bytes, checked before the text is read: Starlark's
    # `len` counts characters (code review 10.2).
    if size != None and size > MAX_JSON:
        return ("mcp.too_large", "server.json is at most 32 KiB")
    text = archive.text(max = MAX_JSON + 1)
    if text == None:
        return ("mcp.bad_json", "server.json is not UTF-8 text")
    if len(text) > MAX_JSON:
        return ("mcp.too_large", "server.json is at most 32 KiB")
    if text.startswith("\ufeff"):
        return ("mcp.bad_json", "server.json starts with a byte-order mark; save it as UTF-8 without one")
    s = parse.json(text)
    if type(s) != "dict":
        return ("mcp.bad_json", "server.json is not a JSON object (or nests more than 64 levels deep)")
    at = _inexact_number(text)
    if at != None:
        return ("mcp.bad_json", "server.json holds a number at `%s` that is not an integer within 64 bits: numbers are 64-bit integers only (no field of the schema takes another, and the registry would serve it back as text)" % at[:200])
    return (s, None)

I64_MAX = "9223372036854775807"
I64_MIN = "9223372036854775808"

def _outside_i64(digits, negative):
    """Whether the integer of decimal `digits` (no leading zero, as JSON
    writes it) is outside the 64-bit range."""
    bound = I64_MIN if negative else I64_MAX
    return len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound)

def _path(frames):
    """The `_shape`-style path (`a.b[2].c`) of the value the scanner of
    `_inexact_number` is in."""
    out = ""
    for f in frames:
        if f["array"]:
            out += "[%d]" % f["at"]
        elif out == "":
            out = f["at"]
        else:
            out += "." + f["at"]
    return out

def _inexact_number(text):
    """The path of the first number in JSON `text` (outside its strings)
    with a fraction or exponent, or an integer outside the 64-bit range,
    or None: the host hands a script any such number as its text (code
    review 10.2; F297: the refusal names where it is)."""
    in_string = False
    escaped = False
    key = None
    digits = None
    negative = False
    frames = []
    for c in text.elems():
        if in_string:
            if escaped:
                escaped = False
                if key != None and len(key) < 64:
                    key += c
            elif c == "\\":
                # A key is named as written, its escapes kept.
                escaped = True
                if key != None and len(key) < 64:
                    key += c
            elif c == "\"":
                in_string = False
                if key != None:
                    frames[-1]["at"] = key
                    frames[-1]["key"] = False
                    key = None
            elif key != None and len(key) < 64:
                key += c
            continue
        if c in "0123456789":
            # Kept to one digit past the bound: nothing read sizes a loop.
            if digits == None:
                digits = c
            elif len(digits) <= len(I64_MIN):
                digits += c
            continue
        if c == "-":
            digits, negative = "", True
            continue
        if digits != None:
            if c in ".eE" or _outside_i64(digits, negative):
                return _path(frames) or "server.json"
            digits, negative = None, False
        if c == "\"":
            in_string = True
            if frames and not frames[-1]["array"] and frames[-1]["key"]:
                key = ""
        elif c == "{":
            frames.append({"array": False, "at": "", "key": True})
        elif c == "[":
            frames.append({"array": True, "at": 0, "key": False})
        elif c == "," and frames:
            if frames[-1]["array"]:
                frames[-1]["at"] += 1
            else:
                frames[-1]["key"] = True
        elif (c == "}" or c == "]") and frames:
            frames.pop()
    if digits != None and _outside_i64(digits, negative):
        return _path(frames) or "server.json"
    return None

def validate(upload):
    r = _server(upload["size"])
    if type(r[0]) == "string":
        fail(r[0], r[1])
    bad = _check(r[0], upload)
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
    r = _server(None)
    if type(r[0]) == "string":
        fail(r[0], r[1])
    s = r[0]
    return {
        "purl": a["purl"],
        "name": a["package"],
        "version": a["version"],
        "extra": {
            "server": s,
            "packages": ["%s:%s" % (p["registryType"], p["identifier"][:256]) for p in s.get("packages", [])],
            "remotes": [t["url"][:2048] for t in s.get("remotes", [])],
            # The values the server.json holds (its part's budget, F295).
            "values": _shape(s)[1],
        },
    }

def _rfc3339(ms):
    """`YYYY-MM-DDTHH:MM:SS.mmmZ` of ms since the epoch (UTC)."""
    secs, milli = ms // 1000, ms % 1000
    days, rem = secs // 86400, secs % 86400
    # Days to civil date (H. Hinnant's algorithm).
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    if m <= 2:
        y += 1
    return "%s-%s-%sT%s:%s:%s.%sZ" % (_pad(y, 4), _pad(m, 2), _pad(d, 2), _pad(rem // 3600, 2), _pad((rem % 3600) // 60, 2), _pad(rem % 60, 2), _pad(milli, 3))

def _pad(n, width):
    """`n` in decimal, zero-padded to `width` digits."""
    t = str(n)
    return "0" * (width - len(t)) + t

def _newer(a, b):
    """Whether file `a` is a later version than `b`, as the MCP Registry
    marks its latest: by semantic version when both are one, else by
    publication time (then version text). Not transitive when semantic
    and other versions mix, so `_latest` applies it in a fixed order."""
    if semver.parse(a["version"]) != None and semver.parse(b["version"]) != None:
        c = semver.compare(a["version"], b["version"])
        if c != 0:
            return c > 0
    ta, tb = a.get("uploaded_at") or 0, b.get("uploaded_at") or 0
    if ta != tb:
        return ta > tb
    return a["version"] > b["version"]

def _latest(files):
    """The index of the file marked latest, or None: as the MCP Registry
    moves its latest on each publication, `_newer` applied in publication
    order (then version text), whatever order the host lists the files in.
    A yanked version is latest only when every version is yanked: a yank
    moves clients off it (code review 10.2)."""
    order = sorted(range(len(files)), key = lambda i: (files[i].get("uploaded_at") or 0, files[i]["version"]))
    for pick in [[i for i in order if not files[i]["yanked"]], order]:
        latest = None
        for i in pick:
            if latest == None or _newer(files[i], files[latest]):
                latest = i
        if latest != None:
            return latest
    return None

def _window(files, latest):
    """Whether each file is in the server's part (code review 10.2 F295):
    the latest, then the others newest first (publication order, as
    `_latest` reads it), while their values and bytes stay within the
    budget; the first that does not fit ends the window. A file with no
    `values` fact counts MAX_VALUES."""
    keep = [False for _ in files]
    if latest == None:
        return keep
    order = sorted(range(len(files)), key = lambda i: (files[i].get("uploaded_at") or 0, files[i]["version"]), reverse = True)
    values, size = 0, 0
    for i in [latest] + [j for j in order if j != latest]:
        n = files[i]["facts"].get("extra", {}).get("values")
        cost_values = (n if type(n) == "int" and n >= 0 else MAX_VALUES) + LINE_VALUES
        cost_bytes = max(files[i].get("size") or 0, 0) + LINE_BYTES
        if i != latest and (values + cost_values > BUDGET_VALUES or size + cost_bytes > BUDGET_BYTES):
            break
        values, size = values + cost_values, size + cost_bytes
        keep[i] = True
    return keep

def render_package(ctx, package, files):
    latest = _latest(files)
    keep = _window(files, latest)
    lines = []
    for i in range(len(files)):
        f = files[i]
        if not keep[i]:
            continue
        at = _rfc3339(f.get("uploaded_at") or 0)
        # Code review 10.2 F296: a yank changes the status when it is made
        # (the host's `yanked_at`), so `updated_since` finds it.
        ms = f.get("uploaded_at") or 0
        changed = f.get("yanked_at") if f["yanked"] and f.get("yanked_at") != None else ms
        meta = {
            "status": "deprecated" if f["yanked"] else "active",
            "publishedAt": at,
            "statusChangedAt": _rfc3339(changed),
            "updatedAt": _rfc3339(max(ms, changed)),
            "isLatest": i == latest,
        }
        if f["yanked"] and f.get("yank_reason"):
            meta["statusMessage"] = f["yank_reason"][:1024]
        lines.append({"server": f["facts"]["extra"]["server"], "_meta": {OFFICIAL: meta}})
    if not lines:
        return []
    # One part per server: a JSON list on one line, which the host reads
    # as that many corpus entries.
    return [doc(key = CORPUS, media_type = "application/x-ndjson", json = lines, variant = "part")]

def render_root(ctx, names):
    return []
