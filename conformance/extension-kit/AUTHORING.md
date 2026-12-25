# Writing a repository type for OpenSeat Registry

This guide is the SDK's documentation. With it and the `openseat-registry`
binary of a release you can write a repository type in Starlark, prove it
with the golden-file kit, and load it into a running registry without a new
release. Nothing else is needed: no Rust toolchain, no checkout of the
registry's source.

The contract you write against is **Host API v1** (`host-api-v1.md` in the
project's specification); this guide is the working subset. A `decide()`
policy script (Policy API v1) is proven the same way; see
[Policy scripts](#policy-scripts).

## 1. Start a project

```sh
mkdir my-type && cd my-type
openseat-registry ext new . --name mytype
```

`ext new` writes three files into an empty directory (dot-files such as
`.git` from `git init` may be there already):

| File | What it is |
|---|---|
| `mytype.star` | A working type: a `.tar.gz` holding `META.toml` with `name` and `version` |
| `cases.json` | The kit's cases for it |
| `AUTHORING.md` | This guide |

A project is one directory with one `.star` script, `cases.json` and,
once generated, `golden/`. Keep it in its own repository.

## 2. Write the script

A script declares the type once, at its top, and defines four pure
functions. The host owns HTTP, authentication, ranges, ETags, caching and
error bodies; the script only judges an upload and renders documents.

```python
repo_type(
    name = "mytype",          # lowercase, digits, '-'; at most 32
    api = 1,                  # the Host API version the script is written for
    media_types = ["application/vnd.example.mytype+gzip"],
    purl_type = "generic",
    names = {"lowercase": True, "max_len": 100, "extra": "._-", "code": "mytype.invalid_name"},
    routes = [
        {"method": "GET", "pattern": "index/", "kind": "index_doc", "key": "index/"},
        {"method": "GET", "pattern": "index/{package}/", "kind": "index_doc", "key": "index/{package}/"},
        {"method": "GET", "pattern": "files/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
    ],
)

def validate(upload):                     # -> artifact(...), or fail(code, message)
def facts(artifact):                      # -> dict
def render_package(ctx, package, files):  # -> [doc(...), ...]
def render_root(ctx, names):              # -> [doc(...), ...]
```

- `names` is declared, never scripted: package names are normalised on
  every request. `extra` lists the punctuation allowed besides letters and
  digits (never first); `code` is your refusal code. `namespace` (a
  string of punctuation, like `extra`) makes every name
  `<namespace>/<name>` with exactly one `/`, as MCP registry names are
  (`io.github.acme/weather`); its purl then names the package in its
  last two path segments (`pkg:generic/io.github.acme/weather@1.0.0`).
  Routes spell such a name in parts with a `package` template
  (`{ns}/{name}`, or `{ns}%2F{name}` in one segment).
- Route patterns are relative; `{package}`, `{version}` and `{filename}`
  are whole path segments. An `index_doc` route serves the document your
  renders return under its `key`; a render may return only the keys its
  routes declare (`render_package` the `{package}` ones, `render_root` the
  others).
- A `provenance` route (**preview** in 1.0, ADR-006; GET only, with
  `{package}`, `{version}` and `{filename}` in its pattern) serves the PEP 740 provenance object of that file, which the
  host renders from the attestations stored for its digest, through the
  file's own gate; a file without one is not found. A `form_upload`
  route's `form` may name an `attestations` field (with `sha256`): the
  host verifies the PEP 740 attestations it holds before staging the
  file and refuses the upload if one fails.
- `validate(upload)` gets `{package, version, filename, size}` (`package`
  already normalised) and returns
  `artifact(package, version, filename, media_type, purl)`, or refuses
  with `fail(code, message)`. Your codes are your own (`mytype.*`);
  `ext.*` codes are the host's. The purl must start with
  `pkg:<purl_type>/` and name the upload's package and version.
- `facts(artifact)` returns a dict with `purl` and optionally `name`,
  `version`, `licence`, `publisher` (strings), `dependencies` (a list of
  dicts with a string `name`), `entry_points`, `declared_permissions`
  (lists of strings) and `extra` (a free dict). Policies read facts.
- `params = [{"name": "release", "form": "minor_version"}]` (optional)
  declares repository parameters: every repository of the type sets them
  in its config (`params = {release = "3.22"}`), checked at save and
  fixed afterwards. A route placeholder named after one (`{release}`)
  matches only the repository's own value, and an `index_doc` key need
  not hold it unless the type sets `redirect_unnormalised`. Names are
  lowercase, start with a letter, and are not `package`, `version` or
  `filename`; `minor_version` values look like `3.22` (no leading
  zeros).
- A `blob` route may prefer a file by the request's `User-Agent`
  (`"filename"` is the file otherwise, `"prefer"` a list of
  `{"user_agent": <regex>, "filename", "headers", "demand"}`; story 5.3):
  the host tries the first matching preference's file (templates over
  the pattern's placeholders and the regex's named captures) and serves
  the route's own `filename` when the repository has none, adding the
  chosen `headers` (`x-` names only) and `Vary: User-Agent`, and recording
  `demand` (`binary.requested`) once a day when it fell back. The script
  is never run for it.
- `{snapshot}` in a pattern is the host's: `latest` or a `YYYY-MM-DD`
  names the live or dated view, as `@date` does.
- A `json_api` route named `sysreqs` is answered by the host from the
  vendored r-hub system-requirement rules over `facts.extra.system_requirements`
  (PPM's `__api__/repos/{id}/sysreqs` shapes); other names are not served.
- An aggregate may declare `"max_bytes"` (a positive integer; added
  within api 1, story 10.3), the largest document its clients read;
  declare it with the client limit it comes from, never a host limit.
  The host refuses an upload adding a package when the live document
  plus 4 KiB would pass it (`413 request.too_large`). An assembly that
  would pass it is made of the current parts that fit: the packages the
  stored document lists whose part did not grow, then those whose part
  grew, then new ones, in package order, while it fits; one that does
  not fit is not listed (never its earlier bytes), and an
  `index.aggregate_oversize` event records each change of what is left
  out. A dated view past it is not stored (it answers not found).
- A `git` route (`{"method": "GET", "pattern": "<path>.git/info/refs",
  "kind": "git", "key": <a root doc key>}`, and `POST
  <path>.git/git-upload-pack`, `POST <path>.git/git-receive-pack`; story
  10.3) serves a read-only git repository the host generates, holding
  that document, while the repository sets `config.git_marketplace`. A
  push is always refused.
- `family = "<family type>"` (story 10.3) makes the type a format of that
  family (`agent-plugin`): repositories stay of the family's type and name
  the format in `config.format`. A format is not created as a repository
  type of its own. `registry-eco-agent/fixtures/example-agent` is a
  complete example.
- `render_package(ctx, package, files)` gets
  `ctx{base_path, public_url, params}` (`params` the repository's
  values, `{}` without any) and the package's files `[{version, filename,
  sha256, size, yanked, facts, uploaded_at, yank_reason, yanked_at,
  provenance}]`
  (`sha256` may be `None` for a proxied file not fetched yet; `provenance`
  is `True` when a verified attestation is stored for the file, so a
  `provenance` route serves it; `yanked_at` is when the yank in force was
  made, ms since the epoch, `None` when the file is not yanked or only its
  upstream announces the yank: added within api 1, story 10.2);
  `render_root(ctx, names)` gets the sorted package names. Both return
  `doc(key, media_type, json = …)` or `doc(key, media_type, text = …)`.
  JSON is encoded with sorted keys and no spaces, so output is
  byte-stable.

### Host functions

| Function | Returns |
|---|---|
| `archive.format()` | `"tar.gz"`, `"zip"` or `None` |
| `archive.read(path, max = None, inflate = None)` | text of the member; `None` if missing, not a file or not UTF-8 (over 1 MiB without `max`) |
| `archive.entries(limit = None, until = None, inflate = None, verify = False)` | `{entries: [{path, size, type}], end}`; `end` is `complete`, `until`, `limit` or `error`; `verify = True` reads every file to its end, so a zip member that is not the size and CRC it declares ends in `error` |
| `archive.list()` | every member, or `None` past a bound |
| `archive.sha256(path)`, `archive.git_tree_hash(prefix = "")` | hex digests; `None` as for `read` |
| `archive.text(max = None)` | the upload itself as text, for a type whose upload is one file rather than an archive (MCP's `server.json`); `None` if not UTF-8 (over 1 MiB without `max`; with `max`, cut to it) |
| `parse.toml(text)`, `parse.json(text)`, `parse.dcf(text)`, `parse.yaml_frontmatter(text)` | the parsed value; `None` on bad input |
| `semver.parse(v)`, `semver.compare(a, b)`, `pep440.normalise(v)`, `pep440.compare(a, b)` | parsed versions, -1/0/1; `None` on bad input |
| `sha256(text)`, `name.normalise(raw)` | hex digest; the normalised name or `None` |
| `name.fold(text)` | the key two names share when a case- and normalisation-insensitive file system (APFS, NTFS) makes them one file: NFC, Unicode lowercase, NFC |

`archive.*` works only in `validate` and `facts`, on the current upload.
Parsers return `None` rather than failing, so you choose the refusal code.

### Rules that keep a type safe

- A script has no network, clock, randomness, storage, credentials or other
  packages. Everything it sees is in its arguments.
- Treat archive content as hostile: never let it size a loop or an
  allocation. Use `limit`, `until` and `max`.
- Each call runs under tick, heap, wall-clock, result and read limits
  (host-api-v1 Limits). A breach fails the call with
  `ext.limit_exceeded`, and the upload is not published.
- The wall clock is time passed, not CPU time. It starts when your script
  starts running, but a registry host that is too loaded to keep running it
  can still end a correct script with `ext.limit_exceeded` and a message
  naming `wall_clock limit`. That is an HTTP 503 and never a rejection of
  the upload: the client may send it again. Seen often, it means an
  overloaded host, or a `wall` limit too low for it
  (`[extensions.repo_types.<name>.limits.<function>]`). The tick, heap,
  result and read limits are counted, so load does not change them.
- The text of a script may nest at most 1000 deep. One that nests deeper is
  refused with the line, and cannot end the server. These count:
  - an open bracket: two, for as long as it is open. That is 500 brackets
    in each other;
  - an indented block, and each `elif` of the `if` a line is in: one;
  - in one expression, every operator, `.`, `if`, `else`, `and` and `or`:
    one, whether it nests or not. A call or an index is one too, and a
    `lambda` is four;
  - what is in a bracket counts for what is around it, but of several
    brackets beside each other only the deepest does.

  A comma starts again, so a list or a dictionary may have any number of
  entries, and a script any number of lines. A flat `a or b or …` or
  `a + b + …` of more than a thousand terms, or that many `elif`s, is
  refused although nothing in it looks nested. Put the parts in a list or a
  dictionary instead: `x in [1, 2, …]`, `any([…])`, `"".join([…])`, a loop
  that adds up, `{…}.get(x)` for a long `elif`, or shorter expressions with
  a name each.
- The values a script makes can still end the server process, whatever the
  limits. Do not nest values without a bound: tens of thousands of lists,
  tuples, structs or functions in each other overflow the stack when they
  are kept or printed (`str`, `%r`, `fail`). Do not make one huge value
  (`[0] * n`, `"x" * n`) from a number you did not check.
- A script is installed by an operator, not a publisher.

## 3. Write cases

`cases.json` is a list of `{name, function, input}`. A case name is
letters, digits, `-`, `_` and `.`; its golden file is `golden/<name>.json`.
Two names may not differ only in letter case (some filesystems would give
them one golden file).

| `function` | `input` |
|---|---|
| `normalise_name` | `{raw}` |
| `validate`, `facts` | `{upload: {package, version, filename, size}, archive}` (`facts` runs `validate` first) |
| `render_package` | `{ctx: {base_path, public_url, params}, package, files: [{version, filename, sha256, size, yanked, facts, uploaded_at?, yank_reason?, yanked_at?}]}` |
| `render_root` | `{ctx, names}` |
| `decide` | `{ctx}` (policy scripts) |

An `archive` is built by the kit:

- `{"entries": [[path, text], [path, "", "dir"], [path, hex, "hex"]]}`: a
  `.tar.gz` with those members, in order;
- `{"zip": [[path, text], …]}`: a deflated `.zip`;
- `{"raw": text}`: bytes as given (not an archive).

`hex` must decode; the kit refuses a case file that does not, by case name.

Write a case for each refusal code your type has, for each document it
renders, and for the edges of its format (a missing manifest, an unknown
field, a wrong name or version, an empty package list).

## 4. Generate and review the golden files

```sh
openseat-registry ext golden .
```

This runs every case and writes `golden/<case>.json`: `{"ok": …}` for a
result (a render's docs with `key`, `variant`, `media_type` and `body`;
`body_hex` instead of `body` for bytes that are not UTF-8) or
`{"err": "<code>"}` for a refusal. Messages are not compared, only codes.
A fault of the machine rather than the script (a wall clock passed on a
slow or busy machine) is never recorded: `ext golden` stops naming the
case, and you run it again. `ext golden` writes only into a real `golden/`
directory, never through a symbolic link.
**Read every file before you commit it**: the golden files are your type's
contract. Run `ext golden` again only when you mean to change it.

## 5. Check

```sh
openseat-registry ext check .
```

The kit loads the script as the registry does, with the default limits
(host-api-v1 Limits) and the same api check, runs every case and compares
with `golden/`. An operator may set lower limits for your type; a case
that passes the kit can then hit `ext.limit_exceeded` in that registry.
It exits 0 when all pass. A difference names the case and, for a render,
the document and the first line that differs:

```
case `render-package-two-files`: doc `index/demo/` (variant default): body differs at line 3 (byte 61): expected line "…", got "…"
```

`--report <file>` also writes the result as JSON, for CI. Run `ext check`
in your repository's CI on every change.

## 6. Load it into a registry

An operator adds the script to the registry's configuration and restarts:

```toml
[extensions.repo_types.mytype]
script = "/etc/openseat-registry/types/mytype.star"
```

or, without a restart, an installation admin loads it through the API:

```sh
curl -X PUT "$REGISTRY/api/v1/repo-types/mytype" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  --data "$(jq -Rs '{script: .}' mytype.star)"
```

Then create a repository of the type (`"repo_type": "mytype"`) and upload
to its `upload` route. Uploads are validated, scanned, gated and published
like a native type's; every artifact and document records the script's
digest. Replacing the script re-renders the type's documents.

Publishing is fail-closed: an upload is published only once every
required scanner has a verdict for it. Your type's media types (the
`media_types` of `repo_type(...)`) are new to the registry, so the operator
must also configure a required scanner whose `media_types` include them
(`[scanners.<name>]`, `required = true`); until then an upload of your type
stays unpublished.

A script declaring an `api` the registry does not run is refused at load
with `ext.api_unsupported`, naming the versions it runs, even when it uses
names only that api has. Write the api as a plain number
(`api = 2`): it is read from the script's text when the script cannot
run on the registry.

## Versions

- A registry runs Host API N and N−1. This release runs api 1 (there is no
  N−1 until api 2 exists).
- Within an api, changes are additive only: new host functions, new
  optional manifest keys and arguments, higher default limits. A script
  written for api 1 keeps working on every registry that runs api 1.
- A script must not depend on a name being absent. An unknown manifest key
  is refused, so a script for a newer registry fails closed on an older one.
- When api 2 ships, an api-1 script keeps loading (as N−1) for one more
  api; move it to api 2 before api 3.

## Policy scripts

A `decide()` script (Policy API v1) declares `policy(api = 1)` and defines
`decide(ctx)`, answering `allow`, `deny` or `needs_review` from
`ctx{api, verdicts, facts, exemptions, published}`. `published` is true
when the decision is a published file's (a re-evaluation, where `deny`
quarantines it, and the rules an approval must pass) and false for a new
one. Its project is laid out the same way; every case is a `decide` case:

```json
{"name": "copyleft-needs-review", "function": "decide",
 "input": {"ctx": {"api": 1, "verdicts": [], "facts": {"purl": "pkg:generic/demo@1.0", "licence": "GPL-3.0-only"}, "exemptions": [], "published": false}}}
```

`ext golden` and `ext check` work on it unchanged; a golden file holds
`{"ok": "allow"}` or `{"err": "<ext code>"}`.
