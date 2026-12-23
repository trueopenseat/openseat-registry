//! Per-repository settings (config-schema.json `x-repository-config`),
//! read strictly: an unknown or mistyped field is `request.invalid`
//! naming it as `config.<field>`.

use crate::types::RepoType;
use registry_types::time::{format_duration, parse_duration};
use registry_types::{Error, RegistryCode, RepoKind};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

/// What a proxy's package documents list (PRD v1.4.5 INV-4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexMode {
    /// Files observed upstream, minus rejected and quarantined ones; bytes
    /// are gated at download.
    #[default]
    Upstream,
    /// Only published files.
    ScannedOnly,
}

impl IndexMode {
    pub fn as_str(self) -> &'static str {
        match self {
            IndexMode::Upstream => "upstream",
            IndexMode::ScannedOnly => "scanned_only",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstFetch {
    #[serde(default)]
    hold: Option<String>,
    #[serde(default)]
    serve_then_scan: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proxy {
    #[serde(default)]
    index_mode: Option<IndexMode>,
    /// Story 5.1: how old the upstream's metadata may be before a read
    /// asks the upstream again.
    #[serde(default)]
    metadata_refresh: Option<String>,
    /// Story 5.1: how often the scheduler reads an index upstream (CRAN
    /// `PACKAGES`) with nobody asking (the key story 7.1 names `sync`).
    #[serde(default)]
    sync: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scanning {
    #[serde(default)]
    content_opt_in: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedPublishing {
    #[serde(default)]
    enforce: Option<bool>,
    #[serde(default)]
    admins_exempt: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(default)]
    upstream: Option<Upstream>,
    #[serde(default)]
    first_fetch: Option<FirstFetch>,
    #[serde(default)]
    proxy: Option<Proxy>,
    #[serde(default)]
    allow_unscanned: Option<bool>,
    #[serde(default)]
    allowlist: Option<Vec<String>>,
    #[serde(default)]
    members: Option<Vec<String>>,
    #[serde(default)]
    scanning: Option<Scanning>,
    #[serde(default)]
    trusted_publishing: Option<TrustedPublishing>,
    /// Story 5.2: the repository parameters its type declares.
    #[serde(default)]
    params: Option<std::collections::BTreeMap<String, String>>,
    /// Story 10.1: the format of a family type (`agent-plugin`).
    #[serde(default)]
    format: Option<String>,
    /// Story 10.3: serve the type's read-only git view.
    #[serde(default)]
    git_marketplace: Option<bool>,
}

/// A repository's settings, checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepoSettings {
    /// Proxy: the upstream base URL, without a trailing `/`.
    pub upstream_url: Option<String>,
    /// Proxy: the hold, when the repository sets one.
    pub hold: Option<Duration>,
    /// Proxy: serve undecided bytes at once and gate afterwards (audited
    /// fail-open).
    pub serve_then_scan: bool,
    pub index_mode: IndexMode,
    /// Proxy: `proxy.metadata_refresh`, when the repository sets one
    /// (story 5.1; else the type's default in `[<type>.proxy]`).
    pub metadata_refresh: Option<Duration>,
    /// Proxy: `proxy.sync`, when the repository sets one.
    pub sync: Option<Duration>,
    /// Publish without a scan when no required adapter covers a file
    /// (OQ-28; audited fail-open).
    pub allow_unscanned: bool,
    pub allowlist: Option<Vec<String>>,
    pub members: Option<Vec<String>>,
    /// E03 (AD-60, INV-10): the `content` adapters a private repository
    /// lets receive its files.
    pub content_opt_in: Vec<String>,
    /// E02 (AD-57, owner ruling OQ-36): stage and publish only with
    /// trusted-publishing tokens.
    pub enforce_trusted_publishing: bool,
    /// With enforcement on, a caller holding `admin` on the repository may
    /// still stage and publish with any token (OQ-36; default off).
    pub trusted_publishing_admins_exempt: bool,
    /// Story 5.2: `config.params`, the values of the parameters the
    /// repository's type declares (a Bioconductor release and its R
    /// minor). Checked against the type by [`RepoSettings::check_params`].
    pub params: std::collections::BTreeMap<String, String>,
    /// Story 10.1: `config.format`, the format of a family type's
    /// repository (`claude-code` for `agent-plugin`). Checked against the
    /// type by the API at save, fixed once set.
    pub format: Option<String>,
    /// Story 10.3: `config.git_marketplace`, the switch serving the
    /// type's read-only git view (a `claude-code` catalog as a git
    /// marketplace). Off by default; only a type declaring `git` routes
    /// takes it (checked by the API at save).
    pub git_marketplace: bool,
}

fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
        .with_detail(json!({ "field": field, "problem": problem }))
}

fn upstream_invalid(url: &str) -> Error {
    Error::new(
        RegistryCode::RepoUpstreamInvalid,
        "a proxy repository needs an http or https upstream URL",
    )
    .with_detail(json!({ "url": url }))
}

/// The shortest `proxy.metadata_refresh` or `proxy.sync` a
/// repository may set.
pub const MIN_PROXY_TIMING: Duration = Duration::from_secs(1);

/// The longest first-fetch hold a repository may set: a held request
/// keeps a `max_held` permit, and clients rarely wait longer.
pub const MAX_HOLD: Duration = Duration::from_secs(120);

/// Checks an upstream base URL: `http` or `https`, a host (with an optional
/// port), no user info, query or fragment (the type appends paths to it).
/// Returns it without a trailing `/`.
fn upstream_base(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    if url.contains(char::is_whitespace) || url.contains(['?', '#', '@', '\\']) {
        return None;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (addr, after) = v6.split_once(']')?;
            let literal = addr
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
            if addr.is_empty() || !literal {
                return None;
            }
            let port = if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':')?)
            };
            (addr, port)
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let host_ok = !host.is_empty()
        && (authority.starts_with('[')
            || host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')));
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    (host_ok && port_ok).then(|| url.trim_end_matches('/').to_owned())
}

impl RepoSettings {
    /// Reads and checks `config` for a repository of `kind`.
    pub fn parse(kind: RepoKind, config: &Value) -> Result<Self, Error> {
        if !config.is_object() {
            return Err(invalid("config", "an object"));
        }
        let raw: Raw = serde_path_to_error::deserialize(config)
            .map_err(|e| invalid(&format!("config.{}", e.path()), &e.inner().to_string()))?;
        let not_for = |field: &str, set: bool| -> Result<(), Error> {
            if set {
                Err(invalid(
                    &format!("config.{field}"),
                    &format!("not for a {} repository", kind.as_str()),
                ))
            } else {
                Ok(())
            }
        };
        if kind != RepoKind::Proxy {
            not_for("upstream", raw.upstream.is_some())?;
            not_for("first_fetch", raw.first_fetch.is_some())?;
            not_for("proxy", raw.proxy.is_some())?;
        }
        if kind != RepoKind::Virtual {
            not_for("members", raw.members.is_some())?;
        }
        let upstream_url = match (kind, &raw.upstream) {
            (RepoKind::Proxy, None) => return Err(upstream_invalid("")),
            (RepoKind::Proxy, Some(u)) => {
                Some(upstream_base(&u.url).ok_or_else(|| upstream_invalid(&u.url))?)
            }
            _ => None,
        };
        let (hold, serve_then_scan) = match &raw.first_fetch {
            None => (None, false),
            Some(f) => {
                let hold = f
                    .hold
                    .as_deref()
                    .map(|h| match parse_duration(h) {
                        None => Err(invalid(
                            "config.first_fetch.hold",
                            "a duration like 0s, 2s, 12s or 500ms",
                        )),
                        Some(d) if d > MAX_HOLD => Err(invalid(
                            "config.first_fetch.hold",
                            &format!("at most {}s", MAX_HOLD.as_secs()),
                        )),
                        Some(d) => Ok(d),
                    })
                    .transpose()?;
                (hold, f.serve_then_scan.unwrap_or(false))
            }
        };
        let timing = |field: &str, v: Option<&str>| -> Result<Option<Duration>, Error> {
            v.map(|t| match parse_duration(t) {
                Some(d) if d >= MIN_PROXY_TIMING => Ok(d),
                _ => Err(invalid(
                    &format!("config.proxy.{field}"),
                    "a duration of at least 1s, like 30m, 1h or 24h",
                )),
            })
            .transpose()
        };
        let metadata_refresh = timing(
            "metadata_refresh",
            raw.proxy
                .as_ref()
                .and_then(|p| p.metadata_refresh.as_deref()),
        )?;
        let sync = timing("sync", raw.proxy.as_ref().and_then(|p| p.sync.as_deref()))?;
        if let Some(list) = &raw.allowlist
            && list.iter().any(|p| p.is_empty())
        {
            return Err(invalid("config.allowlist", "non-empty package-name globs"));
        }
        if let Some(members) = &raw.members {
            let mut seen = std::collections::BTreeSet::new();
            if let Some(dup) = members.iter().find(|m| !seen.insert(m.as_str())) {
                return Err(invalid(
                    "config.members",
                    &format!("`{dup}` is listed twice"),
                ));
            }
        }
        Ok(RepoSettings {
            upstream_url,
            hold,
            serve_then_scan,
            index_mode: raw.proxy.and_then(|p| p.index_mode).unwrap_or_default(),
            metadata_refresh,
            sync,
            allow_unscanned: raw.allow_unscanned.unwrap_or(false),
            allowlist: raw.allowlist,
            members: raw.members,
            content_opt_in: raw
                .scanning
                .and_then(|s| s.content_opt_in)
                .unwrap_or_default(),
            enforce_trusted_publishing: raw
                .trusted_publishing
                .as_ref()
                .and_then(|t| t.enforce)
                .unwrap_or(false),
            trusted_publishing_admins_exempt: raw
                .trusted_publishing
                .as_ref()
                .and_then(|t| t.admins_exempt)
                .unwrap_or(false),
            params: raw.params.unwrap_or_default(),
            format: raw.format,
            git_marketplace: raw.git_marketplace.unwrap_or(false),
        })
    }

    /// Checks `config.params` against the parameters `t` declares (story
    /// 5.2): each declared one set, in its form; no other.
    pub fn check_params(&self, t: &dyn RepoType) -> Result<(), Error> {
        let decls = &t.manifest().params;
        if let Some(k) = self
            .params
            .keys()
            .find(|k| !decls.iter().any(|d| &d.name == *k))
        {
            return Err(invalid(
                &format!("config.params.{k}"),
                &format!("not a parameter of the {} type", t.manifest().name),
            ));
        }
        for d in decls {
            match self.params.get(&d.name) {
                None => {
                    return Err(invalid(
                        &format!("config.params.{}", d.name),
                        &format!("required by the {} type", t.manifest().name),
                    ));
                }
                Some(v) if !d.form.accepts(v) => {
                    return Err(invalid(
                        &format!("config.params.{}", d.name),
                        &format!("a {} like 3.22", d.form.as_str()),
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Whether the allowlist lets `package` (a normalised name) through:
    /// any glob matches, or there is no allowlist (AD-45).
    pub fn allows(&self, package: &str) -> bool {
        self.allowlist
            .as_ref()
            .is_none_or(|l| l.iter().any(|p| glob_match(p, package)))
    }

    /// Checks at save that every allowlist pattern is written in the
    /// type's normal form (story 1.3 review F6): names are matched after
    /// normalisation (AD-45), so a pattern whose literal parts the type
    /// would normalise differently (`Acme-*` for the stub type) could never
    /// match. Refused as `repo.allowlist_not_normalised`, naming the
    /// pattern and its normal form when the type gives one. The pattern is
    /// never rewritten.
    pub fn check_allowlist(&self, t: &dyn RepoType) -> Result<(), Error> {
        for pattern in self.allowlist.iter().flatten() {
            if let Some(normalised) = pattern_normal_form(pattern, t)
                && normalised.as_deref() != Some(pattern.as_str())
            {
                return Err(Error::new(
                    RegistryCode::RepoAllowlistNotNormalised,
                    "an allowlist pattern is not written in the repository type's normal form",
                )
                .with_detail(json!({ "pattern": pattern, "normalised": normalised })));
            }
        }
        Ok(())
    }

    /// The members a virtual lists, in order.
    pub fn member_names(&self) -> &[String] {
        self.members.as_deref().unwrap_or(&[])
    }

    /// The hold a first fetch gets: the repository's, else its type's.
    pub fn effective_hold(&self, t: &dyn RepoType) -> Duration {
        self.hold.unwrap_or(t.manifest().default_hold)
    }

    /// Whether the repository serves anything ungated: `serve_then_scan`
    /// or `allow_unscanned` (both audited, never default).
    pub fn fail_open(&self) -> bool {
        self.serve_then_scan || self.allow_unscanned
    }

    /// The resolved values the API reports as `effective` (api-v1 `Repo`),
    /// apart from the ones that need the store.
    pub fn effective(&self, kind: RepoKind, t: Option<&dyn RepoType>) -> Value {
        let mut v = json!({
            "fail_open": self.fail_open(),
            "allowlist": self.allowlist,
        });
        if kind == RepoKind::Proxy {
            if let Some(t) = t {
                v["hold"] = json!(format_duration(self.effective_hold(t)));
            }
            v["index_mode"] = json!(self.index_mode.as_str());
            v["serve_then_scan"] = json!(self.serve_then_scan);
        }
        if self.allow_unscanned {
            v["allow_unscanned"] = json!(true);
        }
        if kind == RepoKind::Virtual {
            v["members"] = json!(self.member_names());
        }
        if self.git_marketplace {
            v["git_marketplace"] = json!(true);
        }
        v
    }
}

/// A pattern's normal form under `t`, its literal parts (between `*` and
/// `?`) normalised one by one: `None` when every part is already normal;
/// `Some(Some(form))` when a part normalises to something else;
/// `Some(None)` when a part can be no part of a name at all. A part the
/// type refuses alone (`-internal` is no name) is judged inside a probe
/// name (`a-internala`), whose added ends are then cut off.
fn pattern_normal_form(pattern: &str, t: &dyn RepoType) -> Option<Option<String>> {
    const PROBE: &str = "a";
    let normal = |part: &str| -> Option<String> {
        if let Ok(n) = t.normalise_name(part) {
            return Some(n);
        }
        let n = t.normalise_name(&format!("{PROBE}{part}{PROBE}")).ok()?;
        n.strip_prefix(PROBE)?
            .strip_suffix(PROBE)
            .map(str::to_owned)
    };
    let (mut out, mut part) = (String::new(), String::new());
    let (mut changed, mut invalid) = (false, false);
    let mut flush = |part: &mut String, out: &mut String| {
        if part.is_empty() {
            return;
        }
        match normal(part) {
            Some(n) => {
                changed |= n != *part;
                out.push_str(&n);
            }
            None => {
                invalid = true;
                out.push_str(part);
            }
        }
        part.clear();
    };
    for c in pattern.chars() {
        if c == '*' || c == '?' {
            flush(&mut part, &mut out);
            out.push(c);
        } else {
            part.push(c);
        }
    }
    flush(&mut part, &mut out);
    if invalid {
        Some(None)
    } else if changed {
        Some(Some(out))
    } else {
        None
    }
}

/// Whether `name` matches `pattern`, where `*` matches any run of
/// characters (none included) and `?` exactly one.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlists_match_globs_on_names() {
        for (p, n, ok) in [
            ("*", "anything", true),
            ("*", "", true),
            ("pkg", "pkg", true),
            ("pkg", "pkg2", false),
            ("pkg*", "pkg", true),
            ("pkg*", "pkg-extra", true),
            ("*-internal", "acme-internal", true),
            ("*-internal", "acme-internal-x", false),
            ("p?g", "pkg", true),
            ("p?g", "pg", false),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            ("**", "x", true),
        ] {
            assert_eq!(glob_match(p, n), ok, "{p} vs {n}");
        }
        let s =
            RepoSettings::parse(RepoKind::Virtual, &json!({ "allowlist": ["a*", "b"] })).unwrap();
        assert!(s.allows("abc") && s.allows("b") && !s.allows("blocked"));
        assert!(RepoSettings::default().allows("blocked"), "absent = all");
        assert!(
            !RepoSettings::parse(RepoKind::Hosted, &json!({ "allowlist": [] }))
                .unwrap()
                .allows("x")
        );
        let e = RepoSettings::parse(RepoKind::Virtual, &json!({ "members": ["a", "b", "a"] }))
            .unwrap_err();
        assert_eq!(e.detail.unwrap()["field"], "config.members");
        let e = RepoSettings::parse(RepoKind::Hosted, &json!({ "allowlist": [""] })).unwrap_err();
        assert_eq!(e.detail.unwrap()["field"], "config.allowlist");
    }

    #[test]
    fn trusted_publishing_is_off_unless_enforced() {
        let off = RepoSettings::parse(RepoKind::Hosted, &json!({})).unwrap();
        assert!(!off.enforce_trusted_publishing && !off.trusted_publishing_admins_exempt);
        let on = RepoSettings::parse(
            RepoKind::Hosted,
            &json!({ "trusted_publishing": { "enforce": true } }),
        )
        .unwrap();
        assert!(on.enforce_trusted_publishing && !on.trusted_publishing_admins_exempt);
        let exempt = RepoSettings::parse(
            RepoKind::Hosted,
            &json!({ "trusted_publishing": { "enforce": true, "admins_exempt": true } }),
        )
        .unwrap();
        assert!(exempt.trusted_publishing_admins_exempt);
        let (code, f) = field(
            RepoKind::Hosted,
            json!({ "trusted_publishing": { "enforced": true } }),
        );
        assert_eq!(code, RegistryCode::RequestInvalid);
        assert!(f.starts_with("config.trusted_publishing"), "{f}");
    }

    fn field(kind: RepoKind, config: Value) -> (RegistryCode, String) {
        let e = RepoSettings::parse(kind, &config).unwrap_err();
        let f = e
            .detail
            .as_ref()
            .and_then(|d| d.get("field").or_else(|| d.get("url")))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        (e.code, f)
    }

    #[test]
    fn a_proxy_needs_an_http_upstream() {
        let ok = RepoSettings::parse(
            RepoKind::Proxy,
            &json!({ "upstream": { "url": "http://127.0.0.1:9/up/" } }),
        )
        .unwrap();
        assert_eq!(ok.upstream_url.as_deref(), Some("http://127.0.0.1:9/up"));
        for good in [
            "https://pypi.example",
            "https://pypi.example:8443/simple",
            "http://[::1]:8080/up",
            "http://[::1]/",
            "http://up_stream.local/",
        ] {
            let s = RepoSettings::parse(RepoKind::Proxy, &json!({ "upstream": { "url": good } }));
            assert!(s.is_ok(), "{good}: {s:?}");
        }
        assert_eq!(ok.index_mode, IndexMode::Upstream);
        assert!(!ok.fail_open());
        for bad in [
            json!({}),
            json!({ "upstream": { "url": "ftp://x" } }),
            json!({ "upstream": { "url": "https://" } }),
            json!({ "upstream": { "url": "http:// x" } }),
            json!({ "upstream": { "url": "http://@" } }),
            json!({ "upstream": { "url": "http://user:pw@host/" } }),
            json!({ "upstream": { "url": "https://h/?a=b" } }),
            json!({ "upstream": { "url": "https://h/simple#top" } }),
            json!({ "upstream": { "url": "https://h:/x" } }),
            json!({ "upstream": { "url": "https://h:99999/x" } }),
            json!({ "upstream": { "url": "https://h:0" } }),
            json!({ "upstream": { "url": "https://ho%st/" } }),
            json!({ "upstream": { "url": "https://[zz]/" } }),
            json!({ "upstream": { "url": "https://:8080/" } }),
        ] {
            assert_eq!(
                field(RepoKind::Proxy, bad.clone()).0,
                RegistryCode::RepoUpstreamInvalid,
                "{bad}"
            );
        }
    }

    #[test]
    fn fields_are_strict_and_kind_bound() {
        assert_eq!(
            field(
                RepoKind::Hosted,
                json!({ "upstream": { "url": "http://x" } })
            ),
            (RegistryCode::RequestInvalid, "config.upstream".into())
        );
        assert_eq!(
            field(RepoKind::Hosted, json!({ "first_fetch": {} })),
            (RegistryCode::RequestInvalid, "config.first_fetch".into())
        );
        assert_eq!(
            field(
                RepoKind::Proxy,
                json!({ "upstream": { "url": "http://x", "y": 1 } })
            )
            .1,
            "config.upstream.y"
        );
        assert_eq!(
            field(
                RepoKind::Proxy,
                json!({ "upstream": { "url": "http://x" }, "first_fetch": { "hold": "soon" } })
            ),
            (
                RegistryCode::RequestInvalid,
                "config.first_fetch.hold".into()
            )
        );
        assert_eq!(
            field(
                RepoKind::Proxy,
                json!({ "upstream": { "url": "http://x" }, "proxy": { "index_mode": "all" } })
            )
            .1,
            "config.proxy.index_mode"
        );
        assert_eq!(
            field(RepoKind::Hosted, json!({ "colour": 1 })).1,
            "config.colour"
        );
        assert_eq!(field(RepoKind::Hosted, json!([])).1, "config");
        let hosted =
            RepoSettings::parse(RepoKind::Hosted, &json!({ "allow_unscanned": true })).unwrap();
        assert!(hosted.allow_unscanned && hosted.fail_open());
    }

    #[test]
    fn holds_and_modes() {
        let s = RepoSettings::parse(
            RepoKind::Proxy,
            &json!({
                "upstream": { "url": "https://pypi.example" },
                "first_fetch": { "hold": "0s", "serve_then_scan": true },
                "proxy": { "index_mode": "scanned_only" },
            }),
        )
        .unwrap();
        assert_eq!(s.hold, Some(Duration::ZERO));
        // The hold is capped at 120 s, reported like any other bad value.
        let at = |hold: &str| {
            RepoSettings::parse(
                RepoKind::Proxy,
                &json!({ "upstream": { "url": "https://u" }, "first_fetch": { "hold": hold } }),
            )
        };
        assert_eq!(at("120s").unwrap().hold, Some(MAX_HOLD));
        for too_long in ["121s", "2h", "999h", "120001ms"] {
            let e = at(too_long).unwrap_err();
            assert_eq!(e.code, RegistryCode::RequestInvalid, "{too_long}");
            let d = e.detail.unwrap();
            assert_eq!(d["field"], "config.first_fetch.hold");
            assert_eq!(d["problem"], "at most 120s");
        }
        assert!(s.serve_then_scan && s.fail_open());
        assert_eq!(s.index_mode, IndexMode::ScannedOnly);
        let v = s.effective(RepoKind::Proxy, None);
        assert_eq!(v["fail_open"], true);
        assert_eq!(v["index_mode"], "scanned_only");
    }
}
