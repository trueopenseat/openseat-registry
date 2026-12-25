//! The host functions of Host API v1 (ADR-003; host-api-v1.md Host
//! functions).

use crate::archive::{self, Archive, Charge};
use crate::manifest::{Apis, NameRule};
use crate::{text, versions};
use openseat_starlark_host::{Host, HostFault, Json, Meter};
use sha2::Digest as _;

/// Parsed values take more room than their text; charge this many times
/// the text (the Hub's factor).
const PARSED_COST: u64 = 4;

/// How deep a parsed value may nest. Both parsers also bound their own
/// recursion (below 128), so deep text cannot exhaust the stack.
const MAX_NESTING: usize = 64;

/// What the script is being asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Load,
    Validate,
    Facts,
    Render,
}

/// One evaluation's host. The archive is only the current upload's, and
/// only in `validate` and `facts`: no cross-package reads. Its index is
/// built at most once per call.
pub struct RegistryHost {
    pub phase: Phase,
    pub archive: Option<Archive>,
    pub names: Option<NameRule>,
    /// What `repo_type(...)` declared (load only).
    pub declared: Option<serde_json::Map<String, Json>>,
    /// The api the script declared, and the host's range: a function the
    /// range removed at that api is refused (load: the newest api).
    pub api: u64,
    pub apis: Apis,
}

impl RegistryHost {
    pub fn new(phase: Phase, apis: Apis) -> Self {
        Self {
            phase,
            archive: None,
            names: None,
            declared: None,
            api: apis.n(),
            apis,
        }
    }
}

fn text_arg(name: &str, args: &[Json]) -> Result<String, HostFault> {
    match args {
        [Json::String(s)] => Ok(s.clone()),
        _ => Err(HostFault::Error(format!("{name}() takes one string"))),
    }
}

fn two_texts(name: &str, args: &[Json]) -> Result<(String, String), HostFault> {
    match args {
        [Json::String(a), Json::String(b)] => Ok((a.clone(), b.clone())),
        _ => Err(HostFault::Error(format!("{name}() takes two strings"))),
    }
}

/// An optional non-negative integer keyword argument.
fn opt_int(
    name: &str,
    kwargs: &serde_json::Map<String, Json>,
    key: &str,
) -> Result<Option<u64>, HostFault> {
    match kwargs.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            HostFault::Error(format!("{name}(): `{key}` must be a non-negative integer"))
        }),
    }
}

/// Refuses keyword arguments outside `keys`.
fn known_kwargs(
    name: &str,
    kwargs: &serde_json::Map<String, Json>,
    keys: &[&str],
) -> Result<(), HostFault> {
    match kwargs.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(HostFault::Error(format!("{name}() has no argument `{k}`"))),
        None => Ok(()),
    }
}

/// Charges archive bytes to the call's read limit.
struct ReadMeter<'m, 'a>(&'m Meter<'a>);

impl Charge for ReadMeter<'_, '_> {
    fn read(&mut self, bytes: u64) -> Result<(), HostFault> {
        self.0.charge_read(bytes)
    }

    fn in_time(&mut self) -> Result<(), HostFault> {
        self.0.in_time()
    }

    fn clock(&self) -> Option<openseat_starlark_host::Clock> {
        Some(self.0.clock())
    }
}

/// A parser's or helper's answer, charged to the heap as text.
fn charged(meter: &Meter<'_>, text_len: usize, v: Option<Json>) -> Result<Json, HostFault> {
    meter.charge(text_len as u64 * PARSED_COST)?;
    Ok(match v {
        Some(v) if !nests_too_deep(&v, 0) => v,
        _ => Json::Null,
    })
}

/// Whether `value`, a list or dict at nesting `level` (1 for the
/// outermost), nests more than `MAX_NESTING` deep. Measured on the parsed
/// value, so brackets inside strings never count.
fn nests_too_deep(value: &Json, level: usize) -> bool {
    let children: Box<dyn Iterator<Item = &Json>> = match value {
        Json::Array(items) => Box::new(items.iter()),
        Json::Object(map) => Box::new(map.values()),
        _ => return false,
    };
    level > MAX_NESTING || children.into_iter().any(|v| nests_too_deep(v, level + 1))
}

/// Starlark gets no floats from the host: a number that is not a 64-bit
/// integer arrives as its text, as `parse.toml` gives floats.
fn json_without_floats(value: Json) -> Json {
    match value {
        Json::Number(n) if n.as_i64().is_none() => Json::String(n.to_string()),
        Json::Array(items) => Json::Array(items.into_iter().map(json_without_floats).collect()),
        Json::Object(map) => Json::Object(
            map.into_iter()
                .map(|(k, v)| (k, json_without_floats(v)))
                .collect(),
        ),
        other => other,
    }
}

fn toml_to_json(value: toml::Value) -> Json {
    match value {
        toml::Value::String(s) => Json::String(s),
        toml::Value::Integer(n) => Json::from(n),
        // Starlark gets no floats from the host: text keeps them exact.
        toml::Value::Float(f) => Json::String(f.to_string()),
        toml::Value::Boolean(b) => Json::Bool(b),
        toml::Value::Datetime(d) => Json::String(d.to_string()),
        toml::Value::Array(items) => Json::Array(items.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => {
            Json::Object(t.into_iter().map(|(k, v)| (k, toml_to_json(v))).collect())
        }
    }
}

impl Host for RegistryHost {
    fn call(
        &mut self,
        name: &str,
        args: Vec<Json>,
        kwargs: serde_json::Map<String, Json>,
        meter: &Meter<'_>,
    ) -> Result<Json, HostFault> {
        if self.apis.removed_at(name, self.api) {
            return Err(HostFault::Error(format!(
                "{name}() is not in api {}; it was removed from the Host API",
                self.api
            )));
        }
        match name {
            "repo_type" => {
                if self.phase != Phase::Load {
                    return Err(HostFault::Error(
                        "repo_type() is called once, at the top of the script".to_owned(),
                    ));
                }
                if !args.is_empty() {
                    return Err(HostFault::Error(
                        "repo_type() takes keyword arguments only".to_owned(),
                    ));
                }
                #[cfg(feature = "test-fixtures")]
                if let Some(name) = kwargs.get("name").and_then(Json::as_str) {
                    crate::stall::here(name);
                }
                // From here on the script's own api decides what it lacks
                // (until now the newest's did): N−1 keeps what N removed.
                if let Some(api) = kwargs
                    .get("api")
                    .and_then(Json::as_u64)
                    .filter(|a| self.apis.runs(*a))
                {
                    self.api = api;
                }
                if self.declared.replace(kwargs).is_some() {
                    return Err(HostFault::Error(
                        "repo_type() is called twice; a script defines one type".to_owned(),
                    ));
                }
                Ok(Json::Null)
            }
            "fail" => match args.as_slice() {
                // `ext.*` codes are the host's (ext.limit_exceeded, …): a
                // script cannot claim one, nor refuse with no code.
                [Json::String(code), _] if code.is_empty() || code.starts_with("ext.") => {
                    Err(HostFault::Error(format!(
                        "fail(): `{code}` is not a code a type may use; `ext.*` codes are the host's"
                    )))
                }
                [Json::String(code), Json::String(message)] if self.phase != Phase::Load => {
                    Err(HostFault::Fail {
                        code: code.clone(),
                        message: message.clone(),
                    })
                }
                _ => Err(HostFault::Error(
                    "fail(code, message) takes two strings, in a function".to_owned(),
                )),
            },
            n if n.starts_with("archive.") => {
                let Some(a) = self.archive.as_mut() else {
                    return Err(HostFault::Error(format!(
                        "{name}() is available only in validate and facts"
                    )));
                };
                let mut charge = ReadMeter(meter);
                match n {
                    "archive.list" => {
                        known_kwargs(n, &kwargs, &[])?;
                        if !args.is_empty() {
                            return Err(HostFault::Error(
                                "archive.list() takes no argument".into(),
                            ));
                        }
                        let Some(entries) = a.list(&mut charge)? else {
                            return Ok(Json::Null);
                        };
                        meter.charge(entries.iter().map(|e| e.path.len() as u64 + 64).sum())?;
                        Ok(Json::Array(
                            entries.iter().map(archive::Entry::to_json).collect(),
                        ))
                    }
                    "archive.entries" => {
                        known_kwargs(n, &kwargs, &["limit", "until", "inflate", "verify"])?;
                        if !args.is_empty() {
                            return Err(HostFault::Error(
                                "archive.entries() takes keyword arguments only".into(),
                            ));
                        }
                        let limit = opt_int(n, &kwargs, "limit")?
                            .map(|l| usize::try_from(l).unwrap_or(usize::MAX));
                        let until = match kwargs.get("until") {
                            None | Some(Json::Null) => None,
                            Some(Json::String(u)) => Some(u.clone()),
                            Some(_) => {
                                return Err(HostFault::Error(
                                    "archive.entries(): `until` must be a string".into(),
                                ));
                            }
                        };
                        let inflate =
                            opt_int(n, &kwargs, "inflate")?.unwrap_or(archive::MAX_UNPACKED);
                        // Story 10.1: `verify = True` reads every regular
                        // file to its end (sizes and CRCs as declared).
                        let verify = match kwargs.get("verify") {
                            None | Some(Json::Null) => false,
                            Some(Json::Bool(v)) => *v,
                            Some(_) => {
                                return Err(HostFault::Error(
                                    "archive.entries(): `verify` must be a bool".into(),
                                ));
                            }
                        };
                        let (entries, end) =
                            a.entries(limit, until.as_deref(), inflate, verify, &mut charge)?;
                        meter.charge(entries.iter().map(|e| e.path.len() as u64 + 64).sum())?;
                        Ok(serde_json::json!({
                            "entries": entries.iter().map(archive::Entry::to_json).collect::<Vec<_>>(),
                            "end": end,
                        }))
                    }
                    "archive.read" => {
                        known_kwargs(n, &kwargs, &["max", "inflate"])?;
                        let path = text_arg(n, &args)?;
                        let max = opt_int(n, &kwargs, "max")?;
                        let inflate =
                            opt_int(n, &kwargs, "inflate")?.unwrap_or(archive::MAX_UNPACKED);
                        match a.read_text(&path, max, inflate, &mut charge)? {
                            Some(text) => {
                                meter.charge(text.len() as u64)?;
                                Ok(Json::String(text))
                            }
                            None => Ok(Json::Null),
                        }
                    }
                    // Story 10.2: the upload as text (a one-file upload).
                    "archive.text" => {
                        known_kwargs(n, &kwargs, &["max"])?;
                        if !args.is_empty() {
                            return Err(HostFault::Error(
                                "archive.text() takes keyword arguments only".into(),
                            ));
                        }
                        let max = opt_int(n, &kwargs, "max")?;
                        match a.whole_text(max, &mut charge)? {
                            Some(text) => {
                                meter.charge(text.len() as u64)?;
                                Ok(Json::String(text))
                            }
                            None => Ok(Json::Null),
                        }
                    }
                    "archive.format" => {
                        known_kwargs(n, &kwargs, &[])?;
                        Ok(a.format_name()
                            .map_or(Json::Null, |f| Json::String(f.to_owned())))
                    }
                    "archive.sha256" => {
                        known_kwargs(n, &kwargs, &[])?;
                        let path = text_arg(n, &args)?;
                        Ok(a.sha256(&path, &mut charge)?
                            .map_or(Json::Null, Json::String))
                    }
                    "archive.git_tree_hash" => {
                        known_kwargs(n, &kwargs, &[])?;
                        let prefix = match args.as_slice() {
                            [] => String::new(),
                            [Json::String(p)] => p.clone(),
                            _ => {
                                return Err(HostFault::Error(
                                    "archive.git_tree_hash() takes one string".into(),
                                ));
                            }
                        };
                        Ok(a.git_tree_hash(&prefix, &mut charge)?
                            .map_or(Json::Null, Json::String))
                    }
                    other => Err(HostFault::Error(format!(
                        "there is no host function `{other}`"
                    ))),
                }
            }
            "parse.dcf" => {
                let t = text_arg(name, &args)?;
                charged(meter, t.len(), text::dcf(&t))
            }
            "parse.yaml_frontmatter" => {
                let t = text_arg(name, &args)?;
                charged(meter, t.len(), text::yaml_frontmatter(&t))
            }
            "semver.parse" => {
                let v = text_arg(name, &args)?;
                charged(meter, v.len(), versions::semver_parse(&v))
            }
            "semver.compare" => {
                let (a, b) = two_texts(name, &args)?;
                charged(meter, 0, versions::semver_compare(&a, &b))
            }
            "pep440.normalise" => {
                let v = text_arg(name, &args)?;
                charged(meter, v.len(), versions::pep440_normalise(&v))
            }
            "pep440.compare" => {
                let (a, b) = two_texts(name, &args)?;
                charged(meter, 0, versions::pep440_compare(&a, &b))
            }
            "sha256" => {
                let t = text_arg(name, &args)?;
                Ok(Json::String(hex::encode(sha2::Sha256::digest(
                    t.as_bytes(),
                ))))
            }
            "parse.toml" | "parse.json" => {
                let text = text_arg(name, &args)?;
                meter.charge(text.len() as u64 * PARSED_COST)?;
                // A TOML document's top table has no bracket of its own.
                let (parsed, outer) = if name == "parse.toml" {
                    let t = text.parse::<toml::Table>().ok();
                    (t.map(|t| toml_to_json(toml::Value::Table(t))), 0)
                } else {
                    let v = serde_json::from_str(&text).ok();
                    (v.map(json_without_floats), 1)
                };
                let parsed = parsed.unwrap_or(Json::Null);
                Ok(if nests_too_deep(&parsed, outer) {
                    Json::Null
                } else {
                    parsed
                })
            }
            "name.normalise" => {
                let raw = text_arg(name, &args)?;
                let Some(rule) = &self.names else {
                    return Err(HostFault::Error(
                        "name.normalise() is not available while loading".into(),
                    ));
                };
                Ok(rule.normalise(&raw).map_or(Json::Null, Json::String))
            }
            // Code review 10.1 F285: the key under which two names are
            // one file on a case- and normalisation-insensitive file
            // system (APFS, NTFS): NFC, Unicode lowercase, NFC again.
            "name.fold" => {
                let t = text_arg(name, &args)?;
                meter.charge(t.len() as u64 * 4)?;
                Ok(Json::String(fold(&t)))
            }
            other => Err(HostFault::Error(format!(
                "there is no host function `{other}`"
            ))),
        }
    }
}

/// `name.fold`: NFC, Unicode lowercase, NFC again (code review 10.1 F285).
pub(crate) fn fold(text: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let lower: String = text.nfc().collect::<String>().to_lowercase();
    lower.nfc().collect()
}

#[cfg(test)]
mod tests {
    /// Code review 10.1 F285: the two forms of `é`, and letter case, fold
    /// to one key; other names stay apart.
    #[test]
    fn fold_joins_case_and_normalisation_forms() {
        assert_eq!(super::fold("Caf\u{e9}"), super::fold("cafe\u{301}"));
        assert_eq!(super::fold("CAFE\u{301}/X"), "caf\u{e9}/x");
        assert_ne!(super::fold("cafe"), super::fold("caf\u{e9}"));
    }
}
