//! The host functions of Host API v1 (ADR-003), as this spike has them.

use crate::archive;
use crate::manifest::NameRule;
use openseat_starlark_host::{Host, HostFault, Json, Meter};
use std::sync::Arc;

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
/// only in `validate` and `facts`: no cross-package reads.
pub struct RegistryHost {
    pub phase: Phase,
    pub archive: Option<Arc<[u8]>>,
    pub names: Option<NameRule>,
    /// What `repo_type(...)` declared (load only).
    pub declared: Option<serde_json::Map<String, Json>>,
}

impl RegistryHost {
    pub fn new(phase: Phase) -> Self {
        Self {
            phase,
            archive: None,
            names: None,
            declared: None,
        }
    }
}

fn text_arg(name: &str, args: &[Json]) -> Result<String, HostFault> {
    match args {
        [Json::String(s)] => Ok(s.clone()),
        _ => Err(HostFault::Error(format!("{name}() takes one string"))),
    }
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
            "archive.list" | "archive.read" => {
                let Some(bytes) = self.archive.as_deref() else {
                    return Err(HostFault::Error(format!(
                        "{name}() is available only in validate and facts"
                    )));
                };
                if name == "archive.list" {
                    if !args.is_empty() {
                        return Err(HostFault::Error("archive.list() takes no argument".into()));
                    }
                    let Some(entries) = archive::list(bytes) else {
                        return Ok(Json::Null);
                    };
                    meter.charge(entries.iter().map(|e| e.path.len() as u64 + 64).sum())?;
                    Ok(Json::Array(
                        entries.iter().map(archive::Entry::to_json).collect(),
                    ))
                } else {
                    let path = text_arg(name, &args)?;
                    match archive::read(bytes, &path) {
                        Some(text) => {
                            meter.charge(text.len() as u64)?;
                            Ok(Json::String(text))
                        }
                        None => Ok(Json::Null),
                    }
                }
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
            other => Err(HostFault::Error(format!(
                "there is no host function `{other}`"
            ))),
        }
    }
}
