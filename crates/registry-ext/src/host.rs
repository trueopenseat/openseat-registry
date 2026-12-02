//! The host functions of Host API v1 (ADR-003), as this spike has them.

use crate::archive;
use crate::manifest::NameRule;
use openseat_starlark_host::{Host, HostFault, Json, Meter};
use std::sync::Arc;

/// Parsed values take more room than their text; charge this many times
/// the text (the Hub's factor).
const PARSED_COST: u64 = 4;

/// How deep parsed brackets may nest (the parsers recurse).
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

fn nests_too_deep(text: &str) -> bool {
    let mut depth = 0usize;
    for b in text.bytes() {
        match b {
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_NESTING {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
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
                if nests_too_deep(&text) {
                    return Ok(Json::Null);
                }
                Ok(if name == "parse.toml" {
                    text.parse::<toml::Table>()
                        .map(|t| toml_to_json(toml::Value::Table(t)))
                        .unwrap_or(Json::Null)
                } else {
                    serde_json::from_str(&text).unwrap_or(Json::Null)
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
