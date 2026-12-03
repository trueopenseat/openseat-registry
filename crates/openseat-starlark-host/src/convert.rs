//! Copies values out of a script's heap as JSON, within bounds (the Hub's
//! `value_to_json`).

use starlark::values::dict::DictRef;
use starlark::values::list::ListRef;
use starlark::values::structs::StructRef;
use starlark::values::tuple::TupleRef;
use starlark::values::{UnpackValue, Value};

/// How deep a value may nest.
const MAX_DEPTH: usize = 32;

/// Why a value could not be copied out.
#[derive(Debug)]
pub(crate) enum Refused {
    /// Larger than the budget: a limit.
    Size(String),
    /// Not a JSON value (a float, a function, a non-string key, an integer
    /// beyond 64 bits, deeper than allowed): the script returned the wrong
    /// shape.
    Shape(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Size(m) | Refused::Shape(m) => f.write_str(m),
        }
    }
}

pub(crate) struct Budget {
    nodes: usize,
    text: usize,
    max_nodes: usize,
    max_text: usize,
}

impl Budget {
    pub(crate) fn new(nodes: usize, text: usize) -> Self {
        Self {
            nodes,
            text,
            max_nodes: nodes,
            max_text: text,
        }
    }

    fn node(&mut self) -> Result<(), Refused> {
        self.nodes = self
            .nodes
            .checked_sub(1)
            .ok_or_else(|| Refused::Size(format!("has more than {} parts", self.max_nodes)))?;
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<String, Refused> {
        self.text = self.text.checked_sub(text.len()).ok_or_else(|| {
            Refused::Size(format!("holds more than {} bytes of text", self.max_text))
        })?;
        Ok(text.to_owned())
    }
}

pub(crate) fn to_json(
    value: Value<'_>,
    depth: usize,
    budget: &mut Budget,
) -> Result<serde_json::Value, Refused> {
    use serde_json::Value as Json;
    if depth > MAX_DEPTH {
        return Err(Refused::Shape(format!(
            "is nested more than {MAX_DEPTH} deep"
        )));
    }
    budget.node()?;
    if value.is_none() {
        return Ok(Json::Null);
    }
    if let Some(b) = value.unpack_bool() {
        return Ok(Json::Bool(b));
    }
    if let Some(text) = value.unpack_str() {
        return Ok(Json::String(budget.text(text)?));
    }
    if value.get_type() == "int" {
        return match i64::unpack_value(value) {
            Ok(Some(n)) => Ok(Json::from(n)),
            _ => Err(Refused::Shape(
                "holds an integer that is too large".to_owned(),
            )),
        };
    }
    if let Some(list) = ListRef::from_value(value) {
        return list
            .iter()
            .map(|item| to_json(item, depth + 1, budget))
            .collect::<Result<Vec<_>, _>>()
            .map(Json::Array);
    }
    if let Some(tuple) = TupleRef::from_value(value) {
        return tuple
            .iter()
            .map(|item| to_json(item, depth + 1, budget))
            .collect::<Result<Vec<_>, _>>()
            .map(Json::Array);
    }
    if let Some(dict) = DictRef::from_value(value) {
        let mut object = serde_json::Map::new();
        for (key, item) in dict.iter() {
            let key = key.unpack_str().ok_or_else(|| {
                Refused::Shape(format!("has a dict key of type {}", key.get_type()))
            })?;
            object.insert(budget.text(key)?, to_json(item, depth + 1, budget)?);
        }
        return Ok(Json::Object(object));
    }
    if let Some(fields) = StructRef::from_value(value) {
        let mut object = serde_json::Map::new();
        for (key, item) in fields.iter() {
            object.insert(
                budget.text(key.as_str())?,
                to_json(item, depth + 1, budget)?,
            );
        }
        return Ok(Json::Object(object));
    }
    Err(Refused::Shape(format!(
        "holds a value of type {}",
        value.get_type()
    )))
}
