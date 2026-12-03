//! The text parsers a script cannot write itself in reasonable ticks:
//! `parse.dcf` (Debian control files: R's `DESCRIPTION`, CRAN `PACKAGES`)
//! and `parse.yaml_frontmatter` (a Markdown file's `---` header, as Agent
//! Skills' `SKILL.md` has it). Each returns `None` on input it does not
//! take, so a type maps that to its own code.

use serde_json::{Map, Value};

/// Most nesting of a front-matter value.
const MAX_DEPTH: usize = 32;

/// `parse.dcf(text)`: the paragraphs of a Debian control file, each a dict
/// of field to value. A continuation line (starting with a space or tab)
/// joins its field's value with a newline, its surrounding blanks
/// stripped; a continuation of only `.` is an empty line. `None` when a line
/// is neither a field nor a continuation, a field repeats in a paragraph,
/// or a continuation has no field before it.
pub fn dcf(text: &str) -> Option<Value> {
    let mut paragraphs = Vec::new();
    let mut current = Map::new();
    let mut last: Option<String> = None;
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            if !current.is_empty() {
                paragraphs.push(Value::Object(std::mem::take(&mut current)));
            }
            last = None;
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let key = last.as_ref()?;
            let more = line.trim();
            let more = if more == "." { "" } else { more };
            if let Some(Value::String(v)) = current.get_mut(key) {
                v.push('\n');
                v.push_str(more);
            }
            continue;
        }
        let (key, value) = line.split_once(':')?;
        if key.is_empty() || key.contains(char::is_whitespace) || current.contains_key(key) {
            return None;
        }
        current.insert(key.to_owned(), Value::String(value.trim().to_owned()));
        last = Some(key.to_owned());
    }
    if !current.is_empty() {
        paragraphs.push(Value::Object(current));
    }
    Some(Value::Array(paragraphs))
}

/// `parse.yaml_frontmatter(text)`: `{"meta": dict, "body": text}` for a
/// document that starts with a `---` line and has a closing `---` (or
/// `...`) line; `None` without one, or when the header is not the YAML
/// subset this host reads.
///
/// The subset: block mappings and block sequences by indentation, flow
/// sequences of scalars (`[a, "b"]`), flow mappings of scalars
/// (`{a: 1}`), plain, single- and double-quoted scalars, literal (`|`) and
/// folded (`>`) block scalars, `#` comments. Every scalar is a string, so
/// no YAML type guessing (`no` stays `"no"`); `~`, `null` and an empty
/// value are `None`. Anchors, aliases, tags, directives, complex keys and
/// several documents are refused.
pub fn yaml_frontmatter(text: &str) -> Option<Value> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.split_inclusive('\n');
    let first = lines.next()?;
    if first.trim_end() != "---" {
        return None;
    }
    let mut header = Vec::new();
    let mut consumed = first.len();
    let mut closed = false;
    for l in lines {
        consumed += l.len();
        let t = l.trim_end();
        if t == "---" || t == "..." {
            closed = true;
            break;
        }
        header.push(t.to_owned());
    }
    if !closed {
        return None;
    }
    let lines: Vec<Line> = header
        .iter()
        .enumerate()
        .filter_map(|(raw, l)| {
            let content = strip_comment(l);
            if content.trim().is_empty() {
                return None;
            }
            let indent = content.len() - content.trim_start_matches(' ').len();
            Some(Line {
                indent,
                text: content.trim_start_matches(' ').to_owned(),
                raw,
            })
        })
        .collect();
    if lines.iter().any(|l| l.text.starts_with('\t')) {
        return None;
    }
    let meta = if lines.is_empty() {
        Value::Object(Map::new())
    } else {
        let mut p = Parser {
            lines: &lines,
            raw: &header,
            at: 0,
        };
        let v = p.block(lines[0].indent, 0)?;
        if p.at != lines.len() || !v.is_object() {
            return None;
        }
        v
    };
    let mut out = Map::new();
    out.insert("meta".to_owned(), meta);
    out.insert(
        "body".to_owned(),
        Value::String(text[consumed..].to_owned()),
    );
    Some(Value::Object(out))
}

struct Line {
    indent: usize,
    text: String,
    /// Its index in the header's raw lines.
    raw: usize,
}

/// The line without a trailing `# comment` (outside quotes). A quote
/// opens a quoted scalar only where a scalar starts (the line's start, or
/// after `: `, `- `, `[`, `{` or `,`): an apostrophe inside a plain
/// scalar (`it's`) is text. Inside double quotes a backslash escapes the
/// next character; inside single quotes `''` is an apostrophe.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev = ' ';
    // The last character before this one that is not a space.
    let mut last: Option<char> = None;
    for (i, c) in line.char_indices() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            // `''` is an apostrophe inside single quotes.
            Some('\'') if c == '\'' && line[i + 1..].starts_with('\'') => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if (c == '"' || c == '\'')
                && match last {
                    None => true,
                    Some(':' | '-') => prev == ' ',
                    Some('[' | '{' | ',') => true,
                    Some(_) => false,
                } =>
            {
                quote = Some(c);
            }
            None if c == '#' && (prev == ' ' || i == 0) => return line[..i].trim_end(),
            None => {}
        }
        prev = c;
        if c != ' ' {
            last = Some(c);
        }
    }
    line.trim_end()
}

struct Parser<'a> {
    lines: &'a [Line],
    raw: &'a [String],
    at: usize,
}

impl Parser<'_> {
    /// The block value whose lines are indented exactly `indent`.
    fn block(&mut self, indent: usize, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        let line = self.lines.get(self.at)?;
        if line.text == "-" || line.text.starts_with("- ") {
            self.sequence(indent, depth)
        } else {
            self.mapping(indent, depth)
        }
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Option<Value> {
        let mut items = Vec::new();
        while let Some(line) = self.lines.get(self.at) {
            if line.indent < indent {
                break;
            }
            if line.indent > indent || !(line.text == "-" || line.text.starts_with("- ")) {
                return None;
            }
            let rest = line.text[1..].trim_start().to_owned();
            self.at += 1;
            if rest.is_empty() {
                items.push(self.nested(indent, depth)?);
            } else if rest == "-" || rest.starts_with("- ") {
                // `- - a`: a sequence in a sequence's item is not read.
                return None;
            } else if (rest.contains(": ") || rest.ends_with(':')) && split_key(&rest).is_some() {
                // `- key: value` opens a mapping at the item's indent.
                let item_indent = indent + (line.text.len() - rest.len());
                let mut synthetic = vec![Line {
                    indent: item_indent,
                    text: rest,
                    raw: line.raw,
                }];
                while let Some(l) = self.lines.get(self.at) {
                    if l.indent <= indent {
                        break;
                    }
                    synthetic.push(Line {
                        indent: l.indent,
                        text: l.text.clone(),
                        raw: l.raw,
                    });
                    self.at += 1;
                }
                let mut p = Parser {
                    lines: &synthetic,
                    raw: self.raw,
                    at: 0,
                };
                let v = p.mapping(item_indent, depth + 1)?;
                if p.at != synthetic.len() {
                    return None;
                }
                items.push(v);
            } else {
                items.push(scalar(&rest)?);
            }
        }
        Some(Value::Array(items))
    }

    /// The value of a key or item whose text ended at the colon or dash:
    /// a more-indented block, or `None` when there is none.
    fn nested(&mut self, indent: usize, depth: usize) -> Option<Value> {
        match self.lines.get(self.at) {
            Some(l) if l.indent > indent => self.block(l.indent, depth + 1),
            // A sequence may sit at its key's own indent.
            Some(l) if l.indent == indent && (l.text == "-" || l.text.starts_with("- ")) => {
                Some(Value::Null)
            }
            _ => Some(Value::Null),
        }
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Option<Value> {
        let mut map = Map::new();
        while let Some(line) = self.lines.get(self.at) {
            if line.indent < indent {
                break;
            }
            if line.indent > indent {
                return None;
            }
            let (key, rest) = split_key(&line.text)?;
            if map.contains_key(&key) {
                return None;
            }
            self.at += 1;
            let value = match rest.as_str() {
                "" => match self.lines.get(self.at) {
                    Some(l) if l.indent > indent => self.block(l.indent, depth + 1)?,
                    Some(l)
                        if l.indent == indent && (l.text == "-" || l.text.starts_with("- ")) =>
                    {
                        self.sequence(indent, depth + 1)?
                    }
                    _ => Value::Null,
                },
                r if r.starts_with('|') || r.starts_with('>') => self.block_scalar(r, indent)?,
                r => scalar(r)?,
            };
            map.insert(key, value);
        }
        Some(Value::Object(map))
    }

    /// A literal or folded block scalar after `key: |` / `key: >`.
    fn block_scalar(&mut self, header: &str, indent: usize) -> Option<Value> {
        let folded = header.starts_with('>');
        let chomp = &header[1..];
        if !matches!(chomp, "" | "-" | "+") {
            return None;
        }
        // Raw lines keep blank lines and `#` inside the text.
        let start_raw = self.lines[self.at - 1].raw;
        let mut body: Vec<&str> = Vec::new();
        let mut block_indent = None;
        let mut taken = 0;
        for r in &self.raw[start_raw + 1..] {
            if r.trim().is_empty() {
                body.push("");
                continue;
            }
            let ind = r.len() - r.trim_start_matches(' ').len();
            if ind <= indent {
                break;
            }
            let bi = *block_indent.get_or_insert(ind);
            if ind < bi {
                return None;
            }
            body.push(&r[bi..]);
            taken += 1;
        }
        // Trailing blank lines are kept only with `+` (keep).
        let trailing = body.iter().rev().take_while(|l| l.is_empty()).count();
        // Skip the parsed lines the block scalar covered.
        let mut skipped = 0;
        while skipped < taken {
            let l = self.lines.get(self.at)?;
            if l.indent <= indent {
                break;
            }
            self.at += 1;
            skipped += 1;
        }
        while body.last() == Some(&"") {
            body.pop();
        }
        let mut text = if folded {
            let mut out = String::new();
            for (i, l) in body.iter().enumerate() {
                if i > 0 {
                    out.push(if l.is_empty() || body[i - 1].is_empty() {
                        '\n'
                    } else {
                        ' '
                    });
                }
                out.push_str(l);
            }
            out
        } else {
            body.join("\n")
        };
        if chomp != "-" && !text.is_empty() {
            text.push('\n');
        }
        if chomp == "+" {
            for _ in 0..trailing {
                text.push('\n');
            }
        }
        Some(Value::String(text))
    }
}

/// `key: rest` of a mapping line; the key plain or quoted.
fn split_key(text: &str) -> Option<(String, String)> {
    if text.starts_with(['&', '*', '!', '?', '%', '@', '`', '[', '{', '|', '>'])
        || text == "-"
        || text.starts_with("- ")
    {
        return None;
    }
    let (key, rest) = if let Some(q) = text.strip_prefix('"') {
        let end = q.find('"')?;
        (q[..end].to_owned(), q[end + 1..].strip_prefix(':')?)
    } else if let Some(q) = text.strip_prefix('\'') {
        let end = q.find('\'')?;
        (q[..end].to_owned(), q[end + 1..].strip_prefix(':')?)
    } else {
        let i = text
            .match_indices(':')
            .find(|(i, _)| text[i + 1..].is_empty() || text[i + 1..].starts_with(' '))?
            .0;
        (text[..i].trim().to_owned(), &text[i + 1..])
    };
    if key.is_empty() {
        return None;
    }
    Some((key, rest.trim().to_owned()))
}

/// A one-line value: a quoted or plain scalar, or a flow collection of
/// scalars.
fn scalar(text: &str) -> Option<Value> {
    let t = text.trim();
    if t.starts_with(['&', '*', '!', '%', '@', '`']) {
        return None;
    }
    if let Some(inner) = t.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        if inner.trim().is_empty() {
            return Some(Value::Array(Vec::new()));
        }
        return split_flow(inner)?
            .iter()
            .map(|p| scalar(p))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array);
    }
    if let Some(inner) = t.strip_prefix('{') {
        let inner = inner.strip_suffix('}')?;
        let mut map = Map::new();
        if inner.trim().is_empty() {
            return Some(Value::Object(map));
        }
        for part in split_flow(inner)? {
            let (k, v) = split_key(part.trim())?;
            if map.insert(k, scalar(&v)?).is_some() {
                return None;
            }
        }
        return Some(Value::Object(map));
    }
    if let Some(q) = t.strip_prefix('"') {
        let q = q.strip_suffix('"')?;
        return unescape_double(q).map(Value::String);
    }
    if let Some(q) = t.strip_prefix('\'') {
        let q = q.strip_suffix('\'')?;
        if q.replace("''", "").contains('\'') {
            return None;
        }
        return Some(Value::String(q.replace("''", "'")));
    }
    if t.is_empty() || t == "~" || t == "null" || t == "Null" || t == "NULL" {
        return Some(Value::Null);
    }
    if t.starts_with(['[', ']', '{', '}', '|', '>']) || t.contains(": ") {
        return None;
    }
    Some(Value::String(t.to_owned()))
}

/// Splits a flow collection's inside at top-level commas.
fn split_flow(inner: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut quote: Option<char> = None;
    let mut start = 0;
    for (i, c) in inner.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '[' || c == '{' => return None,
            None if c == ',' => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            None => {}
        }
    }
    if quote.is_some() {
        return None;
    }
    let last = &inner[start..];
    if !last.trim().is_empty() {
        parts.push(last);
    }
    Some(parts)
}

/// The character of the next `digits` hex digits (`\x`, `\u`, `\U`).
fn hex_char(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<char> {
    let hex: String = chars.take(digits).collect();
    if hex.len() != digits {
        return None;
    }
    char::from_u32(u32::from_str_radix(&hex, 16).ok()?)
}

fn unescape_double(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '/' => out.push('/'),
                '0' => out.push('\0'),
                'r' => out.push('\r'),
                'b' => out.push('\u{8}'),
                'e' => out.push('\u{1b}'),
                ' ' => out.push(' '),
                'x' => out.push(hex_char(&mut chars, 2)?),
                'u' => out.push(hex_char(&mut chars, 4)?),
                'U' => out.push(hex_char(&mut chars, 8)?),
                _ => return None,
            },
            c => out.push(c),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dcf_reads_paragraphs_and_continuations() {
        let t = "Package: demo\nVersion: 1.0\nDescription: One line\n  and more.\n  .\n  After a blank.\n\nPackage: b\n";
        assert_eq!(
            dcf(t).unwrap(),
            json!([
                {"Package": "demo", "Version": "1.0", "Description": "One line\nand more.\n\nAfter a blank."},
                {"Package": "b"}
            ])
        );
        assert_eq!(dcf("  orphan\n"), None);
        assert_eq!(dcf("A: 1\nA: 2\n"), None);
        assert_eq!(dcf("no colon here\n"), None);
    }

    fn meta(header: &str) -> Option<serde_json::Value> {
        yaml_frontmatter(&format!("---\n{header}---\n")).map(|v| v["meta"].clone())
    }

    #[test]
    fn quotes_and_comments_as_yaml_reads_them() {
        // An apostrophe inside a plain scalar opens no quote.
        assert_eq!(
            meta("description: don't do this # note\n").unwrap(),
            json!({"description": "don't do this"})
        );
        // An escaped double quote does not close the scalar.
        assert_eq!(
            meta("a: \"x \\\" # y\" # z\n").unwrap(),
            json!({"a": "x \" # y"})
        );
        // `''` inside single quotes is an apostrophe.
        assert_eq!(
            meta("a: 'it''s # here' # gone\n").unwrap(),
            json!({"a": "it's # here"})
        );
        // A quoted item with a colon is a scalar, not a mapping.
        assert_eq!(
            meta("l:\n- \"a: b\"\n- c\n").unwrap(),
            json!({"l": ["a: b", "c"]})
        );
        // A sequence nested in an item is not read as text.
        assert_eq!(meta("l:\n- - a\n"), None);
    }

    #[test]
    fn keep_chomping_and_escapes() {
        assert_eq!(
            meta("a: |+\n  x\n\n\nb: 1\n").unwrap(),
            json!({"a": "x\n\n\n", "b": "1"})
        );
        assert_eq!(
            meta("a: |\n  x\n\n\nb: 1\n").unwrap(),
            json!({"a": "x\n", "b": "1"})
        );
        assert_eq!(
            meta("a: \"caf\\u00e9 \\x41\\r\"\n").unwrap(),
            json!({"a": "café A\r"})
        );
        assert_eq!(meta("a: \"\\u00\"\n"), None);
    }

    #[test]
    fn front_matter_subset() {
        let t = "---\nname: pdf-tools\ndescription: \"Reads PDFs: fast\"\nallowed-tools: [Read, 'Bash']\nmetadata:\n  version: 1.2\n  tags:\n    - a\n    - b\nlong: |\n  line one\n  line two\nempty:\n# a comment\n---\n# Body\n";
        let v = yaml_frontmatter(t).unwrap();
        assert_eq!(
            v,
            json!({
                "meta": {
                    "name": "pdf-tools",
                    "description": "Reads PDFs: fast",
                    "allowed-tools": ["Read", "Bash"],
                    "metadata": {"version": "1.2", "tags": ["a", "b"]},
                    "long": "line one\nline two\n",
                    "empty": null,
                },
                "body": "# Body\n",
            })
        );
        assert_eq!(yaml_frontmatter("no header\n"), None);
        assert_eq!(yaml_frontmatter("---\nname: x\n"), None, "unclosed");
        assert_eq!(yaml_frontmatter("---\na: &x 1\n---\n"), None, "anchors");
        assert_eq!(
            yaml_frontmatter("---\na: 1\n  b: 2\n---\n"),
            None,
            "bad indent"
        );
        let items = yaml_frontmatter("---\nlist:\n- name: a\n  v: 1\n- name: b\n---\n").unwrap();
        assert_eq!(
            items["meta"]["list"],
            json!([{"name": "a", "v": "1"}, {"name": "b"}])
        );
    }
}
