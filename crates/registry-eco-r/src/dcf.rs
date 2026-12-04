//! Debian control files as R writes them (`DESCRIPTION`, `PACKAGES`):
//! paragraphs of `Field: value` lines separated by blank lines, a line
//! starting with whitespace continuing the field before it. Parsing never
//! evaluates anything.

use std::collections::BTreeMap;

/// One paragraph: field → value, continuation lines joined by `\n`.
pub type Paragraph = BTreeMap<String, String>;

/// Why a document is not a control file: the line (1-based) and what is
/// wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DcfError {
    pub line: usize,
    pub problem: &'static str,
}

/// Whether `name` is a field name: printable ASCII without `:` or spaces,
/// not starting with `#` or `-`.
fn is_field(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['#', '-'])
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

/// Parses every paragraph of `text`.
pub fn parse(text: &str) -> Result<Vec<Paragraph>, DcfError> {
    let mut out = Vec::new();
    let mut cur = Paragraph::new();
    let mut last: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            last = None;
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let Some(field) = &last else {
                return Err(DcfError {
                    line: i + 1,
                    problem: "a continuation line with no field before it",
                });
            };
            let v = cur.entry(field.clone()).or_default();
            v.push('\n');
            v.push_str(line.trim());
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(DcfError {
                line: i + 1,
                problem: "a line that is neither `Field: value` nor a continuation",
            });
        };
        if !is_field(name) {
            return Err(DcfError {
                line: i + 1,
                problem: "a field name with spaces or punctuation it may not hold",
            });
        }
        if cur.contains_key(name) {
            return Err(DcfError {
                line: i + 1,
                problem: "a field given twice in one paragraph",
            });
        }
        cur.insert(name.to_owned(), value.trim().to_owned());
        last = Some(name.to_owned());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// A value on one line: runs of whitespace (continuation lines among
/// them) become one space.
pub fn one_line(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Writes one paragraph, `fields` first in their order, then nothing else;
/// fields without a value are left out. Ends with `\n`.
pub fn write(p: &BTreeMap<String, String>, fields: &[&str]) -> String {
    let mut out = String::new();
    for f in fields {
        if let Some(v) = p.get(*f).map(|v| one_line(v)).filter(|v| !v.is_empty()) {
            out.push_str(f);
            out.push_str(": ");
            out.push_str(&v);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paragraphs_fields_and_continuations() {
        let text = "Package: acmeutils\nVersion: 1.2.0\nImports: R6,\n    glue (>= 1.6)\n\n\nPackage: b\r\nVersion: 2\n";
        let ps = parse(text).unwrap();
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0]["Imports"], "R6,\nglue (>= 1.6)");
        assert_eq!(one_line(&ps[0]["Imports"]), "R6, glue (>= 1.6)");
        assert_eq!(ps[1]["Version"], "2");
        assert_eq!(
            write(&ps[0], &["Package", "Version", "Depends", "Imports"]),
            "Package: acmeutils\nVersion: 1.2.0\nImports: R6, glue (>= 1.6)\n"
        );
    }

    #[test]
    fn malformed_documents_name_the_line() {
        assert_eq!(parse("  indented\n").unwrap_err().line, 1);
        assert_eq!(parse("Package: a\nno colon here\n").unwrap_err().line, 2);
        assert_eq!(parse("Package: a\nPackage: b\n").unwrap_err().line, 2);
        assert_eq!(parse("Bad Field: x\n").unwrap_err().line, 1);
        assert_eq!(parse("").unwrap(), Vec::<Paragraph>::new());
    }
}
