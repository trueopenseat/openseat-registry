//! What TOML text from outside can take memory for, known before it is
//! parsed. (Tarballs: `openseat_archive`.)

/// What parsing TOML text can take memory for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Toml {
    /// The parts the parser cuts the text into before it reads any: each
    /// sign, line end and run of blanks or of other characters is one
    /// (those in strings and comments count too, though they are none).
    pub tokens: usize,
    /// How many tables and arrays there can be: each needs a `.`, `[` or
    /// `{`, and takes hundreds of bytes.
    pub tables: usize,
}

impl Toml {
    pub(crate) fn of(text: &str) -> Self {
        let (mut tokens, mut tables) = (0, 0);
        // 0: a sign, never one with its neighbour; 1: blanks; 2: the rest.
        let mut last = 0;
        for b in text.bytes() {
            let kind = match b {
                b'.' | b'[' | b'{' => {
                    tables += 1;
                    0
                }
                b'=' | b',' | b']' | b'}' | b'"' | b'\'' | b'#' | b'\r' | b'\n' => 0,
                b' ' | b'\t' => 1,
                _ => 2,
            };
            tokens += usize::from(kind == 0 || kind != last);
            last = kind;
        }
        Self { tokens, tables }
    }

    /// Refuses more than `most`.
    pub(crate) fn within(self, most: Self) -> Result<(), String> {
        if self.tokens > most.tokens {
            return Err(format!("it has more than {} parts", most.tokens));
        }
        if self.tables > most.tables {
            return Err(format!("it holds more than {} tables", most.tables));
        }
        Ok(())
    }
}

/// TOML text of at most `most`.
pub(crate) fn toml(text: &str, most: Toml) -> Result<toml::Table, String> {
    Toml::of(text).within(most)?;
    parse(text)
}

pub(crate) fn parse(text: &str) -> Result<toml::Table, String> {
    text.parse()
        .map_err(|e: toml::de::Error| e.message().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_needs_a_sign_and_a_value_two_tokens() {
        let at = |t: &str| (Toml::of(t).tokens, Toml::of(t).tables);
        assert_eq!(at("a = 1\n"), (6, 0));
        assert_eq!(at("a.b.c={d=[1,2]}"), (15, 4));
        assert_eq!(at("]}]}"), (4, 0));
        assert_eq!(at("a a a "), (6, 0));
        assert_eq!(at("\"\"\"\""), (4, 0));
        let most = Toml {
            tokens: 6,
            tables: 0,
        };
        assert!(toml("a = 1\n", most).is_ok());
        assert!(toml("a = 1\n\n", most).is_err());
        assert!(toml("a.b=1", most).is_err());
    }
}
