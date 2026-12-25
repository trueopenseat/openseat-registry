//! Text from outside, made fit to be stored and shown.

/// `text` as one line of at most `most` characters: control characters
/// (Postgres stores no NUL, and a terminal obeys the others), line and
/// paragraph separators, and the invisible characters that change the
/// order or the look of what is around them are spaces.
pub fn one_line(text: &str, most: usize) -> String {
    let unfit = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
            )
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
    };
    text.chars()
        .take(most)
        .map(|c| if unfit(c) { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_terminal_or_a_store_does_not_take_is_a_space() {
        assert_eq!(
            one_line(
                "a\0b\u{1b}[31mc\nd\r\u{85}e\u{202e}f\u{2066}g\u{200f}h\u{2028}i",
                100
            ),
            "a b [31mc d  e f g h i"
        );
        assert_eq!(one_line("Zoë `x/y` ünd 日本", 100), "Zoë `x/y` ünd 日本");
        assert_eq!(one_line(&"é".repeat(10), 3), "ééé");
    }
}
