//! The one place a script's text is parsed.
//!
//! The parser, the compiler and the evaluator of `starlark` recurse over a
//! script's syntax tree, and so does freeing it: a few thousand brackets
//! overflow a stack, which ends the process. So a script's nesting is
//! counted first, from its tokens and without recursion, and one that
//! nests deeper than [`MAX_NESTING`] is refused like any other that does
//! not parse.

use starlark::codemap::CodeMap;
use starlark::syntax::{AstModule, Dialect, DialectTypes};
use starlark_syntax::lexer::{Lexer, Token};

/// How deep a script may nest, as [`nesting`] counts it: at most 100
/// brackets, or 200 of what counts once. In a debug build an evaluation's
/// stack holds at least 400 brackets and 800 of the others.
pub(crate) const MAX_NESTING: usize = 200;

/// Starlark without `load`, types or f-strings (the Hub's dialect).
fn dialect() -> Dialect {
    Dialect {
        enable_def: true,
        enable_lambda: true,
        enable_load: false,
        enable_keyword_only_arguments: true,
        enable_positional_only_arguments: false,
        enable_types: DialectTypes::Disable,
        enable_load_reexport: false,
        enable_top_level_stmt: false,
        enable_f_strings: false,
        ..Dialect::Standard
    }
}

/// Parses a script. `Err` says why it is none.
pub(crate) fn parse(file_name: &str, text: String) -> Result<AstModule, String> {
    let dialect = dialect();
    if let Some(at) = nesting(file_name, &text, &dialect, MAX_NESTING) {
        let line = text[..at.min(text.len())].matches('\n').count() + 1;
        return Err(format!(
            "{file_name}:{line}: the script nests more than {MAX_NESTING} deep (brackets, indented blocks, `elif`s and the operators of one expression count)"
        ));
    }
    AstModule::parse(file_name, text, &dialect).map_err(|e| crate::describe(&e))
}

/// One bracket that is open, or the statement itself.
#[derive(Default)]
struct Open {
    /// What may nest since the last comma: `-`, `not`, `+`, `.`, a call.
    chain: usize,
    /// What goes on past a comma: a `lambda` over its parameters, a `for`
    /// over its names.
    kept: usize,
}

/// Where `text` nests deeper than `most`, at most: each open bracket, each
/// indented block and each `elif` is a level, and so is every operator,
/// `.`, call and keyword that comes before in the same expression, whether
/// it nests or not. `None` when it does not, or when the text is no script
/// further on (the parser stops there too).
fn nesting(file_name: &str, text: &str, dialect: &Dialect, most: usize) -> Option<usize> {
    let map = CodeMap::new(file_name.to_owned(), text.to_owned());
    let mut lexer = Lexer::new(text, dialect, map);
    // The `elif`s of the statement a block is in, for each block.
    let mut blocks: Vec<usize> = vec![0];
    let mut open: Vec<Open> = vec![Open::default()];
    // What `blocks` and `open` add up to.
    let mut deep = 0usize;
    let mut starts = true;
    while let Some(Ok((at, token, _))) = lexer.next() {
        if matches!(token, Token::Comment(_)) {
            continue;
        }
        let starting = std::mem::replace(&mut starts, false);
        let last = open.last_mut()?;
        match token {
            Token::Newline | Token::Semicolon | Token::Indent | Token::Dedent => {
                // A statement ends only outside brackets.
                deep -= open.drain(1..).map(|o| 1 + o.chain + o.kept).sum::<usize>();
                deep -= open[0].chain + open[0].kept;
                open[0] = Open::default();
                starts = true;
                if matches!(token, Token::Indent) {
                    blocks.push(0);
                    deep += 1;
                } else if matches!(token, Token::Dedent)
                    && blocks.len() > 1
                    && let Some(elifs) = blocks.pop()
                {
                    deep -= 1 + elifs;
                }
            }
            Token::Comma => {
                deep -= last.chain;
                last.chain = 0;
            }
            Token::OpeningRound | Token::OpeningSquare | Token::OpeningCurly => {
                // A level of its own, and a call or an index of what is
                // before it.
                last.chain += 1;
                open.push(Open::default());
                deep += 2;
            }
            Token::ClosingRound | Token::ClosingSquare | Token::ClosingCurly => {
                if open.len() > 1
                    && let Some(o) = open.pop()
                {
                    deep -= 1 + o.chain + o.kept;
                }
            }
            Token::Elif => {
                *blocks.last_mut()? += 1;
                deep += 1;
            }
            // Another `if` statement: its `elif`s are its own.
            Token::If if starting => {
                let elifs = blocks.last_mut()?;
                deep -= *elifs;
                *elifs = 0;
            }
            Token::Lambda | Token::For => {
                last.kept += 1;
                deep += 1;
            }
            Token::Identifier(_)
            | Token::String(_)
            | Token::Bytes(_)
            | Token::Int(_)
            | Token::Float(_)
            | Token::Colon
            | Token::Equal => {}
            _ => {
                last.chain += 1;
                deep += 1;
            }
        }
        if deep > most {
            return Some(at);
        }
    }
    None
}
