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

/// How deep a script may nest, as [`nesting`] counts it: at most 500
/// brackets, 250 lambdas, or 1000 of what counts once. A debug build takes
/// 20 KB of stack for a bracket, so 10 MB; the smallest stack is 64 MiB.
/// The room for run-time values rests on it too ([`crate::stack_for`]).
pub(crate) const MAX_NESTING: usize = 1000;

/// What a `lambda` counts: a chain of them makes as many functions at
/// once, which take the most stack of all values.
const LAMBDA: usize = 4;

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
    if let Some(at) = nesting(file_name, &text, &dialect) {
        let line = text[..at.min(text.len())].matches('\n').count() + 1;
        return Err(format!(
            "{file_name}:{line}: the script nests more than {MAX_NESTING} deep (brackets, indented blocks, `elif`s, and the operators, calls and lambdas of one expression count)"
        ));
    }
    AstModule::parse(file_name, text, &dialect).map_err(|e| crate::describe(&e))
}

/// Whether [`parse`] refuses `text` for its nesting.
#[cfg(test)]
pub(crate) fn too_deep(text: &str) -> bool {
    nesting("t.star", text, &dialect()).is_some()
}

/// One bracket that is open, or the statement itself. Every number is of
/// levels.
#[derive(Default)]
struct Open {
    /// What may nest since the last comma: `-`, `not`, `+`, `.`, a call.
    chain: usize,
    /// The `for`s of a comprehension, and what was before a comma that did
    /// not end it (one between the names of a `for`): until the bracket
    /// closes.
    clauses: usize,
    /// The `lambda`s, and what was before a comma between the parameters
    /// of one: until a comma that is after all of their parameters.
    lambdas: usize,
    /// How many `lambda`s still wait for the colon after their parameters.
    params: usize,
    /// Between a `for` and its `in`.
    names: bool,
    /// The deepest closed bracket since the last comma: an operator, `.`
    /// or call after it goes around it (`(x) + y` holds `(x)`).
    closed: usize,
    /// The deepest of what the commas ended.
    ended: usize,
}

impl Open {
    /// How deep the place is that the text has come to.
    fn here(&self) -> usize {
        self.chain + self.clauses + self.lambdas
    }

    /// How deep all of it is, its own level included.
    fn height(&self) -> usize {
        1 + (self.here() + self.closed).max(self.clauses + self.ended)
    }
}

/// Where `text` nests deeper than [`MAX_NESTING`], at most: each open
/// bracket, each indented block and each `elif` of an `if` that goes on is
/// a level, and so is every operator, `.`, call and keyword of the same
/// expression, whether it nests or not, on top of the deepest bracket
/// among its parts. A comma or a bracket's end closes what is before it,
/// but for a comma between the parameters of a `lambda` or the names of a
/// `for`. `None` when it does not, or when the text is no script further
/// on (the parser stops there too).
fn nesting(file_name: &str, text: &str, dialect: &Dialect) -> Option<usize> {
    let map = CodeMap::new(file_name.to_owned(), text.to_owned());
    let mut lexer = Lexer::new(text, dialect, map);
    // The `elif`s of the statement a block is in, for each block.
    let mut blocks: Vec<usize> = vec![0];
    let mut open: Vec<Open> = vec![Open::default()];
    // What `blocks` and `open` add up to.
    let mut deep = 0usize;
    // At the start of a line, where an `if` ends or goes on.
    let mut line = true;
    while let Some(Ok((at, token, _))) = lexer.next() {
        if matches!(token, Token::Comment(_)) {
            continue;
        }
        let ended = !matches!(
            token,
            Token::Newline | Token::Indent | Token::Dedent | Token::Elif | Token::Else
        );
        if line && ended {
            // Another statement: the `if` before it is over.
            let elifs = blocks.last_mut()?;
            deep -= *elifs;
            *elifs = 0;
        }
        line = matches!(token, Token::Newline | Token::Indent | Token::Dedent);
        let last = open.last_mut()?;
        match token {
            Token::Newline | Token::Semicolon | Token::Indent | Token::Dedent => {
                // A statement ends only outside brackets.
                deep -= open.drain(1..).map(|o| 1 + o.here()).sum::<usize>();
                deep -= open[0].here();
                open[0] = Open::default();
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
            Token::Comma if last.params > 0 => {
                last.lambdas += std::mem::take(&mut last.chain);
            }
            Token::Comma if last.names => {
                last.clauses += std::mem::take(&mut last.chain);
            }
            Token::Comma => {
                deep -= last.chain + last.lambdas;
                let clauses = last.clauses;
                last.ended = last.ended.max(last.here() + last.closed - clauses);
                last.chain = 0;
                last.lambdas = 0;
                last.closed = 0;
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
                    deep -= 1 + o.here();
                    let around = open.last_mut()?;
                    around.closed = around.closed.max(o.height());
                }
            }
            Token::Elif => {
                *blocks.last_mut()? += 1;
                deep += 1;
            }
            Token::Lambda => {
                last.lambdas += LAMBDA;
                last.params += 1;
                deep += LAMBDA;
            }
            Token::Colon => last.params = last.params.saturating_sub(1),
            Token::For => {
                last.clauses += 1;
                last.names = true;
                deep += 1;
            }
            Token::In if last.names => last.names = false,
            Token::Identifier(_)
            | Token::String(_)
            | Token::Bytes(_)
            | Token::Int(_)
            | Token::Float(_)
            | Token::Equal => {}
            _ => {
                last.chain += 1;
                deep += 1;
            }
        }
        if deep + open.last()?.closed > MAX_NESTING {
            return Some(at);
        }
    }
    None
}
