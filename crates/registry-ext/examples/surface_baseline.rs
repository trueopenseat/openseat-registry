//! Review F9 (story 4.3): a pull request may not edit api-surface.json to
//! hide a removal. CI runs this on pull requests with the file at the
//! merge base and the file as the change leaves it; it fails on anything
//! the change removes or narrows within a recorded api
//! ([`registry_ext::surface::removals`]). Later the base becomes the file
//! at the last release tag.
//!
//! `cargo run -p registry-ext --example surface_baseline -- <base.json> <head.json>`

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [base, head] = args.as_slice() else {
        eprintln!("usage: surface_baseline <base.json> <head.json>");
        return ExitCode::FAILURE;
    };
    let read = |p: &str| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(p).expect("readable"))
            .expect("api-surface.json is JSON")
    };
    let problems = registry_ext::surface::removals(&read(base), &read(head));
    for p in &problems {
        eprintln!("FAIL {p}");
    }
    if problems.is_empty() {
        println!("ok: api-surface.json only grows from its base");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
