//! Test builds only: stalls the load of one type, as a machine does that
//! leaves its thread without a CPU. The load has begun and does nothing
//! wrong; time passes.

use std::sync::Mutex;
use std::time::Duration;

static NEXT: Mutex<Vec<(String, Duration)>> = Mutex::new(Vec::new());

/// The next load of a script declaring the type `name` stands still for
/// `time` in the middle.
pub fn next_load(name: &str, time: Duration) {
    let mut next = NEXT.lock().unwrap_or_else(|p| p.into_inner());
    next.push((name.to_owned(), time));
}

pub(crate) fn here(name: &str) {
    let mut next = NEXT.lock().unwrap_or_else(|p| p.into_inner());
    let Some(i) = next.iter().position(|(n, _)| n == name) else {
        return;
    };
    let (_, time) = next.remove(i);
    drop(next);
    std::thread::sleep(time);
}
