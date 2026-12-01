//! Continuation gate (`31fd`): user callbacks are synchronous, so no window,
//! RTL or callback-owner code may suspend a syscall on a callback, and the
//! retired continuation machinery may not come back. Scans `src/` source text
//! with comments and string literals removed.
use std::{fs, path::{Path, PathBuf}};

/// Retired continuation machinery: any mention in code fails.
const RETIRED: &[&str] = &["nt_callback::Completion", "Completion::NONE", "nt_callback_stack", "begin_wndproc_callback", "send_resumable_current"];
/// Trees where `STATUS_PENDING` could only mean a suspended callback.
const CALLBACK_TREES: &[&str] = &["nt_window", "nt_wine_window", "nt_rtl", "nt_user_callback"];
/// Files in those trees whose `STATUS_PENDING` is NT semantics, not a callback suspension.
const PENDING_ALLOWED: &[(&str, &str)] = &[
    ("nt_rtl.rs", "RtlRunOnceBeginInitialize answers STATUS_PENDING to the thread that wins initialisation; run_once_execute_once_x86 still redirects the user frame to the InitOnce routine (reported, not on the sync owner)"),
];

fn src() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("src") }

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() { files(&path, out); } else if path.extension().is_some_and(|e| e == "rs") { out.push(path); }
    }
}

/// Source with `//` and `/* */` comments and string/char literal bodies blanked; lines kept.
fn code(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' { i += 1; }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) { if b[i] == b'\n' { out.push('\n'); } i += 1; }
            i += 2;
        } else if c == b'\'' && (b.get(i + 2) == Some(&b'\'') || b.get(i + 1) == Some(&b'\\')) {
            // A char literal ('"', '\'' or '\u{..}'); a lifetime never matches.
            let end = if b[i + 1] == b'\\' { b[i + 3..].iter().position(|&x| x == b'\'').map_or(b.len(), |p| i + 4 + p) } else { i + 3 };
            out.push_str("' '"); i = end;
        } else if c == b'"' {
            out.push('"'); i += 1;
            while i < b.len() && b[i] != b'"' { if b[i] == b'\\' { i += 1; } else if b[i] == b'\n' { out.push('\n'); } i += 1; }
            out.push('"'); i += 1;
        } else { out.push(c as char); i += 1; }
    }
    out
}

fn word_at(line: &str, word: &str) -> bool {
    line.match_indices(word).any(|(at, _)| {
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        !line[..at].chars().next_back().is_some_and(ident) && !line[at + word.len()..].chars().next().is_some_and(ident)
    })
}

/// Every violation under `root`, as `path:line: rule`.
fn violations(root: &Path) -> Vec<String> {
    let mut all = Vec::new();
    files(root, &mut all);
    all.sort();
    let mut hits = Vec::new();
    for path in all {
        let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        let text = code(&fs::read_to_string(&path).unwrap());
        let tree = CALLBACK_TREES.iter().any(|t| rel == format!("{t}.rs") || rel.starts_with(&format!("{t}/")));
        let allowed = PENDING_ALLOWED.iter().any(|(file, _)| rel == *file);
        for (n, line) in text.lines().enumerate() {
            for token in RETIRED { if line.contains(token) { hits.push(format!("{rel}:{}: retired `{token}`", n + 1)); } }
            // The retired continuation record, imported or stubbed under its owner's name.
            if word_at(line, "Completion") && (line.contains("nt_callback::{") || line.contains("mod nt_callback")) {
                hits.push(format!("{rel}:{}: continuation `nt_callback` `Completion`", n + 1));
            }
            if tree && !allowed && word_at(line, "STATUS_PENDING") { hits.push(format!("{rel}:{}: callback suspension `STATUS_PENDING`", n + 1)); }
        }
    }
    hits
}

#[test]
fn no_callback_continuation_control_flow_in_src() {
    let hits = violations(&src());
    assert!(hits.is_empty(), "continuation control flow (31fd: callbacks are synchronous):\n{}", hits.join("\n"));
}

#[test]
fn allowed_pending_files_exist_and_carry_a_reason() {
    for (file, reason) in PENDING_ALLOWED {
        assert!(src().join(file).is_file(), "stale allowance {file}");
        assert!(reason.len() > 20, "allowance {file} needs a reason");
    }
}

#[test]
fn the_scanner_sees_code_and_ignores_comments_and_strings() {
    let text = code("let a = STATUS_PENDING; // STATUS_PENDING\nlet b = \"STATUS_PENDING\"; /* nt_callback_stack */ c");
    assert!(word_at(text.lines().next().unwrap(), "STATUS_PENDING"));
    assert_eq!(text.matches("STATUS_PENDING").count(), 1);
    assert!(!text.contains("nt_callback_stack"));
    assert!(!word_at("STATUS_PENDING_OUTPUT", "STATUS_PENDING"));
    let text = code("if c == '\"' || c == '\\'' { x::<'a>(); } STATUS_PENDING");
    assert!(word_at(&text, "STATUS_PENDING"), "char literals do not open a string: {text}");
}
