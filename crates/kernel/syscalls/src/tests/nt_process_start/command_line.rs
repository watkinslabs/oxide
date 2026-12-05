use super::command_line::*;
use alloc::{string::String, vec, vec::Vec};

fn line(args: &[&str]) -> String { build(&args.iter().map(|arg| String::from(*arg)).collect::<Vec<_>>()).unwrap() }

#[test]
fn the_image_is_always_quoted_and_plain_arguments_are_not() {
    assert_eq!(line(&[r"C:\windows\system32\notepad.exe"]), r#""C:\windows\system32\notepad.exe""#);
    assert_eq!(line(&[r"C:\a.exe", "-x", "b"]), r#""C:\a.exe" -x b"#);
}

#[test]
fn spaces_empties_quotes_and_trailing_backslashes_are_escaped_to_round_trip() {
    assert_eq!(line(&["a", "x y"]), r#""a" "x y""#);
    assert_eq!(line(&["a", ""]), r#""a" """#);
    assert_eq!(line(&["a", r#"say "hi""#]), r#""a" "say \"hi\"""#);
    assert_eq!(line(&["a", r#"q"x"#]), r#""a" q\"x"#);
    assert_eq!(line(&["a", r#"\""#]), r#""a" \\\""#);
    assert_eq!(line(&["a", r"x \"]), r#""a" "x \\""#);
    assert_eq!(line(&["a", r"a\b"]), r#""a" a\b"#);
}

#[test]
fn a_command_line_at_the_limit_is_refused() {
    let long = String::from_utf8(vec![b'x'; MAX_COMMAND_LINE_UNITS]).unwrap();
    assert!(build(&[String::from("a"), long]).is_none());
}

#[test]
fn argv_zero_is_replaced_by_the_image_dos_path() {
    let argv = vec![b"./probe.exe".to_vec(), b"-v".to_vec()];
    assert_eq!(image_argv(r"C:\probe\probe.exe", &argv), [r"C:\probe\probe.exe", "-v"]);
    assert_eq!(image_argv(r"C:\x.exe", &[]), [r"C:\x.exe"]);
}

#[test]
fn a_drive_name_loses_its_prefix_and_others_enter_the_win32_namespace() {
    assert_eq!(dos_path(r"\??\C:\windows\notepad.exe"), r"C:\windows\notepad.exe");
    assert_eq!(dos_path(r"\??\unix\opt\a.exe"), r"\\?\unix\opt\a.exe");
}
