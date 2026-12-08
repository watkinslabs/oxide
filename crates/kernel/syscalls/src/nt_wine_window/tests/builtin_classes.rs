use super::*;
extern crate alloc;
use alloc::vec::Vec;

#[test]
fn the_table_matches_the_reference() {
    assert_eq!(BUILTINS.len(), 14);
    let edit = BUILTINS.iter().find(|b| b.name == "Edit").unwrap();
    assert_eq!((edit.style, edit.extra, edit.brush, edit.proc_index), (0x88, 8, 0, 11));
    let button = BUILTINS.iter().find(|b| b.name == "Button").unwrap();
    assert_eq!((button.style, button.extra), (0x8b, 20));
    let scroll = BUILTINS.iter().find(|b| b.name == "ScrollBar").unwrap();
    assert_eq!((scroll.extra, scroll.proc_index), (28, 0));
    assert_eq!(BUILTINS.iter().find(|b| b.name == "#32768").unwrap().brush, 5);
    assert_eq!(BUILTINS.iter().find(|b| b.name == "MDIClient").unwrap().brush, 13);
    assert_eq!(BUILTINS.iter().find(|b| b.name == "#32770").unwrap().extra, 30);
    assert!(BUILTINS.iter().all(|b| b.proc_index < PROC_COUNT));
    let mut names: Vec<_> = BUILTINS.iter().map(|b| b.name).collect(); names.sort(); names.dedup();
    assert_eq!(names.len(), 14);
    let desktop = BUILTINS.iter().find(|b| b.name == "#32769").unwrap();
    assert_eq!((desktop.style, desktop.extra, desktop.brush, desktop.proc_index, desktop.cursor), (0x8, 0, 2, 3, 0));
    let message = BUILTINS.iter().find(|b| b.name == "Message").unwrap();
    assert_eq!((message.style, message.extra, message.brush, message.proc_index, message.cursor), (0, 0, 0, 1, 0));
}

#[test]
fn registration_uses_the_array_entry_and_skips_missing_procedures() {
    let mut seen = Vec::new();
    let count = register_all(|index| if index == PROC_EDIT { Some(0) } else { Some(0x1000 + index as u64) },
        |id| Some(0x1_0000 + id as u64), |builtin, wndproc, _| { seen.push((builtin.name, wndproc)); true });
    assert_eq!(count, 13);
    assert!(seen.iter().all(|(name, _)| *name != "Edit"));
    assert!(seen.contains(&("Button", 0x1000 + PROC_BUTTON as u64)));
    assert!(seen.contains(&("Static", 0x1000 + PROC_STATIC as u64)));
}

#[test]
fn every_builtin_carries_the_reference_cursor_and_a_failed_load_still_registers() {
    assert!(BUILTINS.iter().all(|b| b.cursor == match b.name { "Edit" => IDC_IBEAM, "Message" | "#32769" => 0, _ => IDC_ARROW }));
    let mut seen = Vec::new();
    let mut loads = Vec::new();
    let count = register_all(|index| Some(0x3000 + index as u64), |id| { loads.push(id); (id == IDC_ARROW).then_some(0x1_0000) },
        |builtin, _, cursor| { seen.push((builtin.name, cursor)); true });
    assert_eq!(count, 14);
    // A class with no cursor loads none.
    assert!(!loads.contains(&0));
    assert!(seen.contains(&("#32769", 0)));
    assert!(seen.contains(&("Edit", 0)));
    assert!(seen.contains(&("Button", 0x1_0000)));
}

#[test]
fn a_refused_registration_is_not_counted() {
    let count = register_all(|index| Some(0x2000 + index as u64), |id| Some(0x1_0000 + id as u64), |builtin, _, _| builtin.name != "IME");
    assert_eq!(count, 13);
    assert_eq!(register_all(|_| None, |_| None, |_, _, _| panic!("no procedure, no registration")), 0);
}

/// A class query resolves the desktop window, registering the builtins, unless
/// it names the desktop or message class by string (any case).
#[test]
fn a_class_query_resolves_the_desktop_except_for_the_desktop_and_message_classes() {
    let units = |text: &str| text.encode_utf16().collect::<alloc::vec::Vec<u16>>();
    assert!(query_resolves_desktop(None), "an atom query");
    assert!(query_resolves_desktop(Some(&units("#32770"))), "the dialog class");
    assert!(query_resolves_desktop(Some(&units("WFS_Frame"))));
    assert!(!query_resolves_desktop(Some(&units("#32769"))));
    assert!(!query_resolves_desktop(Some(&units("message"))));
    assert!(query_resolves_desktop(Some(&units("Messages"))));
}

/// The procedure arrays register the desktop and message-only window classes
/// at once, so a process's first CreateWindow("Message", HWND_MESSAGE) finds
/// its class; the desktop window's resolution registers every other class,
/// none of them twice.
#[test]
fn the_desktop_and_message_classes_register_first_and_the_rest_later_once_each() {
    let first = desktop_builtins();
    let mut seen = Vec::new();
    let count = register_reporting(first, &mut |index| Some(0x4000 + index as u64), &mut |_| None,
        &mut |builtin, _, _| { seen.push(builtin.name); true }, &mut |_| {});
    seen.sort();
    assert_eq!((count, seen.as_slice()), (2, ["#32769", "Message"].as_slice()));
    let rest = ALL_BUILTINS & !first;
    let mut later = Vec::new();
    let count = register_reporting(rest, &mut |index| Some(0x4000 + index as u64), &mut |_| None,
        &mut |builtin, _, _| { later.push(builtin.name); true }, &mut |_| {});
    assert_eq!(count, BUILTINS.len() - 2);
    assert!(!later.contains(&"Message") && !later.contains(&"#32769") && later.contains(&"Button"));
    assert_eq!(ALL_BUILTINS.count_ones() as usize, BUILTINS.len());
}

/// A window a builtin control's procedure claimed reports that control's
/// class as its real class; an identity with no class reports none.
#[test]
fn a_window_identity_names_its_real_builtin_class() {
    use ipc::win32_window::make_fnid;
    assert_eq!(real_class_name(make_fnid(PROC_BUTTON as u16)), Some("Button"));
    assert_eq!(real_class_name(make_fnid(PROC_MDICLIENT as u16)), Some("MDIClient"));
    assert_eq!(real_class_name(make_fnid(PROC_DIALOG as u16)), Some("#32770"));
    assert_eq!(real_class_name(make_fnid(4)), None, "the default procedure has no class");
    assert_eq!(real_class_name(0), None);
    assert_eq!(real_class_name(PROC_BUTTON as u16), None, "an identity without its valid bit");
}

/// A class-name buffer must hold one unit beside its terminator.
#[test]
fn a_class_name_buffer_of_one_unit_or_less_is_insufficient() {
    assert_eq!(class_name_capacity(0), None);
    assert_eq!(class_name_capacity(2), None);
    assert_eq!(class_name_capacity(4), Some(1));
    assert_eq!(class_name_capacity(512), Some(255));
}
