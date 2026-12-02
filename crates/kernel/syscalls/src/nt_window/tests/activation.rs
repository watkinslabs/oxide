use super::*;

#[test]
fn one_process_holds_the_foreground_and_the_desktop_none() {
    let mut flags = [true, false, false];
    set_foreground(flags.iter_mut(), Some(2));
    assert_eq!(flags, [false, false, true]);
    set_foreground(flags.iter_mut(), Some(2));
    assert_eq!(flags, [false, false, true]);
    set_foreground(flags.iter_mut(), None);
    assert_eq!(flags, [false, false, false], "the desktop as foreground leaves no process foreground");
}
