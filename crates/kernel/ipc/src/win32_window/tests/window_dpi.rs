use super::*;

const UNAWARE: u32 = 0x6010;
const PER_MONITOR: u32 = 0x0012;

#[test]
fn a_top_level_window_takes_the_thread_context_and_a_child_its_parents() {
    let mut windows = WindowManager::new();
    let top = windows.create(1, None, 0).unwrap();
    assert_eq!(windows.window_dpi_context(top), Some(0), "nothing fixed before creation sets it");
    assert_eq!(windows.set_creation_dpi_context(top, PER_MONITOR), Ok(PER_MONITOR));
    // A child takes its parent's context at once, and keeps it whatever the
    // creating thread runs under.
    let child = windows.create(1, Some(top), 0).unwrap();
    assert_eq!(windows.window_dpi_context(child), Some(PER_MONITOR));
    assert_eq!(windows.set_creation_dpi_context(child, UNAWARE), Ok(PER_MONITOR));
    assert_eq!(windows.get(child).unwrap().dpi_context, PER_MONITOR);
    assert_eq!(windows.window_dpi_context(WindowId::from_raw(0x7777).unwrap()), None);
}
