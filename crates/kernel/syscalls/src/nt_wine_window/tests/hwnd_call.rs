use super::*;

const TOP: Snapshot = Snapshot { hwnd: 1, parent: 0, owner: 0, style: WS_VISIBLE, unicode: true, ancestors_visible: true, current_thread: true, current_process: true, dlg_info: 0, mdi_client_info: 0, text_length: 7, monitor_dpi: 144, dpi_context: 0x6010 };
const CHILD: Snapshot = Snapshot { hwnd: 2, parent: 1, owner: 0, style: WS_CHILD | WS_VISIBLE, unicode: false, ancestors_visible: true, current_thread: false, current_process: true, dlg_info: 0, mdi_client_info: 0, text_length: 0, monitor_dpi: 144, dpi_context: 0x6010 };

#[test]
fn a_null_handle_is_not_a_window_even_when_a_record_is_offered() {
    assert_eq!(answer(IS_WINDOW, 0, Some(TOP)), Answer::Value(0));
    assert_eq!(answer(IS_WINDOW, 0, None), Answer::Value(0));
    assert_eq!(answer(IS_WINDOW, 9, None), Answer::InvalidWindow);
    assert_eq!(answer(IS_WINDOW_VISIBLE, 9, None), Answer::Value(0));
    assert_eq!(answer(IS_WINDOW, 1, Some(TOP)), Answer::Value(1));
}

#[test]
fn predicates_read_the_style_and_ancestor_chain() {
    assert_eq!(answer(IS_WINDOW_VISIBLE, 1, Some(TOP)), Answer::Value(1));
    assert_eq!(answer(IS_WINDOW_VISIBLE, 2, Some(Snapshot { ancestors_visible: false, ..CHILD })), Answer::Value(0));
    assert_eq!(answer(IS_WINDOW_VISIBLE, 2, Some(Snapshot { style: WS_CHILD, ..CHILD })), Answer::Value(0));
    assert_eq!(answer(IS_WINDOW_ENABLED, 1, Some(TOP)), Answer::Value(1));
    assert_eq!(answer(IS_WINDOW_ENABLED, 1, Some(Snapshot { style: WS_DISABLED, ..TOP })), Answer::Value(0));
    assert_eq!(answer(IS_WINDOW_UNICODE, 2, Some(CHILD)), Answer::Value(0));
}

#[test]
fn parent_follows_popup_owner_then_child_parent() {
    assert_eq!(answer(GET_PARENT, 2, Some(CHILD)), Answer::Value(1));
    assert_eq!(answer(GET_PARENT, 3, Some(Snapshot { hwnd: 3, owner: 1, style: WS_POPUP, ..TOP })), Answer::Value(1));
    assert_eq!(answer(GET_PARENT, 1, Some(TOP)), Answer::Value(0));
}

#[test]
fn ownership_queries_return_the_handle_or_zero() {
    assert_eq!(answer(IS_CURRENT_THREAD_WINDOW, 1, Some(TOP)), Answer::Value(1));
    assert_eq!(answer(IS_CURRENT_THREAD_WINDOW, 2, Some(CHILD)), Answer::Value(0));
    assert_eq!(answer(IS_CURRENT_PROCESS_WINDOW, 2, Some(CHILD)), Answer::Value(2));
    // Another process's window on the same desktop is not the caller's.
    assert_eq!(answer(IS_CURRENT_PROCESS_WINDOW, 2, Some(Snapshot { current_process: false, ..CHILD })), Answer::Value(0));
    assert_eq!(answer(GET_FULL_WINDOW_HANDLE, 2, Some(CHILD)), Answer::Value(2));
    assert_eq!(answer(GET_WINDOW_TEXT_LENGTH, 1, Some(TOP)), Answer::Value(7));
    assert_eq!(answer(GET_DPI_FOR_WINDOW, 1, Some(TOP)), Answer::Value(96));
}

#[test]
fn an_unknown_code_is_reported_not_guessed() {
    assert_eq!(answer(99, 1, Some(TOP)), Answer::Unsupported(99));
    assert_eq!(answer(99, 0, None), Answer::Unsupported(99));
}

#[test]
fn the_dialog_state_and_mdi_client_info_are_reported_from_the_window() {
    // Both were answered as a constant zero, so a dialog that stored its state
    // through the parameter entry read nothing back.
    let dialog = Snapshot { dlg_info: 0x7fff_0000_1000, ..TOP };
    assert_eq!(answer(GET_DIALOG_INFO, 1, Some(dialog)), Answer::Value(0x7fff_0000_1000));
    let mdi = Snapshot { mdi_client_info: 0x7fff_0000_2000, ..TOP };
    assert_eq!(answer(GET_MDI_CLIENT_INFO, 1, Some(mdi)), Answer::Value(0x7fff_0000_2000));
    // A window carrying neither still answers zero, and so does a null handle.
    assert_eq!(answer(GET_DIALOG_INFO, 1, Some(TOP)), Answer::Value(0));
    assert_eq!(answer(GET_MDI_CLIENT_INFO, 1, Some(TOP)), Answer::Value(0));
    assert_eq!(answer(GET_DIALOG_INFO, 0, None), Answer::Value(0));
}

#[test]
fn the_window_dpi_queries_read_the_window_context() {
    // An unaware window reports its context's 96 whatever its monitor runs at;
    // a per-monitor aware one reports the monitor's.
    assert_eq!(answer(GET_WINDOW_DPI_AWARENESS_CONTEXT, 1, Some(TOP)), Answer::Value(0x6010));
    let system = Snapshot { dpi_context: 0x7811, ..TOP };
    assert_eq!(answer(GET_WINDOW_DPI_AWARENESS_CONTEXT, 1, Some(system)), Answer::Value(0x7811));
    assert_eq!(answer(GET_DPI_FOR_WINDOW, 1, Some(system)), Answer::Value(120));
    let per_monitor = Snapshot { dpi_context: 0x12, ..TOP };
    assert_eq!(answer(GET_WINDOW_DPI_AWARENESS_CONTEXT, 1, Some(per_monitor)), Answer::Value(0x12));
    assert_eq!(answer(GET_DPI_FOR_WINDOW, 1, Some(per_monitor)), Answer::Value(144));
    assert_eq!(answer(GET_WINDOW_DPI_AWARENESS_CONTEXT, 0, None), Answer::Value(0));
}
