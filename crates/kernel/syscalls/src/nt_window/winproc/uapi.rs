//! Window-procedure call ABI: message numbers whose lParam is packed, 64-bit
//! record sizes and offsets, `win_proc_params`/`win_hook_params` layouts.

pub(crate) const WM_CREATE: u32 = 0x0001;
pub(crate) const WM_SETTEXT: u32 = 0x000c;
pub(crate) const WM_GETTEXT: u32 = 0x000d;
pub(crate) const WM_WININICHANGE: u32 = 0x001a;
pub(crate) const WM_DEVMODECHANGE: u32 = 0x001b;
pub(crate) const WM_GETMINMAXINFO: u32 = 0x0024;
pub(crate) const WM_DRAWITEM: u32 = 0x002b;
pub(crate) const WM_MEASUREITEM: u32 = 0x002c;
pub(crate) const WM_DELETEITEM: u32 = 0x002d;
pub(crate) const WM_COMPAREITEM: u32 = 0x0039;
pub(crate) const WM_WINDOWPOSCHANGING: u32 = 0x0046;
pub(crate) const WM_WINDOWPOSCHANGED: u32 = 0x0047;
pub(crate) const WM_COPYDATA: u32 = 0x004a;
/// Messages another process's window cannot be sent: their parameters name
/// handles or pointers that mean nothing in the receiving process.
pub(crate) const WM_PAINT: u32 = 0x000f;
pub(crate) const WM_ERASEBKGND: u32 = 0x0014;
pub(crate) const WM_ICONERASEBKGND: u32 = 0x0027;
pub(crate) const WM_SETFONT: u32 = 0x0030;
pub(crate) const WM_GETFONT: u32 = 0x0031;
pub(crate) const WM_QUERYPARKICON: u32 = 0x0036;
pub(crate) const WM_QUERYDRAGICON: u32 = 0x0037;
pub(crate) const WM_NOTIFY: u32 = 0x004e;
pub(crate) const WM_GETICON: u32 = 0x007f;
pub(crate) const WM_SETICON: u32 = 0x0080;
pub(crate) const WM_NCPAINT: u32 = 0x0085;
pub(crate) const WM_CTLCOLORMSGBOX: u32 = 0x0132;
pub(crate) const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub(crate) const WM_DROPOBJECT: u32 = 0x022a;
pub(crate) const WM_QUERYDROPOBJECT: u32 = 0x022b;
pub(crate) const WM_DRAGLOOP: u32 = 0x022d;
pub(crate) const WM_DRAGSELECT: u32 = 0x022e;
pub(crate) const WM_DRAGMOVE: u32 = 0x022f;
pub(crate) const WM_PAINTCLIPBOARD: u32 = 0x0309;
pub(crate) const WM_SIZECLIPBOARD: u32 = 0x030b;
pub(crate) const WM_PRINT: u32 = 0x0317;
pub(crate) const WM_PRINTCLIENT: u32 = 0x0318;
pub(crate) const WM_HELP: u32 = 0x0053;
pub(crate) const WM_STYLECHANGING: u32 = 0x007c;
pub(crate) const WM_STYLECHANGED: u32 = 0x007d;
pub(crate) const WM_NCCREATE: u32 = 0x0081;
pub(crate) const WM_NCCALCSIZE: u32 = 0x0083;
pub(crate) const WM_GETDLGCODE: u32 = 0x0087;
pub(crate) const EM_GETSEL: u32 = 0x00b0;
pub(crate) const EM_GETRECT: u32 = 0x00b2;
pub(crate) const EM_SETRECT: u32 = 0x00b3;
pub(crate) const EM_SETRECTNP: u32 = 0x00b4;
pub(crate) const EM_REPLACESEL: u32 = 0x00c2;
pub(crate) const EM_GETLINE: u32 = 0x00c4;
pub(crate) const EM_SETTABSTOPS: u32 = 0x00cb;
pub(crate) const SBM_GETRANGE: u32 = 0x00e3;
pub(crate) const SBM_SETSCROLLINFO: u32 = 0x00e9;
pub(crate) const SBM_GETSCROLLINFO: u32 = 0x00ea;
pub(crate) const SBM_GETSCROLLBARINFO: u32 = 0x00eb;
pub(crate) const CB_GETEDITSEL: u32 = 0x0140;
pub(crate) const CB_ADDSTRING: u32 = 0x0143;
pub(crate) const CB_DIR: u32 = 0x0145;
pub(crate) const CB_GETLBTEXT: u32 = 0x0148;
pub(crate) const CB_GETLBTEXTLEN: u32 = 0x0149;
pub(crate) const CB_INSERTSTRING: u32 = 0x014a;
pub(crate) const CB_FINDSTRING: u32 = 0x014c;
pub(crate) const CB_SELECTSTRING: u32 = 0x014d;
pub(crate) const CB_GETDROPPEDCONTROLRECT: u32 = 0x0152;
pub(crate) const CB_FINDSTRINGEXACT: u32 = 0x0158;
pub(crate) const CB_GETCOMBOBOXINFO: u32 = 0x0164;
pub(crate) const LB_ADDSTRING: u32 = 0x0180;
pub(crate) const LB_INSERTSTRING: u32 = 0x0181;
pub(crate) const LB_GETTEXT: u32 = 0x0189;
pub(crate) const LB_GETTEXTLEN: u32 = 0x018a;
pub(crate) const LB_SELECTSTRING: u32 = 0x018c;
pub(crate) const LB_DIR: u32 = 0x018d;
pub(crate) const LB_FINDSTRING: u32 = 0x018f;
pub(crate) const LB_GETSELITEMS: u32 = 0x0191;
pub(crate) const LB_SETTABSTOPS: u32 = 0x0192;
pub(crate) const LB_ADDFILE: u32 = 0x0196;
pub(crate) const LB_GETITEMRECT: u32 = 0x0198;
pub(crate) const LB_FINDSTRINGEXACT: u32 = 0x01a2;
pub(crate) const WM_NEXTMENU: u32 = 0x0213;
pub(crate) const WM_SIZING: u32 = 0x0214;
pub(crate) const WM_MOVING: u32 = 0x0216;
pub(crate) const WM_DEVICECHANGE: u32 = 0x0219;
pub(crate) const WM_MDICREATE: u32 = 0x0220;
pub(crate) const WM_MDIGETACTIVE: u32 = 0x0229;
pub(crate) const WM_ASKCBFORMATNAME: u32 = 0x030c;

/// Messages with this bit are window-manager internal and never reach a procedure.
pub(crate) const INTERNAL_MESSAGE: u32 = 0x8000_0000;
/// `WM_DEVICECHANGE` wParam bit marking a broadcast header in lParam.
pub(crate) const DEVICECHANGE_HAS_HEADER: u64 = 0x8000;

pub(crate) const RECT_BYTES: usize = 16;
pub(crate) const WINDOWPOS_BYTES: usize = 40;
pub(crate) const NCCALCSIZE_BYTES: usize = 56;
/// `NCCALCSIZE_PARAMS.lppos`, after the three rectangles.
pub(crate) const NCCALCSIZE_LPPOS: usize = 48;
pub(crate) const CREATESTRUCT_BYTES: usize = 80;
pub(crate) const CREATESTRUCT_NAME: usize = 56;
pub(crate) const CREATESTRUCT_CLASS: usize = 64;
/// Fields the reply may change: everything up to `style`'s end, and `dwExStyle`.
pub(crate) const CREATESTRUCT_STYLE_END: usize = 52;
pub(crate) const CREATESTRUCT_EX_STYLE: usize = 72;
pub(crate) const MDICREATESTRUCT_BYTES: usize = 56;
pub(crate) const MDICREATESTRUCT_CLASS: usize = 0;
pub(crate) const MDICREATESTRUCT_TITLE: usize = 8;
pub(crate) const MINMAXINFO_BYTES: usize = 40;
pub(crate) const DRAWITEMSTRUCT_BYTES: usize = 64;
pub(crate) const MEASUREITEMSTRUCT_BYTES: usize = 32;
pub(crate) const DELETEITEMSTRUCT_BYTES: usize = 32;
pub(crate) const COMPAREITEMSTRUCT_BYTES: usize = 56;
pub(crate) const COPYDATASTRUCT_BYTES: usize = 24;
pub(crate) const COPYDATA_CB_DATA: usize = 8;
pub(crate) const COPYDATA_LP_DATA: usize = 16;
/// Largest `WM_COPYDATA` payload carried inline after its record.
pub(crate) const COPYDATA_INLINE_MAX: u64 = 2048;
pub(crate) const HELPINFO_BYTES: usize = 40;
pub(crate) const STYLESTRUCT_BYTES: usize = 8;
pub(crate) const MSG_BYTES: usize = 48;
pub(crate) const SCROLLINFO_BYTES: usize = 28;
pub(crate) const SCROLLBARINFO_BYTES: usize = 60;
pub(crate) const MDINEXTMENU_BYTES: usize = 24;
pub(crate) const COMBOBOXINFO_BYTES: usize = 64;
/// `EM_GETSEL`-style replies: two DWORDs, start then end.
pub(crate) const SELECTION_BYTES: usize = 8;
pub(crate) const DWORD_BYTES: usize = 4;
pub(crate) const WORD_BYTES: usize = 2;
pub(crate) const BOOL_BYTES: usize = 4;
pub(crate) const LRESULT_BYTES: usize = 8;
/// Minimum reply buffer a string getter receives.
pub(crate) const MIN_STRING_BUFFER: usize = 2048;
/// Pointer value a packed string field carries; the receiver rebinds it.
pub(crate) const INLINE_POINTER: u64 = 0xffff_ffff;
/// Values at or below this are resource ordinals, not string pointers.
pub(crate) const MAX_INT_RESOURCE: u64 = 0xffff;

/// `struct win_proc_params` (64-bit client).
pub(crate) const WIN_PROC_FUNC: usize = 0;
pub(crate) const WIN_PROC_HWND: usize = 8;
pub(crate) const WIN_PROC_MSG: usize = 16;
pub(crate) const WIN_PROC_WPARAM: usize = 24;
pub(crate) const WIN_PROC_LPARAM: usize = 32;
pub(crate) const WIN_PROC_ANSI: usize = 40;
pub(crate) const WIN_PROC_ANSI_DST: usize = 44;
pub(crate) const WIN_PROC_MAPPING: usize = 48;
pub(crate) const WIN_PROC_DPI_CONTEXT: usize = 52;
pub(crate) const WIN_PROC_PROCA: usize = 56;
pub(crate) const WIN_PROC_PROCW: usize = 64;
pub(crate) const WIN_PROC_BYTES: usize = 72;
/// Packed message data follows its header at this alignment.
pub(crate) const PACK_ALIGN: usize = 16;

/// `struct win_hook_params` (64-bit client); `module` is a NUL-terminated UTF-16 tail.
pub(crate) const HOOK_PROC: usize = 0;
pub(crate) const HOOK_HANDLE: usize = 8;
// Zero in a same-thread call; the layout keeps their offsets.
#[allow(dead_code)]
pub(crate) const HOOK_PID: usize = 16;
#[allow(dead_code)]
pub(crate) const HOOK_TID: usize = 20;
pub(crate) const HOOK_ID: usize = 24;
pub(crate) const HOOK_CODE: usize = 28;
pub(crate) const HOOK_WPARAM: usize = 32;
pub(crate) const HOOK_LPARAM: usize = 40;
pub(crate) const HOOK_PREV_UNICODE: usize = 48;
pub(crate) const HOOK_NEXT_UNICODE: usize = 52;
pub(crate) const HOOK_MODULE: usize = 56;

/// `CWPSTRUCT` { lParam, wParam, message, hwnd }.
pub(crate) const CWP_BYTES: usize = 32;
/// `CWPRETSTRUCT` { lResult, lParam, wParam, message, hwnd }.
pub(crate) const CWPRET_BYTES: usize = 40;
pub(crate) const WH_CALLWNDPROC: i32 = 4;
pub(crate) const WH_CALLWNDPROCRET: i32 = 12;
pub(crate) const HC_ACTION: i32 = 0;

/// Nested procedure calls one thread admits; the next answers 0 uncalled.
pub(crate) const MAX_WINPROC_RECURSION: u32 = 64;
/// Nested hook calls one thread admits; the next answers 0 uncalled.
pub(crate) const MAX_HOOK_RECURSION: u32 = 25;

/// TEB `Win32ClientInfo` (64-bit TEB); its first 8 bytes are the current
/// input message source, unavailable (zero) while a procedure runs.
pub(crate) const TEB_CLIENT_INFO: u64 = 0x800;
pub(crate) const MSG_SOURCE_BYTES: usize = 8;

/// Server message delivery kinds a procedure call is made for. ABI table:
/// the complete value set, of which each caller constructs the kinds it delivers.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum MessageType {
    Ascii = 0, Unicode = 1, Notify = 2, Callback = 3, CallbackResult = 4,
    OtherProcess = 5, Posted = 6, Hardware = 7, WinEvent = 8, HookLl = 9,
}

/// Which caller's `WM_CHAR` mapping the client applies on an A→W conversion.
/// ABI table: the complete value set.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum CharMapping {
    PostMessage = 0, SendMessage = 1, SendMessageTimeout = 2, RecvMessage = 3,
    DispatchMessage = 4, CallWindowProc = 5, IsDialogMessage = 6, NoMapping = 7,
}
