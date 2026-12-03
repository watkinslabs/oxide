//! Message, command and result numbers the default window procedure decides
//! that no other owner defines.
pub const WM_ACTIVATE: u32 = 0x0006;
pub const WM_SETREDRAW: u32 = 0x000b;
pub const WM_SETTEXT: u32 = 0x000c;
pub const WM_GETTEXT: u32 = 0x000d;
pub const WM_GETTEXTLENGTH: u32 = 0x000e;
pub const WM_QUERYENDSESSION: u32 = 0x0011;
pub const WM_QUERYOPEN: u32 = 0x0013;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_CANCELMODE: u32 = 0x001f;
pub const WM_ICONERASEBKGND: u32 = 0x0027;
pub const WM_SHOWWINDOW: u32 = 0x0018;
pub const WM_WINDOWPOSCHANGING: u32 = 0x0046;
pub const WM_WINDOWPOSCHANGED: u32 = 0x0047;
pub const WM_VKEYTOITEM: u32 = 0x002e;
pub const WM_CHARTOITEM: u32 = 0x002f;
pub const WM_ISACTIVEICON: u32 = 0x0035;
pub const WM_HELP: u32 = 0x0053;
pub const WM_NCCALCSIZE: u32 = 0x0083;
pub const WM_NCPAINT: u32 = 0x0085;
pub const WM_NCRBUTTONDOWN: u32 = 0x00a4;
pub const WM_SYNCPAINT: u32 = 0x0088;
pub const WM_CTLCOLOR: u32 = 0x0019;
pub const WM_CTLCOLORMSGBOX: u32 = 0x0132;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_XBUTTONUP: u32 = 0x020c;
pub const WM_QUERYDROPOBJECT: u32 = 0x022b;
pub const WM_DROPOBJECT: u32 = 0x022a;

pub const SM_CXVSCROLL: i32 = 2;
pub const SM_CYHSCROLL: i32 = 3;
pub const SM_CXBORDER: i32 = 5;
pub const SM_CYBORDER: i32 = 6;
pub const SM_CXDLGFRAME: i32 = 7;
pub const SM_CYDLGFRAME: i32 = 8;
pub const SM_CXSIZE: i32 = 30;
pub const SM_CYSIZE: i32 = 31;
pub const SM_CXFRAME: i32 = 32;
pub const SM_CYFRAME: i32 = 33;

pub const SC_SIZE: u32 = 0xf000;
pub const SC_MOVE: u32 = 0xf010;
pub const SC_MINIMIZE: u32 = 0xf020;
pub const SC_MAXIMIZE: u32 = 0xf030;
pub const SC_NEXTWINDOW: u32 = 0xf040;
pub const SC_PREVWINDOW: u32 = 0xf050;
pub const SC_ARRANGE: u32 = 0xf110;
pub const SC_RESTORE: u32 = 0xf120;
pub const SC_TASKLIST: u32 = 0xf130;
pub const SC_SCREENSAVE: u32 = 0xf140;
pub const SC_HOTKEY: u32 = 0xf150;

pub const SW_MAXIMIZE: u32 = 3;
pub const SW_MINIMIZE: u32 = 6;
pub const SW_RESTORE: u32 = 9;
pub const WA_INACTIVE: u64 = 0;
pub const XBUTTON1: u64 = 1;
pub const XBUTTON2: u64 = 2;
pub const FAPPCOMMAND_MOUSE: u64 = 0x8000;
pub const WS_EX_ACCEPTFILES: u32 = 0x0000_0010;
/// WM_DROPOBJECT's answer for a file drop.
pub const DRAG_FILE: i64 = 0x454c_4946;
/// WM_VKEYTOITEM / WM_CHARTOITEM: no item selected, default action.
pub const NO_ITEM: i64 = -1;

pub const WM_PAINTICON: u32 = 0x0026;
pub const WM_QUERYDRAGICON: u32 = 0x0037;
pub const WM_INPUTLANGCHANGEREQUEST: u32 = 0x0050;
pub const WM_INPUTLANGCHANGE: u32 = 0x0051;
pub const WM_STYLECHANGED: u32 = 0x007d;
pub const WM_GETICON: u32 = 0x007f;
pub const WM_SETICON: u32 = 0x0080;
pub const WM_NCLBUTTONDBLCLK: u32 = 0x00a3;
pub const WM_NCXBUTTONUP: u32 = 0x00ac;
pub const WM_IME_STARTCOMPOSITION: u32 = 0x010d;
pub const WM_IME_ENDCOMPOSITION: u32 = 0x010e;
pub const WM_IME_COMPOSITION: u32 = 0x010f;
pub const WM_IME_SETCONTEXT: u32 = 0x0281;
pub const WM_IME_NOTIFY: u32 = 0x0282;
/// Undocumented: the taskbar asks for another process's system menu.
pub const WM_POPUPSYSTEMMENU: u32 = 0x0313;
pub const WM_PRINT: u32 = 0x0317;
pub const WM_PRINTCLIENT: u32 = 0x0318;

/// WM_PRINT drawing options.
pub const PRF_CHECKVISIBLE: i64 = 0x01;
pub const PRF_NONCLIENT: i64 = 0x02;
pub const PRF_CLIENT: i64 = 0x04;
pub const PRF_ERASEBKGND: i64 = 0x08;
pub const PRF_CHILDREN: i64 = 0x10;
