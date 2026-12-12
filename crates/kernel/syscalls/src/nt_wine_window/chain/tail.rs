//! Typed operations at the tail of the Win32k chain. The kernel handlers
//! match exhaustively on these same operations that hosted tests decode.

macro_rules! operations {
    ($name:ident { $($op:ident = $ordinal:literal,)* }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u64)]
        pub(crate) enum $name { $($op = $ordinal,)* }

        impl $name {
            #[cfg(test)]
            pub(crate) const EXPORTS: &'static [(Self, &'static str)] = &[
                $((Self::$op, concat!("NtUser", stringify!($op))),)*
            ];

            /// Decode one operation without truncating the descriptor. # C: O(1)
            pub(crate) fn decode(ordinal: u64) -> Option<Self> {
                match ordinal { $($ordinal => Some(Self::$op),)* _ => None }
            }
        }
    };
}

operations!(Keyboard {
    GetAsyncKeyState = 0x13d0,
    GetKeyState = 0x1410,
    GetKeyboardState = 0x1414,
    SetKeyboardState = 0x1565,
});

operations!(Legacy {
    DispatchMessage = 0x138b,
    TranslateMessage = 0x15d8,
    MessageCall = 0x14b5,
    GetClassName = 0x13d9,
    GetClassInfoEx = 0x13d8,
    RegisterClassExWOW = 0x14eb,
    CreateWindowEx = 0x136b,
    UnregisterClass = 0x15df,
    RegisterWindowMessage = 0x1507,
    OpenClipboard = 0x14c2,
    CloseClipboard = 0x1351,
    PostMessage = 0x14d0,
    DestroyWindow = 0x1384,
    PeekMessage = 0x14ca,
    GetMessage = 0x141b,
    ShowWindow = 0x15bd,
    SetWindowPlacement = 0x15a6,
    GetWindowPlacement = 0x1463,
    SetWindowPos = 0x15a7,
    MoveWindow = 0x14ba,
    BeginPaint = 0x1327,
    EndPaint = 0x13bc,
    SetActiveWindow = 0x1532,
    SetFocus = 0x1557,
    CreateMenu = 0x1366,
    CreatePopupMenu = 0x1368,
    DrawMenuBar = 0x139b,
    DrawMenuBarTemp = 0x139c,
    DeleteMenu = 0x1378,
    RemoveMenu = 0x151d,
    DestroyMenu = 0x1382,
    CheckMenuItem = 0x1347,
    EnableMenuItem = 0x13a7,
    SetMenu = 0x1569,
    ThunkedMenuItemInfo = 0x15d0,
    GetMenuItemRect = 0x141a,
    GetMenuBarInfo = 0x1418,
    GetSystemDpiForProcess = 0x144b,
    InitializeClientPfnArrays = 0x147a,
});
