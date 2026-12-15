use crate::{Errno, SyscallArgs, UserPtr};
/// NT calls use a distinct entry path; Linux syscall numbers never enter it.
pub const NT_SERVICE_NAMESPACE: u64 = 0x4e54_0000_0000_0000;
/// Opaque identity exported as Wine's `__wine_unixlib_handle`.
pub const WINE_UNIXLIB_HANDLE: u64 = 0x4f58_4944_455f_554e;
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum NtService {
    AllocateVirtualMemory = 0, FreeVirtualMemory = 1, ProtectVirtualMemory = 2,
    QueryVirtualMemory = 3, TerminateProcess = 4, CreateEvent = 5,
    Close = 6, SetEvent = 7, ResetEvent = 8, WaitForSingleObject = 9,
    CreateFile = 10, OpenFile = 11, ReadFile = 12, WriteFile = 13,
    QueryInformationFile = 14, SetInformationFile = 15, QueryDirectoryFile = 16,
    WaitForMultipleObjects = 17,
    CreateSection = 18, MapViewOfSection = 19, UnmapViewOfSection = 20,
    QueryInformationProcess = 21, CreateThreadEx = 22, TerminateThread = 23,
    QueryInformationThread = 24, 
    CreateWindow = 27, DestroyWindow = 28, PostMessage = 29, PeekMessage = 30,
    GetMessage = 31, DefaultWindowProc = 32, CreateSemaphore = 36, ReleaseSemaphore = 37, CreateMutant = 39, ReleaseMutant = 40, QueryMutant = 41, CreateKey = 42, OpenKey = 43, LockFile = 46, UnlockFile = 47, DuplicateObject = 48, CreateTimer = 49, SetTimer = 50, CancelTimer = 51, CreateIoCompletion = 52, SetIoCompletion = 53, RemoveIoCompletion = 54, SignalAndWait = 55, OpenProcessToken = 56, OpenThreadToken = 57, QueryToken = 58, QueryObject = 61, QuerySecurityObject = 64, RenameKey = 67, SetSecurityObject = 68, 
    CallbackReturn = 218, OpenDirectoryObject = 219, 
    AddAtom = 102,
    AssignProcessToJobObject = 103, CreateJobObject = 104, CreateMailslotFile = 105, DeleteAtom = 106, DeviceIoControlFile = 107, FindAtom = 108, FsControlFile = 109, OpenJobObject = 110, PowerInformation = 111, QueryInformationAtom = 112, QueryInformationJobObject = 113, QuerySection = 114, QuerySystemInformation = 115, QuerySystemTime = 116, SetInformationDebugObject = 117, SetInformationJobObject = 118, SetInformationProcess = 119, SetInformationThread = 120, SetThreadExecutionState = 121, TerminateJobObject = 122, 
    NtAccessCheck = 247,
    NtAdjustGroupsToken = 248,
    NtAdjustPrivilegesToken = 249,
    NtAllocateLocallyUniqueId = 250,
    NtAllocateVirtualMemoryEx = 251,
    NtCancelIoFile = 252,
    NtCancelIoFileEx = 253,
    NtCancelSynchronousIoFile = 254,
    NtCompareObjects = 255,
    NtConvertBetweenAuxiliaryCounterAndPerformanceCounter = 256,
    NtCreateNamedPipeFile = 257,
    NtCreateSectionEx = 258,
    NtCreateSymbolicLinkObject = 259,
    NtCreateUserProcess = 260,
    NtDelayExecution = 261,
    NtDeleteKey = 262,
    NtDeleteValueKey = 263,
    NtDuplicateToken = 264,
    NtEnumerateKey = 265,
    NtEnumerateValueKey = 266,
    NtFilterToken = 267,
    NtFlushBuffersFile = 268,
    NtFlushInstructionCache = 269,
    NtFlushKey = 270,
    NtFlushVirtualMemory = 271,
    NtGetContextThread = 272,
    NtGetNlsSectionPtr = 273,
    NtGetWriteWatch = 275,
    NtImpersonateAnonymousToken = 276,
    NtIsProcessInJob = 277,
    NtLoadKey = 278,
    NtLockVirtualMemory = 279,
    NtMakeTemporaryObject = 280,
    NtMapViewOfSectionEx = 281,
    NtNotifyChangeDirectoryFile = 282,
    NtNotifyChangeKey = 283,
    NtOpenEvent = 284,
    NtOpenKeyEx = 285,
    NtOpenMutant = 286,
    NtOpenProcess = 287,
    NtOpenSection = 288,
    NtOpenSemaphore = 289,
    NtOpenSymbolicLinkObject = 290,
    NtOpenThread = 291,
    NtOpenTimer = 292,
    NtPrivilegeCheck = 293,
    NtPulseEvent = 294,
    NtQueryAttributesFile = 295,
    NtQueryDefaultLocale = 296,
    NtQueryDefaultUILanguage = 297,
    NtQueryDirectoryObject = 298,
    NtQueryFullAttributesFile = 299,
    NtQueryInstallUILanguage = 300,
    NtQueryKey = 301,
    NtQueryPerformanceCounter = 302,
    NtQuerySymbolicLinkObject = 303,
    NtQuerySystemInformationEx = 304,
    NtQueryValueKey = 305,
    NtQueryVolumeInformationFile = 306,
    NtQueueApcThread = 307,
    NtQueueApcThreadEx2 = 308,
    NtRaiseException = 309,
    NtReadFileScatter = 310,
    NtReadVirtualMemory = 311,
    NtRemoveIoCompletionEx = 312,
    NtResetWriteWatch = 313,
    NtResumeThread = 314,
    NtSaveKey = 315,
    NtSetContextThread = 316,
    NtSetInformationObject = 317,
    NtSetInformationToken = 318,
    NtSetInformationVirtualMemory = 319,
    NtSetSystemInformation = 320,
    NtSetSystemTime = 321,
    NtSetValueKey = 322,
    NtSuspendThread = 323,
    NtUnloadKey = 324,
    NtUnlockVirtualMemory = 325,
    NtUnmapViewOfSectionEx = 326,
    NtWriteFileGather = 327,
    NtWriteVirtualMemory = 328,
    NtYieldExecution = 329,
    NtSetIoCompletionEx = 330,
    NtQueryEaFile = 331,
    NtSetEaFile = 332,
    NtQueryLicenseValue = 333,
    GetWindowRect = 511,
    SetWindowRect = 512,
    CreateCompatibleDc = 513,
    DeleteGdiObject = 514,
    CreateFontIndirect = 515,
    SelectGdiFont = 516,
    GetGdiTextMetrics = 517,
    GetGdiTextExtent = 518,
    GetWindowText = 519,
    SetWindowText = 520,
    GetClientRect = 521,
    GetParent = 522,
    ShowWindow = 523,
    InvalidateWindow = 524,
    BeginWindowPaint = 525,
    EndWindowPaint = 526,
    FillGdiRect = 527,
    BlitGdiSurface = 528,
    BitBltGdiSurface = 546,
    PresentGdiSurface = 529,
    PresentGdiWindow = 530,
    PresentGdiWindowRegion = 544,
    PostQuitMessage = 531,
    SetFocusWindow = 532,
    InjectKey = 533,
    /// Resolve one Wine relay thunk to its original PE export.
    
    /// Inspect one Wine relay descriptor during debug startup.
    
    /// Dispatch one x86-64 Wine syscall ordinal and copied Windows arguments.
    WineSyscall = 536,
    /// Set a native window rectangle from scalar Wine window-position fields.
    SetWindowRectValues = 537,
    /// Dispatch one Wine Unix-library call `(handle, code, args)`.
    WineUnixCall = 538,
    /// Arm one process-owned Win32 window timer.
    SetWindowTimer = 539,
    /// Remove one process-owned Win32 window timer.
    KillWindowTimer = 540,
    /// Test the current thread's alertable NT APC state.
    NtTestAlert = 541,
    /// Continue execution from a validated Windows context record.
    NtContinue = 542,
    /// Keep a named NT object in its namespace after its handles close.
    NtMakePermanentObject = 543,
    /// Query the primary DRM driver's native Vulkan admission contract.
    QueryVulkanCapability = 547,
    /// Submit one previously allocated native thread-pool work object.
    /// Release one process-owned native thread-pool work object.
    /// Release one process-owned native thread-pool timer object.
    /// Arm or cancel one process-owned native thread-pool timer object.
    /// Bind a connected desktop bridge socket capability to the current process.
    BindCompositor = 552,
    /// Render one IPv4 address as narrow dotted-quad text.
    /// Render one IPv4 address as wide dotted-quad text.
    /// Render one IPv4 address and port as narrow text, bounded by the caller's size.
    /// Render one IPv4 address and port as wide text, bounded by the caller's size.
    /// Parse narrow IPv4 text, reporting where the scan stopped.
    /// Parse wide IPv4 text, reporting where the scan stopped.
    /// Parse narrow IPv4 text with its optional port suffix.
    /// Parse wide IPv4 text with its optional port suffix.
    /// Render one IPv6 address as narrow text.
    /// Render one IPv6 address as wide text.
    /// Render one IPv6 address, scope and port as narrow text.
    /// Render one IPv6 address, scope and port as wide text.
    /// Parse narrow IPv6 text, reporting where the scan stopped.
    /// Parse wide IPv6 text, reporting where the scan stopped.
    /// Parse narrow IPv6 text with its scope and bracketed port.
    /// Parse wide IPv6 text with its scope and bracketed port.
    /// Translate one NT status without recording it on the thread block.
    /// Start one MD4 accumulation in the caller's context record.
    /// Absorb one message run into the caller's MD4 context record.
    /// Pad the held block and publish the MD4 digest.
    /// Take the caller's slim reader/writer lock for writing, blocking until no owner remains.
    /// Take the caller's slim reader/writer lock for reading, blocking while a writer waits.
    /// Drop one exclusive slim reader/writer claim and wake the next waiter.
    /// Drop one shared slim reader/writer claim and wake a writer when the last reader leaves.
    /// Take the caller's slim reader/writer lock for writing without blocking.
    /// Bump one condition variable's sequence word and release a single sleeper.
    /// Register a static unwind function table for one dynamically generated code range.
    /// Remove the dynamic unwind registration whose table is the caller's.
    /// Register a callback that supplies unwind entries for one code range on demand.
    /// Order two counted byte strings, optionally case-folded.
    /// Copy one counted UTF-16 string into a caller-owned buffer, truncating to its capacity.
    /// Report whether two counted UTF-16 strings hold the same text.
    /// Accumulate the CRC-32 of one byte run onto a caller-supplied residue.
    /// Locate the section header covering one image-relative address.
    /// Report whether one process handle names the calling process.
    /// Lower-case the ASCII letters of one NUL-terminated UTF-16 string in place.
    /// Raise one thread's alert flag by its thread id.
    NtAlertThreadByThreadId = 589,
    /// Raise the alert flag of every thread in a caller-supplied id array.
    NtAlertMultipleThreadByThreadId = 590,
    /// Consume this thread's alert flag, blocking until it is raised.
    NtWaitForAlertByThreadId = 591,
    /// Create a keyed-event rendezvous object.
    NtCreateKeyedEvent = 592,
    /// Open an existing named keyed-event rendezvous object.
    NtOpenKeyedEvent = 593,
    /// Block on one key until a releaser names the same key.
    NtWaitForKeyedEvent = 594,
    /// Block on one key until a waiter names the same key.
    NtReleaseKeyedEvent = 595,
    /// Report the processor the calling thread is running on.
    NtGetCurrentProcessorNumber = 596,
    /// Report whether two addresses map the same image or data file.
    NtAreMappedFilesTheSame = 597,
    /// Resume from a context record, optionally delivering a pending user APC first.
    NtContinueEx = 598,
    /// Open a handle to the next thread of one process.
    NtGetNextThread = 599,
    /// Map the locale file and report its address and locale identifier.
    NtInitializeNlsFiles = 600,
    /// Replace the system or user locale this process reports.
    NtSetDefaultLocale = 601,
    /// Replace the user interface language this process reports.
    NtSetDefaultUILanguage = 602,
    /// Store one window's extended-frame margins `(hwnd, left, right, top, bottom)`.
    DwmExtendFrame = 603,
    /// Bind (`a2` = 1) or release (`a2` = 0) display window `a1` as a client
    /// surface of window `a0` (`31gb§2`).
    BindClientSurface = 604,
    /// Open a named completion port `(handle_out, access, attributes)`.
    NtOpenIoCompletion = 605,
    /// Query a completion port `(handle, class, buffer, length, return_length)`.
    NtQueryIoCompletion = 606,
    /// Open a process's token with handle attributes `(process, access, attributes, handle_out)`.
    NtOpenProcessTokenEx = 607,
    /// Open a thread's token with handle attributes `(thread, access, as_self, attributes, handle_out)`.
    NtOpenThreadTokenEx = 608,
    /// Suspend every thread of a process `(process)`.
    NtSuspendProcess = 609,
    /// Resume every thread of a process `(process)`.
    NtResumeProcess = 610,
    /// Open the next process `(last, access, attributes, flags, handle_out)`.
    NtGetNextProcess = 611,
    /// Create a directory object `(handle_out, access, attributes)`.
    NtCreateDirectoryObject = 612,
    /// Watch a key, as NtNotifyChangeKey, with further keys `(key, count, attributes, event, apc, context, io, filter, subtree, buffer, length, async)`.
    NtNotifyChangeMultipleKeys = 613,
    /// Load a hive `(key_attributes, file_attributes, flags)`.
    NtLoadKey2 = 614,
    /// Load a hive `(key_attributes, file_attributes, flags, trust, event, access, root_out, io)`.
    NtLoadKeyEx = 615,
    /// Query several values `(key, entries, count, buffer, length_in_out, required)`.
    NtQueryMultipleValueKey = 616,
    /// Set key information `(key, class, info, length)`.
    NtSetInformationKey = 617,
    /// Replace a hive file `(new_attributes, key, old_attributes)`.
    NtReplaceKey = 618,
    /// Replace a key's contents from a hive file `(key, file, flags)`.
    NtRestoreKey = 619,
    /// Create a key in a transaction `(handle_out, access, attributes, index, class, options, transaction, disposition)`.
    NtCreateKeyTransacted = 620,
    /// Open a key in a transaction `(handle_out, access, attributes, transaction)`.
    NtOpenKeyTransacted = 621,
    /// Open a key in a transaction `(handle_out, access, attributes, options, transaction)`.
    NtOpenKeyTransactedEx = 622,
    /// Create a debug object `(handle_out, access, attributes, flags)`.
    NtCreateDebugObject = 623,
    /// Attach a debug object to a running process `(process, debug)`.
    NtDebugActiveProcess = 624,
    /// Detach a debug object from a process `(process, debug)`.
    NtRemoveProcessDebug = 625,
    /// Take a debug event `(debug, alertable, timeout, state_change_out)`.
    NtWaitForDebugEvent = 626,
    /// Continue a taken debug event `(debug, client_id, status)`.
    NtDebugContinue = 627,
    /// Query an event `(handle, class, info, length, return_length)`.
    NtQueryEvent = 628,
    /// Reset an event `(handle)`.
    NtClearEvent = 629,
    /// Query a semaphore `(handle, class, info, length, return_length)`.
    NtQuerySemaphore = 630,
    /// Query a timer `(handle, class, info, length, return_length)`.
    NtQueryTimer = 631,
    /// Report the timer resolution range and current value `(min, max, current)`.
    NtQueryTimerResolution = 632,
    /// Request or rescind a timer resolution `(resolution, set, current)`.
    NtSetTimerResolution = 633,
    /// Set an event, waking a waiter with a priority boost `(handle)`.
    NtSetEventBoostPriority = 634,
    /// Create an ALPC connection port `(handle, attributes, port_attributes)`.
    NtAlpcCreatePort = 635,
    /// Allocate a user-APC or I/O-completion reserve object `(handle, attributes, type)`.
    NtAllocateReserveObject = 636,
    /// Queue a user APC, flags in the reserve handle's low bits `(thread, reserve, routine, arg1, arg2, arg3)`.
    NtQueueApcThreadEx = 637,
    /// Alert a thread by handle.
    NtAlertThread = 638,
    /// Alert and resume one suspension level, returning the previous depth.
    NtAlertResumeThread = 639,
    /// Probe the kernel-debugger control channel.
    NtSystemDebugControl = 640,
    /// Delete a file or directory by object attributes.
    NtDeleteFile = 641,
    /// Flush a file with the extended flags/parameters accepted by the native ABI.
    NtFlushBuffersFileEx = 642,
    /// Publish the caller's writes to all threads before returning.
    NtFlushProcessWriteBuffers = 643,
    /// Wait on a 32-bit handle array using the native multiple-wait contract.
    NtWaitForMultipleObjects32 = 644,
    /// Set filesystem information on an open file or volume.
    NtSetVolumeInformationFile = 645,
}
impl NtService {
    /// Return the tagged entry selector emitted by an NTDLL syscall stub.
    /// # C: O(1)
    pub const fn entry(self) -> u64 { NT_SERVICE_NAMESPACE | self as u64 }
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCall { pub service: NtService, pub args: SyscallArgs }
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtMemoryCall {
    Allocate { process: u64, base: UserPtr<u64>, zero_bits: u64, size: UserPtr<u64>, allocation_type: u32, protect: u32 },
    Free { process: u64, base: UserPtr<u64>, size: UserPtr<u64>, free_type: u32 },
    Protect { process: u64, base: UserPtr<u64>, size: UserPtr<u64>, protect: u32, old_protect: UserPtr<u32> },
    Query { process: u64, address: u64, info_class: u32, info: UserPtr<u8>, info_size: u64, return_length: Option<UserPtr<u64>> },
    Flush { process: u64, address: UserPtr<u64>, size: UserPtr<u64>, io: Option<UserPtr<u8>> },
    Lock { process: u64, address: UserPtr<u64>, size: UserPtr<u64>, unknown: u32 },
    Unlock { process: u64, address: UserPtr<u64>, size: UserPtr<u64>, unknown: u32 },
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtThreadCall {
    GetContext { thread: u64, context: UserPtr<u8> },
    SetContext { thread: u64, context: UserPtr<u8> },
    GetNlsSection { section: u32, id: u32, unknown: u64, pointer: UserPtr<u64>, size: UserPtr<u64> },
}
#[repr(C)]
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// `MSG` on the 64-bit ABI: the record a retrieval fills whole, time and
/// screen point included.
pub struct NtWindowMessage { pub hwnd: u64, pub message: u32, pub padding: u32, pub wparam: u64, pub lparam: i64,
    pub time: u32, pub pt_x: i32, pub pt_y: i32, pub private: u32 }
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtWindowRect { pub left: i32, pub top: i32, pub right: i32, pub bottom: i32 }
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtGdiFont { pub height: i32, pub width: i32, pub weight: i32, pub italic: u32 }
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtGdiTextMetrics { pub height: i32, pub ascent: i32, pub descent: i32, pub average_width: i32, pub max_width: i32, pub character_width: i32 }
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtGdiTextExtent { pub width: i32, pub height: i32 }
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtWindowCall {
    Create { parent: u64, wndproc: u64 },
    Destroy { hwnd: u64 },
    Post { hwnd: u64, message: u32, wparam: u64, lparam: i64 },
    Peek { message: UserPtr<NtWindowMessage>, hwnd: u64, first: u32, last: u32, remove: u32 },
    Get { message: UserPtr<NtWindowMessage>, hwnd: u64, first: u32, last: u32 },
    DefaultProc { hwnd: u64, message: u32, wparam: u64, lparam: i64 },
    GetRect { hwnd: u64, rect: UserPtr<NtWindowRect> },
    SetRect { hwnd: u64, rect: UserPtr<NtWindowRect> },
    SetRectValues { hwnd: u64, left: i32, top: i32, right: i32, bottom: i32 },
    GetText { hwnd: u64, text: UserPtr<u16>, count: u32 },
    SetText { hwnd: u64, text: UserPtr<u16> },
    GetClientRect { hwnd: u64, rect: UserPtr<NtWindowRect> },
    GetParent { hwnd: u64 },
    Show { hwnd: u64, command: u32 },
    Invalidate { hwnd: u64, rect: Option<UserPtr<NtWindowRect>>, erase: bool },
    BeginPaint { hwnd: u64, rect: UserPtr<NtWindowRect> },
    EndPaint { hwnd: u64 },
    PostQuit { code: i32 },
    SetFocus { hwnd: u64 },
    InjectKey { key: u16, pressed: u32, repeat: u32 },
    SetTimer { hwnd: u64, id: u64, timeout_ms: u32, proc: u64 },
    KillTimer { hwnd: u64, id: u64 },
    /// Margins in MARGINS order; a negative one extends the frame over the whole client.
    ExtendFrame { hwnd: u64, left: i32, right: i32, top: i32, bottom: i32 },
    /// Raw words; the window owner validates the XID width and the state.
    ClientSurface { hwnd: u64, xid: u64, bind: u64 },
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtGdiCall {
    CreateDc { width: i32, height: i32 }, DeleteObject { handle: u32 }, CreateFont { font: UserPtr<NtGdiFont> },
    SelectFont { dc: u32, font: u32 }, GetTextMetrics { dc: u32, metrics: UserPtr<NtGdiTextMetrics> },
    GetTextExtent { dc: u32, count: u32, extent: UserPtr<NtGdiTextExtent>, text: UserPtr<u16> },
    FillRect { dc: u32, left: i32, top: i32, right: i32, bottom: i32, color: u32 },
    BlitSurface { dc: u32, pixels: UserPtr<u8>, x: i32, y: i32, width: u32, height: u32, stride: u32 },
    BitBltSurface { dst: u32, src: u32, dst_x: i32, dst_y: i32, src_x: i32, src_y: i32, width: i32, height: i32 },
    PresentSurface { dc: u32, x: i32, y: i32 },
    PresentWindow { hwnd: u32, dc: u32 },
    PresentWindowRegion { hwnd: u32, dc: u32, left: i32, top: i32, right: i32, bottom: i32 },
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtObjectCall {
    CreateEvent { handle: UserPtr<u32>, desired_access: u32, attributes: u64, event_type: u32, initial_state: u32 },
    CreateSemaphore { handle: UserPtr<u32>, desired_access: u32, attributes: u64, initial: i64, maximum: i64 },
    ReleaseSemaphore { handle: u32, count: u32, previous: Option<UserPtr<i32>> },
    CreateMutant { handle: UserPtr<u32>, desired_access: u32, attributes: u64, initial_owner: u32 },
    ReleaseMutant { handle: u32, previous: Option<UserPtr<i32>> },
    QueryMutant { handle: u32, class: u32, info: UserPtr<u8>, length: u32, return_length: Option<UserPtr<u32>> },
    Close { handle: u32 },
    SetEvent { handle: u32, previous: Option<UserPtr<i32>> },
    ResetEvent { handle: u32, previous: Option<UserPtr<i32>> },
    PulseEvent { handle: u32, previous: Option<UserPtr<i32>> },
    WaitEvent { handle: u32, alertable: u32, timeout: Option<UserPtr<i64>> },
    WaitMultiple { count: u32, handles: UserPtr<u32>, wait_type: u32, alertable: u32, timeout: Option<UserPtr<i64>> },
    WaitMultiple32 { count: u32, handles: UserPtr<u32>, wait_type: u32, alertable: u32, timeout: Option<UserPtr<i64>> },
    CreateSection { handle: UserPtr<u32>, desired_access: u32, size: u64, protect: u32, attributes: u64, allocation_attributes: u32, file: u32 },
    CreateSectionNative { handle: UserPtr<u32>, desired_access: u32, size: u64, protect: u32, attributes: u64, allocation_attributes: u32, file: u32 },
    MapViewOfSection { section: u32, process: u64, base: UserPtr<u64>, zero_bits: u64, offset: u64, size: UserPtr<u64>, protect: u32 },
    MapViewOfSectionNative { section: u32, process: u64, base: UserPtr<u64>, zero_bits: u64, offset: u64, size: UserPtr<u64>, protect: u32 },
    UnmapViewOfSection { process: u64, base: u64 },
    UnmapViewOfSectionEx { process: u64, base: u64, flags: u32 },
    QuerySection { section: u32, class: u32, info: UserPtr<u8>, length: u32, return_length: Option<UserPtr<u64>> },
    OpenProcess { handle: UserPtr<u32>, desired_access: u32, attributes: Option<UserPtr<u8>>, client_id: UserPtr<u8> },
    OpenThread { handle: UserPtr<u32>, desired_access: u32, attributes: Option<UserPtr<u8>>, client_id: UserPtr<u8> },
    /// The six declared arguments the argument slots carry; the other five are
    /// frame words the executor reads.
    CreateThreadEx { handle: UserPtr<u32>, desired_access: u32, attributes: u64, process: u64, start: u64, parameter: u64 },
    TerminateThread { thread: u64, status: u64 },
    ResumeThread { thread: u64, count: Option<UserPtr<u32>> },
    SuspendThread { thread: u64, count: Option<UserPtr<u32>> },
    DuplicateObject { request: UserPtr<NtDuplicateObjectRequest> },
    DuplicateToken { token: u32, access: u32, attributes: u64, effective_only: u32, token_type: u32, handle: UserPtr<u32> },
    CreateTimer { handle: UserPtr<u32>, desired_access: u32, attributes: u64, timer_type: u32 },
    SetTimer { handle: u32, due_time: i64, period_ms: u32 },
    CancelTimer { handle: u32, previous: Option<UserPtr<u32>> },
    CreateIoCompletion { handle: UserPtr<u32>, desired_access: u32, concurrency: u32 },
    SetIoCompletion { request: UserPtr<NtCompletionPacket> },
    RemoveIoCompletion { request: UserPtr<NtRemoveIoCompletionRequest> },
    SignalAndWait { signal: u32, wait: u32, alertable: u32, timeout: Option<UserPtr<i64>> },
    OpenProcessToken { process: u64, desired_access: u32, handle: UserPtr<u32> },
    OpenThreadToken { thread: u64, desired_access: u32, open_as_self: u32, handle: UserPtr<u32> },
    QueryToken { token: u32, class: u32, info: Option<UserPtr<u8>>, length: u32, return_length: Option<UserPtr<u32>> },
    QueryObject { handle: u32, class: u32, info: UserPtr<u8>, length: u32, return_length: Option<UserPtr<u32>> },
    QuerySecurity { handle: u32, security_information: u32, descriptor: UserPtr<u8>, length: u32, return_length: Option<UserPtr<u32>> },
    SetSecurity { handle: u32, security_information: u32, descriptor: UserPtr<u8> },
    CompareObjects { first: u64, second: u64 },
    QueueApc { thread: u64, routine: u64, argument1: u64, argument2: u64, argument3: u64, flags: u32 },
}
/// Native x86-64 `NtCreateUserProcess` argument record. The first six words
/// arrive in registers; `decode_user_process` receives the remaining five
/// words from the caller's stack after the syscall frame has been validated.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCreateUserProcessCall {
    pub process_handle: UserPtr<u32>,
    pub thread_handle: UserPtr<u32>,
    pub process_access: u32,
    pub thread_access: u32,
    pub process_attributes: Option<UserPtr<u8>>,
    pub thread_attributes: Option<UserPtr<u8>>,
    pub process_flags: u32,
    pub thread_flags: u32,
    pub process_parameters: UserPtr<u8>,
    pub create_info: UserPtr<u8>,
    pub attribute_list: UserPtr<u8>,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCompletionPacket {
    pub handle: u32,
    pub padding: u32,
    pub key: u64,
    pub overlapped: u64,
    pub status: u32,
    pub status_padding: u32,
    pub information: u64,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtRemoveIoCompletionRequest {
    pub handle: u32,
    pub padding: u32,
    pub key: u64,
    pub overlapped: u64,
    pub status: u64,
    pub information: u64,
    pub timeout: i64,
}
/// x86-64 request records used by tagged NT file services; pointer words remain integers until adapter validation.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCreateFileRequest {
    pub handle: u64,
    pub desired_access: u32,
    pub object_attributes: u64,
    pub allocation_size: u64,
    pub file_attributes: u32,
    pub share_access: u32,
    pub disposition: u32,
    pub options: u32,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtOpenFileRequest {
    pub handle: u64,
    pub desired_access: u32,
    pub object_attributes: u64,
    pub share_access: u32,
    pub options: u32,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtFileIoRequest {
    pub handle: u32,
    pub event: u32,
    pub io_status: u64,
    pub buffer: u64,
    pub length: u32,
    pub offset: u64,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtFileInformationRequest {
    pub handle: u32,
    pub io_status: u64,
    pub information: u64,
    pub length: u32,
    pub information_class: u32,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtLockFileRequest {
    pub handle: u32,
    pub flags: u32,
    pub io_status: u64,
    pub offset: u64,
    pub length: u64,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtUnlockFileRequest {
    pub handle: u32,
    pub padding: u32,
    pub io_status: u64,
    pub offset: u64,
    pub length: u64,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtDuplicateObjectRequest {
    pub source_process: u64,
    pub source: u32,
    pub source_padding: u32,
    pub target_process: u64,
    pub target: u64,
    pub desired_access: u32,
    pub attributes: u32,
    pub options: u32,
    pub options_padding: u32,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtFileCall {
    QueryAttributes { attributes: UserPtr<u8>, information: UserPtr<u8> },
    QueryFullAttributes { attributes: UserPtr<u8>, information: UserPtr<u8> },
    Create { request: UserPtr<NtCreateFileRequest> },
    Open { request: UserPtr<NtOpenFileRequest> },
    Read { request: UserPtr<NtFileIoRequest> },
    Write { request: UserPtr<NtFileIoRequest> },
    QueryInformation { request: UserPtr<NtFileInformationRequest> },
    QueryVolumeInformation { handle: u32, io_status: UserPtr<u8>, information: UserPtr<u8>, length: u32, information_class: u32 },
    SetVolumeInformation { handle: u32, io_status: UserPtr<u8>, information: UserPtr<u8>, length: u32, information_class: u32 },
    SetInformation { request: UserPtr<NtFileInformationRequest> },
    QueryDirectory { request: UserPtr<NtFileInformationRequest> },
    Lock { request: UserPtr<NtLockFileRequest> },
    Unlock { request: UserPtr<NtUnlockFileRequest> },
    Cancel { handle: u32, io_status: UserPtr<u8> },
    CancelEx { handle: u32, io: Option<UserPtr<u8>>, io_status: UserPtr<u8> },
    CancelSynchronous { handle: u64, io: Option<UserPtr<u8>>, io_status: UserPtr<u8> },
    Flush { handle: u32, io_status: UserPtr<u8> },
    FlushEx { handle: u32, flags: u32, params: u64, size: u32, io_status: UserPtr<u8> },
}
/// Decode an oxide NT service selector and preserve its six arguments. # C: O(1)
pub fn decode(service: u32, args: SyscallArgs) -> Option<NtCall> {
    if service == 218 { return Some(NtCall { service: NtService::CallbackReturn, args }); }
    if service == 219 { return Some(NtCall { service: NtService::OpenDirectoryObject, args }); }
    if service == 552 { return Some(NtCall { service: NtService::BindCompositor, args }); }
    if service == 511 { return Some(NtCall { service: NtService::GetWindowRect, args }); }
    if service == 512 { return Some(NtCall { service: NtService::SetWindowRect, args }); }
    if service == 513 { return Some(NtCall { service: NtService::CreateCompatibleDc, args }); }
    if service == 514 { return Some(NtCall { service: NtService::DeleteGdiObject, args }); }
    if service == 515 { return Some(NtCall { service: NtService::CreateFontIndirect, args }); }
    if service == 516 { return Some(NtCall { service: NtService::SelectGdiFont, args }); }
    if service == 517 { return Some(NtCall { service: NtService::GetGdiTextMetrics, args }); }
    if service == 518 { return Some(NtCall { service: NtService::GetGdiTextExtent, args }); }
    if service == 519 { return Some(NtCall { service: NtService::GetWindowText, args }); }
    if service == 520 { return Some(NtCall { service: NtService::SetWindowText, args }); }
    if service == 521 { return Some(NtCall { service: NtService::GetClientRect, args }); }
    if service == 522 { return Some(NtCall { service: NtService::GetParent, args }); }
    if service == 523 { return Some(NtCall { service: NtService::ShowWindow, args }); }
    if service == 524 { return Some(NtCall { service: NtService::InvalidateWindow, args }); }
    if service == 525 { return Some(NtCall { service: NtService::BeginWindowPaint, args }); }
    if service == 526 { return Some(NtCall { service: NtService::EndWindowPaint, args }); }
    if service == 527 { return Some(NtCall { service: NtService::FillGdiRect, args }); }
    if service == 528 { return Some(NtCall { service: NtService::BlitGdiSurface, args }); }
    if service == 546 { return Some(NtCall { service: NtService::BitBltGdiSurface, args }); }
    if service == 529 { return Some(NtCall { service: NtService::PresentGdiSurface, args }); }
    if service == 530 { return Some(NtCall { service: NtService::PresentGdiWindow, args }); }
    if service == 544 { return Some(NtCall { service: NtService::PresentGdiWindowRegion, args }); }
    if service == 547 { return Some(NtCall { service: NtService::QueryVulkanCapability, args }); }
    if service == 531 { return Some(NtCall { service: NtService::PostQuitMessage, args }); }
    if service == 532 { return Some(NtCall { service: NtService::SetFocusWindow, args }); }
    if service == 533 { return Some(NtCall { service: NtService::InjectKey, args }); }
    if service == 536 { return Some(NtCall { service: NtService::WineSyscall, args }); }
    if service == 537 { return Some(NtCall { service: NtService::SetWindowRectValues, args }); }
    if service == 538 { return Some(NtCall { service: NtService::WineUnixCall, args }); }
    if service == 247 { return Some(NtCall { service: NtService::NtAccessCheck, args }); }
    if service == 248 { return Some(NtCall { service: NtService::NtAdjustGroupsToken, args }); }
    if service == 249 { return Some(NtCall { service: NtService::NtAdjustPrivilegesToken, args }); }
    if service == 250 { return Some(NtCall { service: NtService::NtAllocateLocallyUniqueId, args }); }
    if service == 251 { return Some(NtCall { service: NtService::NtAllocateVirtualMemoryEx, args }); }
    if service == 252 { return Some(NtCall { service: NtService::NtCancelIoFile, args }); }
    if service == 253 { return Some(NtCall { service: NtService::NtCancelIoFileEx, args }); }
    if service == 254 { return Some(NtCall { service: NtService::NtCancelSynchronousIoFile, args }); }
    if service == 255 { return Some(NtCall { service: NtService::NtCompareObjects, args }); }
    if service == 256 { return Some(NtCall { service: NtService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter, args }); }
    if service == 257 { return Some(NtCall { service: NtService::NtCreateNamedPipeFile, args }); }
    if service == 258 { return Some(NtCall { service: NtService::NtCreateSectionEx, args }); }
    if service == 259 { return Some(NtCall { service: NtService::NtCreateSymbolicLinkObject, args }); }
    if service == 260 { return Some(NtCall { service: NtService::NtCreateUserProcess, args }); }
    if service == 261 { return Some(NtCall { service: NtService::NtDelayExecution, args }); }
    if service == 262 { return Some(NtCall { service: NtService::NtDeleteKey, args }); }
    if service == 263 { return Some(NtCall { service: NtService::NtDeleteValueKey, args }); }
    if service == 264 { return Some(NtCall { service: NtService::NtDuplicateToken, args }); }
    if service == 265 { return Some(NtCall { service: NtService::NtEnumerateKey, args }); }
    if service == 266 { return Some(NtCall { service: NtService::NtEnumerateValueKey, args }); }
    if service == 267 { return Some(NtCall { service: NtService::NtFilterToken, args }); }
    if service == 268 { return Some(NtCall { service: NtService::NtFlushBuffersFile, args }); }
    if service == 269 { return Some(NtCall { service: NtService::NtFlushInstructionCache, args }); }
    if service == 270 { return Some(NtCall { service: NtService::NtFlushKey, args }); }
    if service == 271 { return Some(NtCall { service: NtService::NtFlushVirtualMemory, args }); }
    if service == 272 { return Some(NtCall { service: NtService::NtGetContextThread, args }); }
    if service == 273 { return Some(NtCall { service: NtService::NtGetNlsSectionPtr, args }); }
    if service == 275 { return Some(NtCall { service: NtService::NtGetWriteWatch, args }); }
    if service == 276 { return Some(NtCall { service: NtService::NtImpersonateAnonymousToken, args }); }
    if service == 277 { return Some(NtCall { service: NtService::NtIsProcessInJob, args }); }
    if service == 278 { return Some(NtCall { service: NtService::NtLoadKey, args }); }
    if service == 279 { return Some(NtCall { service: NtService::NtLockVirtualMemory, args }); }
    if service == 280 { return Some(NtCall { service: NtService::NtMakeTemporaryObject, args }); }
    if service == 281 { return Some(NtCall { service: NtService::NtMapViewOfSectionEx, args }); }
    if service == 282 { return Some(NtCall { service: NtService::NtNotifyChangeDirectoryFile, args }); }
    if service == 283 { return Some(NtCall { service: NtService::NtNotifyChangeKey, args }); }
    if service == 284 { return Some(NtCall { service: NtService::NtOpenEvent, args }); }
    if service == 285 { return Some(NtCall { service: NtService::NtOpenKeyEx, args }); }
    if service == 286 { return Some(NtCall { service: NtService::NtOpenMutant, args }); }
    if service == 287 { return Some(NtCall { service: NtService::NtOpenProcess, args }); }
    if service == 288 { return Some(NtCall { service: NtService::NtOpenSection, args }); }
    if service == 289 { return Some(NtCall { service: NtService::NtOpenSemaphore, args }); }
    if service == 290 { return Some(NtCall { service: NtService::NtOpenSymbolicLinkObject, args }); }
    if service == 291 { return Some(NtCall { service: NtService::NtOpenThread, args }); }
    if service == 292 { return Some(NtCall { service: NtService::NtOpenTimer, args }); }
    if service == 293 { return Some(NtCall { service: NtService::NtPrivilegeCheck, args }); }
    if service == 294 { return Some(NtCall { service: NtService::NtPulseEvent, args }); }
    if service == 295 { return Some(NtCall { service: NtService::NtQueryAttributesFile, args }); }
    if service == 296 { return Some(NtCall { service: NtService::NtQueryDefaultLocale, args }); }
    if service == 297 { return Some(NtCall { service: NtService::NtQueryDefaultUILanguage, args }); }
    if service == 298 { return Some(NtCall { service: NtService::NtQueryDirectoryObject, args }); }
    if service == 331 { return Some(NtCall { service: NtService::NtQueryEaFile, args }); }
    if service == 299 { return Some(NtCall { service: NtService::NtQueryFullAttributesFile, args }); }
    if service == 300 { return Some(NtCall { service: NtService::NtQueryInstallUILanguage, args }); }
    if service == 301 { return Some(NtCall { service: NtService::NtQueryKey, args }); }
    if service == 302 { return Some(NtCall { service: NtService::NtQueryPerformanceCounter, args }); }
    if service == 303 { return Some(NtCall { service: NtService::NtQuerySymbolicLinkObject, args }); }
    if service == 304 { return Some(NtCall { service: NtService::NtQuerySystemInformationEx, args }); }
    if service == 305 { return Some(NtCall { service: NtService::NtQueryValueKey, args }); }
    if service == 306 { return Some(NtCall { service: NtService::NtQueryVolumeInformationFile, args }); }
    if service == 307 { return Some(NtCall { service: NtService::NtQueueApcThread, args }); }
    if service == 308 { return Some(NtCall { service: NtService::NtQueueApcThreadEx2, args }); }
    if service == 309 { return Some(NtCall { service: NtService::NtRaiseException, args }); }
    if service == 310 { return Some(NtCall { service: NtService::NtReadFileScatter, args }); }
    if service == 311 { return Some(NtCall { service: NtService::NtReadVirtualMemory, args }); }
    if service == 312 { return Some(NtCall { service: NtService::NtRemoveIoCompletionEx, args }); }
    if service == 313 { return Some(NtCall { service: NtService::NtResetWriteWatch, args }); }
    if service == 314 { return Some(NtCall { service: NtService::NtResumeThread, args }); }
    if service == 315 { return Some(NtCall { service: NtService::NtSaveKey, args }); }
    if service == 316 { return Some(NtCall { service: NtService::NtSetContextThread, args }); }
    if service == 317 { return Some(NtCall { service: NtService::NtSetInformationObject, args }); }
    if service == 318 { return Some(NtCall { service: NtService::NtSetInformationToken, args }); }
    if service == 319 { return Some(NtCall { service: NtService::NtSetInformationVirtualMemory, args }); }
    if service == 320 { return Some(NtCall { service: NtService::NtSetSystemInformation, args }); }
    if service == 321 { return Some(NtCall { service: NtService::NtSetSystemTime, args }); }
    if service == 322 { return Some(NtCall { service: NtService::NtSetValueKey, args }); }
    if service == 323 { return Some(NtCall { service: NtService::NtSuspendThread, args }); }
    if service == 324 { return Some(NtCall { service: NtService::NtUnloadKey, args }); }
    if service == 325 { return Some(NtCall { service: NtService::NtUnlockVirtualMemory, args }); }
    if service == 326 { return Some(NtCall { service: NtService::NtUnmapViewOfSectionEx, args }); }
    if service == 327 { return Some(NtCall { service: NtService::NtWriteFileGather, args }); }
    if service == 328 { return Some(NtCall { service: NtService::NtWriteVirtualMemory, args }); }
    if service == 329 { return Some(NtCall { service: NtService::NtYieldExecution, args }); }
    if service == 330 { return Some(NtCall { service: NtService::NtSetIoCompletionEx, args }); }
    if service == 332 { return Some(NtCall { service: NtService::NtSetEaFile, args }); }
    if service == 333 { return Some(NtCall { service: NtService::NtQueryLicenseValue, args }); }
    if service == 543 { return Some(NtCall { service: NtService::NtMakePermanentObject, args }); }
    if service == 539 { return Some(NtCall { service: NtService::SetWindowTimer, args }); }
    if service == 540 { return Some(NtCall { service: NtService::KillWindowTimer, args }); }
    if service == 541 { return Some(NtCall { service: NtService::NtTestAlert, args }); }
    if service == 542 { return Some(NtCall { service: NtService::NtContinue, args }); }
    if service == 589 { return Some(NtCall { service: NtService::NtAlertThreadByThreadId, args }); }
    if service == 590 { return Some(NtCall { service: NtService::NtAlertMultipleThreadByThreadId, args }); }
    if service == 591 { return Some(NtCall { service: NtService::NtWaitForAlertByThreadId, args }); }
    if service == 592 { return Some(NtCall { service: NtService::NtCreateKeyedEvent, args }); }
    if service == 593 { return Some(NtCall { service: NtService::NtOpenKeyedEvent, args }); }
    if service == 594 { return Some(NtCall { service: NtService::NtWaitForKeyedEvent, args }); }
    if service == 595 { return Some(NtCall { service: NtService::NtReleaseKeyedEvent, args }); }
    if service == 596 { return Some(NtCall { service: NtService::NtGetCurrentProcessorNumber, args }); }
    if service == 597 { return Some(NtCall { service: NtService::NtAreMappedFilesTheSame, args }); }
    if service == 598 { return Some(NtCall { service: NtService::NtContinueEx, args }); }
    if service == 599 { return Some(NtCall { service: NtService::NtGetNextThread, args }); }
    if service == 600 { return Some(NtCall { service: NtService::NtInitializeNlsFiles, args }); }
    if service == 601 { return Some(NtCall { service: NtService::NtSetDefaultLocale, args }); }
    if service == 602 { return Some(NtCall { service: NtService::NtSetDefaultUILanguage, args }); }
    if service == 603 { return Some(NtCall { service: NtService::DwmExtendFrame, args }); }
    if service == 604 { return Some(NtCall { service: NtService::BindClientSurface, args }); }
    if service == 605 { return Some(NtCall { service: NtService::NtOpenIoCompletion, args }); }
    if service == 606 { return Some(NtCall { service: NtService::NtQueryIoCompletion, args }); }
    if service == 607 { return Some(NtCall { service: NtService::NtOpenProcessTokenEx, args }); }
    if service == 608 { return Some(NtCall { service: NtService::NtOpenThreadTokenEx, args }); }
    if service == 609 { return Some(NtCall { service: NtService::NtSuspendProcess, args }); }
    if service == 610 { return Some(NtCall { service: NtService::NtResumeProcess, args }); }
    if service == 611 { return Some(NtCall { service: NtService::NtGetNextProcess, args }); }
    if service == 612 { return Some(NtCall { service: NtService::NtCreateDirectoryObject, args }); }
    if service == 613 { return Some(NtCall { service: NtService::NtNotifyChangeMultipleKeys, args }); }
    if service == 614 { return Some(NtCall { service: NtService::NtLoadKey2, args }); }
    if service == 615 { return Some(NtCall { service: NtService::NtLoadKeyEx, args }); }
    if service == 616 { return Some(NtCall { service: NtService::NtQueryMultipleValueKey, args }); }
    if service == 617 { return Some(NtCall { service: NtService::NtSetInformationKey, args }); }
    if service == 618 { return Some(NtCall { service: NtService::NtReplaceKey, args }); }
    if service == 619 { return Some(NtCall { service: NtService::NtRestoreKey, args }); }
    if service == 620 { return Some(NtCall { service: NtService::NtCreateKeyTransacted, args }); }
    if service == 621 { return Some(NtCall { service: NtService::NtOpenKeyTransacted, args }); }
    if service == 622 { return Some(NtCall { service: NtService::NtOpenKeyTransactedEx, args }); }
    if service == 623 { return Some(NtCall { service: NtService::NtCreateDebugObject, args }); }
    if service == 624 { return Some(NtCall { service: NtService::NtDebugActiveProcess, args }); }
    if service == 625 { return Some(NtCall { service: NtService::NtRemoveProcessDebug, args }); }
    if service == 626 { return Some(NtCall { service: NtService::NtWaitForDebugEvent, args }); }
    if service == 627 { return Some(NtCall { service: NtService::NtDebugContinue, args }); }
    if service == 628 { return Some(NtCall { service: NtService::NtQueryEvent, args }); }
    if service == 629 { return Some(NtCall { service: NtService::NtClearEvent, args }); }
    if service == 630 { return Some(NtCall { service: NtService::NtQuerySemaphore, args }); }
    if service == 631 { return Some(NtCall { service: NtService::NtQueryTimer, args }); }
    if service == 632 { return Some(NtCall { service: NtService::NtQueryTimerResolution, args }); }
    if service == 633 { return Some(NtCall { service: NtService::NtSetTimerResolution, args }); }
    if service == 634 { return Some(NtCall { service: NtService::NtSetEventBoostPriority, args }); }
    if service == 635 { return Some(NtCall { service: NtService::NtAlpcCreatePort, args }); }
    if service == 636 { return Some(NtCall { service: NtService::NtAllocateReserveObject, args }); }
    if service == 638 { return Some(NtCall { service: NtService::NtAlertThread, args }); }
    if service == 639 { return Some(NtCall { service: NtService::NtAlertResumeThread, args }); }
    if service == 637 { return Some(NtCall { service: NtService::NtQueueApcThreadEx, args }); }
    if service == 640 { return Some(NtCall { service: NtService::NtSystemDebugControl, args }); }
    if service == 641 { return Some(NtCall { service: NtService::NtDeleteFile, args }); }
    if service == 642 { return Some(NtCall { service: NtService::NtFlushBuffersFileEx, args }); }
    if service == 643 { return Some(NtCall { service: NtService::NtFlushProcessWriteBuffers, args }); }
    if service == 644 { return Some(NtCall { service: NtService::NtWaitForMultipleObjects32, args }); }
    if service == 645 { return Some(NtCall { service: NtService::NtSetVolumeInformationFile, args }); }
    let service = match service {
        0 => NtService::AllocateVirtualMemory,
        1 => NtService::FreeVirtualMemory,
        2 => NtService::ProtectVirtualMemory,
        3 => NtService::QueryVirtualMemory,
        4 => NtService::TerminateProcess,
        5 => NtService::CreateEvent,
        6 => NtService::Close,
        7 => NtService::SetEvent,
        8 => NtService::ResetEvent,
        9 => NtService::WaitForSingleObject,
        10 => NtService::CreateFile,
        11 => NtService::OpenFile,
        12 => NtService::ReadFile,
        13 => NtService::WriteFile,
        14 => NtService::QueryInformationFile,
        15 => NtService::SetInformationFile,
        16 => NtService::QueryDirectoryFile,
        17 => NtService::WaitForMultipleObjects,
        18 => NtService::CreateSection,
        19 => NtService::MapViewOfSection,
        20 => NtService::UnmapViewOfSection,
        21 => NtService::QueryInformationProcess,
        22 => NtService::CreateThreadEx,
        23 => NtService::TerminateThread,
        24 => NtService::QueryInformationThread,
        
        
        27 => NtService::CreateWindow,
        28 => NtService::DestroyWindow,
        29 => NtService::PostMessage,
        30 => NtService::PeekMessage,
        31 => NtService::GetMessage, 32 => NtService::DefaultWindowProc, 36 => NtService::CreateSemaphore, 37 => NtService::ReleaseSemaphore, 39 => NtService::CreateMutant, 40 => NtService::ReleaseMutant, 41 => NtService::QueryMutant, 42 => NtService::CreateKey, 43 => NtService::OpenKey, 46 => NtService::LockFile, 47 => NtService::UnlockFile, 48 => NtService::DuplicateObject, 49 => NtService::CreateTimer, 50 => NtService::SetTimer, 51 => NtService::CancelTimer, 52 => NtService::CreateIoCompletion, 53 => NtService::SetIoCompletion, 54 => NtService::RemoveIoCompletion, 55 => NtService::SignalAndWait, 56 => NtService::OpenProcessToken, 57 => NtService::OpenThreadToken, 58 => NtService::QueryToken, 61 => NtService::QueryObject, 64 => NtService::QuerySecurityObject, 67 => NtService::RenameKey, 68 => NtService::SetSecurityObject,
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        102 => NtService::AddAtom,
        103 => NtService::AssignProcessToJobObject,
        104 => NtService::CreateJobObject,
        105 => NtService::CreateMailslotFile,
        106 => NtService::DeleteAtom,
        107 => NtService::DeviceIoControlFile,
        108 => NtService::FindAtom,
        109 => NtService::FsControlFile,
        110 => NtService::OpenJobObject,
        111 => NtService::PowerInformation,
        112 => NtService::QueryInformationAtom,
        113 => NtService::QueryInformationJobObject,
        114 => NtService::QuerySection,
        115 => NtService::QuerySystemInformation,
        116 => NtService::QuerySystemTime,
        117 => NtService::SetInformationDebugObject,
        118 => NtService::SetInformationJobObject,
        119 => NtService::SetInformationProcess,
        120 => NtService::SetInformationThread,
        121 => NtService::SetThreadExecutionState, 122 => NtService::TerminateJobObject,
        
        _ => return None,
    };
    Some(NtCall { service, args })
}
/// Decode the tagged NT entry word used by the personality boundary. # C: O(1)
pub fn decode_entry(entry: u64, args: SyscallArgs) -> Option<NtCall> {
    if entry >> 32 != NT_SERVICE_NAMESPACE >> 32 { return None; }
    decode(entry as u32, args)
}
/// Validate pointer-bearing argument shapes for the initial memory services. # C: O(1)
#[allow(unreachable_patterns)]
pub fn decode_memory(call: NtCall) -> Result<NtMemoryCall, Errno> {
    let a = call.args;
    match call.service {
        NtService::SetWindowRectValues | NtService::BindCompositor | NtService::DwmExtendFrame | NtService::BindClientSurface => Err(Errno::Enosys),
        NtService::AllocateVirtualMemory => Ok(NtMemoryCall::Allocate {
            process: a.a0, base: UserPtr::new(a.a1)?, zero_bits: a.a2,
            size: UserPtr::new(a.a3)?, allocation_type: a.a4 as u32, protect: a.a5 as u32,
        }),
        NtService::NtAllocateVirtualMemoryEx => Ok(NtMemoryCall::Allocate {
            process: a.a0, base: UserPtr::new(a.a1)?, zero_bits: 0,
            size: UserPtr::new(a.a2)?, allocation_type: a.a3 as u32, protect: a.a4 as u32,
        }),
        NtService::FreeVirtualMemory => Ok(NtMemoryCall::Free {
            process: a.a0, base: UserPtr::new(a.a1)?, size: UserPtr::new(a.a2)?, free_type: a.a3 as u32,
        }),
        NtService::ProtectVirtualMemory => Ok(NtMemoryCall::Protect {
            process: a.a0, base: UserPtr::new(a.a1)?, size: UserPtr::new(a.a2)?,
            protect: a.a3 as u32, old_protect: UserPtr::new(a.a4)?,
        }),
        NtService::QueryVirtualMemory => Ok(NtMemoryCall::Query {
            process: a.a0, address: a.a1, info_class: a.a2 as u32, info: UserPtr::new(a.a3)?,
            info_size: a.a4, return_length: optional_ptr(a.a5)?,
        }),
        NtService::NtFlushVirtualMemory => Ok(NtMemoryCall::Flush {
            process: a.a0, address: UserPtr::new(a.a1)?, size: UserPtr::new(a.a2)?, io: optional_ptr(a.a3)?,
        }),
        NtService::NtLockVirtualMemory => Ok(NtMemoryCall::Lock {
            process: a.a0, address: UserPtr::new(a.a1)?, size: UserPtr::new(a.a2)?, unknown: a.a3 as u32,
        }),
        NtService::NtUnlockVirtualMemory => Ok(NtMemoryCall::Unlock {
            process: a.a0, address: UserPtr::new(a.a1)?, size: UserPtr::new(a.a2)?, unknown: a.a3 as u32,
        }),
        NtService::NtGetContextThread => Err(Errno::Enosys),
        NtService::NtGetNlsSectionPtr => Err(Errno::Enosys),
        NtService::NtGetWriteWatch => Err(Errno::Enosys),
        NtService::NtImpersonateAnonymousToken => Err(Errno::Enosys),
        NtService::NtIsProcessInJob => Err(Errno::Enosys),
        NtService::NtLoadKey => Err(Errno::Enosys),
        NtService::TerminateProcess => Err(Errno::Enosys),
        NtService::CallbackReturn | NtService::OpenDirectoryObject => Err(Errno::Enosys),
        NtService::NtAlertThread | NtService::NtAlertResumeThread | NtService::NtAlertThreadByThreadId | NtService::NtAlertMultipleThreadByThreadId | NtService::NtWaitForAlertByThreadId | NtService::NtCreateKeyedEvent | NtService::NtOpenKeyedEvent | NtService::NtWaitForKeyedEvent | NtService::NtReleaseKeyedEvent | NtService::NtGetCurrentProcessorNumber | NtService::NtAreMappedFilesTheSame | NtService::NtContinueEx | NtService::NtGetNextThread | NtService::NtInitializeNlsFiles | NtService::NtSetDefaultLocale | NtService::NtSetDefaultUILanguage => Err(Errno::Enosys), NtService::NtOpenIoCompletion | NtService::NtQueryIoCompletion => Err(Errno::Enosys), NtService::NtOpenProcessTokenEx | NtService::NtOpenThreadTokenEx | NtService::NtSuspendProcess | NtService::NtResumeProcess | NtService::NtGetNextProcess | NtService::NtCreateDirectoryObject | NtService::NtNotifyChangeMultipleKeys | NtService::NtLoadKey2 | NtService::NtLoadKeyEx | NtService::NtQueryMultipleValueKey | NtService::NtSetInformationKey | NtService::NtReplaceKey | NtService::NtRestoreKey | NtService::NtCreateKeyTransacted | NtService::NtOpenKeyTransacted | NtService::NtOpenKeyTransactedEx | NtService::NtCreateDebugObject | NtService::NtDebugActiveProcess | NtService::NtRemoveProcessDebug | NtService::NtWaitForDebugEvent | NtService::NtDebugContinue => Err(Errno::Enosys), NtService::NtQueryEvent | NtService::NtClearEvent | NtService::NtQuerySemaphore | NtService::NtQueryTimer => Err(Errno::Enosys), NtService::NtQueryTimerResolution | NtService::NtSetTimerResolution | NtService::NtSetEventBoostPriority | NtService::NtAlpcCreatePort | NtService::NtAllocateReserveObject | NtService::NtQueueApcThreadEx => Err(Errno::Enosys),
        NtService::AddAtom | NtService::AssignProcessToJobObject | NtService::CreateJobObject | NtService::CreateMailslotFile | NtService::DeleteAtom | NtService::DeviceIoControlFile | NtService::FindAtom | NtService::FsControlFile | NtService::OpenJobObject | NtService::PowerInformation | NtService::QueryInformationAtom | NtService::QueryInformationJobObject | NtService::QuerySection | NtService::QuerySystemInformation | NtService::QuerySystemTime => Err(Errno::Enosys),
        NtService::SetInformationDebugObject | NtService::SetInformationJobObject | NtService::SetInformationProcess | NtService::SetInformationThread | NtService::SetThreadExecutionState | NtService::TerminateJobObject => Err(Errno::Enosys),
        NtService::CreateEvent | NtService::Close | NtService::SetEvent | NtService::ResetEvent
        | NtService::WaitForSingleObject | NtService::WaitForMultipleObjects | NtService::CreateFile | NtService::OpenFile
        | NtService::ReadFile | NtService::WriteFile | NtService::QueryInformationFile
        | NtService::SetInformationFile | NtService::QueryDirectoryFile
        | NtService::CreateSection | NtService::MapViewOfSection | NtService::UnmapViewOfSection
        | NtService::QueryInformationProcess | NtService::CreateThreadEx
        | NtService::TerminateThread | NtService::QueryInformationThread
        | NtService::CreateWindow
        | NtService::DestroyWindow | NtService::PostMessage | NtService::PeekMessage
        | NtService::GetMessage | NtService::DefaultWindowProc | NtService::CreateSemaphore | NtService::ReleaseSemaphore
        | NtService::CreateMutant | NtService::ReleaseMutant | NtService::QueryMutant
        | NtService::CreateKey | NtService::OpenKey | NtService::LockFile | NtService::UnlockFile | NtService::DuplicateObject
        | NtService::CreateTimer | NtService::SetTimer | NtService::CancelTimer
        | NtService::CreateIoCompletion | NtService::SetIoCompletion | NtService::RemoveIoCompletion
        | NtService::SignalAndWait | NtService::OpenProcessToken | NtService::OpenThreadToken | NtService::QueryToken | NtService::QueryObject | NtService::QuerySecurityObject | NtService::NtQueryPerformanceCounter | NtService::NtQuerySystemInformationEx | NtService::RenameKey | NtService::SetSecurityObject => Err(Errno::Enosys),
        NtService::NtQueryEaFile | NtService::NtSetEaFile => Err(Errno::Enosys),
        NtService::NtMakePermanentObject => Err(Errno::Enosys),
        NtService::NtQueryValueKey | NtService::NtQueryLicenseValue | NtService::NtQueryVolumeInformationFile | NtService::NtSetVolumeInformationFile | NtService::NtQueueApcThread | NtService::NtQueueApcThreadEx2 | NtService::NtRaiseException | NtService::NtReadFileScatter | NtService::NtReadVirtualMemory | NtService::NtRemoveIoCompletionEx | NtService::NtResetWriteWatch | NtService::NtResumeThread | NtService::NtSaveKey | NtService::NtSetContextThread | NtService::NtSetInformationObject | NtService::NtSetInformationToken | NtService::NtSetInformationVirtualMemory | NtService::NtSetSystemInformation | NtService::NtSetSystemTime | NtService::NtSetValueKey | NtService::NtSuspendThread | NtService::NtTestAlert | NtService::NtContinue | NtService::NtUnloadKey | NtService::NtWriteVirtualMemory | NtService::NtYieldExecution | NtService::NtSetIoCompletionEx => Err(Errno::Enosys),
        NtService::NtSystemDebugControl => Err(Errno::Enosys),
        NtService::BitBltGdiSurface => Err(Errno::Enosys),
        NtService::NtAccessCheck => Err(Errno::Enosys),
        NtService::NtAdjustGroupsToken => Err(Errno::Enosys),
        NtService::NtAdjustPrivilegesToken => Err(Errno::Enosys),
        NtService::NtAllocateLocallyUniqueId => Err(Errno::Enosys),
        NtService::NtCancelIoFile | NtService::NtCancelIoFileEx => Err(Errno::Enosys),
        NtService::NtCancelSynchronousIoFile | NtService::NtCompareObjects | NtService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter | NtService::NtCreateNamedPipeFile | NtService::NtCreateSectionEx | NtService::NtCreateSymbolicLinkObject | NtService::NtCreateUserProcess | NtService::NtDelayExecution | NtService::NtDeleteFile | NtService::NtDeleteKey | NtService::NtDeleteValueKey | NtService::NtDuplicateToken | NtService::NtEnumerateKey | NtService::NtEnumerateValueKey | NtService::NtFilterToken | NtService::NtFlushBuffersFile | NtService::NtFlushBuffersFileEx | NtService::NtFlushInstructionCache | NtService::NtFlushKey | NtService::NtFlushProcessWriteBuffers | NtService::NtMakeTemporaryObject | NtService::NtMapViewOfSectionEx | NtService::NtNotifyChangeDirectoryFile | NtService::NtNotifyChangeKey | NtService::NtOpenEvent | NtService::NtOpenKeyEx | NtService::NtOpenMutant | NtService::NtOpenProcess | NtService::NtOpenSection | NtService::NtOpenSemaphore | NtService::NtOpenSymbolicLinkObject | NtService::NtOpenThread | NtService::NtOpenTimer | NtService::NtPrivilegeCheck | NtService::NtPulseEvent | NtService::NtQueryAttributesFile | NtService::NtQueryDefaultLocale | NtService::NtQueryDefaultUILanguage | NtService::NtQueryDirectoryObject | NtService::NtQueryFullAttributesFile | NtService::NtQueryInstallUILanguage | NtService::NtQueryKey | NtService::NtQuerySymbolicLinkObject | NtService::NtUnmapViewOfSectionEx | NtService::NtWaitForMultipleObjects32 | NtService::NtWriteFileGather | NtService::SetWindowText | NtService::SetWindowTimer | NtService::KillWindowTimer | NtService::GetWindowRect | NtService::SetWindowRect | NtService::CreateCompatibleDc | NtService::DeleteGdiObject | NtService::CreateFontIndirect | NtService::SelectGdiFont | NtService::GetGdiTextMetrics | NtService::GetGdiTextExtent | NtService::GetWindowText | NtService::ShowWindow | NtService::InvalidateWindow | NtService::BeginWindowPaint | NtService::EndWindowPaint | NtService::FillGdiRect | NtService::BlitGdiSurface | NtService::PresentGdiSurface | NtService::PresentGdiWindow | NtService::PresentGdiWindowRegion | NtService::PostQuitMessage | NtService::GetParent | NtService::WineSyscall | NtService::WineUnixCall | NtService::QueryVulkanCapability => Err(Errno::Enosys),
        NtService::GetClientRect | NtService::SetFocusWindow | NtService::InjectKey => Err(Errno::Enosys),
    }
}
/// Decode thread context calls after validating their output pointer.
pub fn decode_thread(call: NtCall) -> Result<NtThreadCall, Errno> {
    match call.service {
        NtService::NtGetContextThread => Ok(NtThreadCall::GetContext {
            thread: call.args.a0, context: UserPtr::new(call.args.a1)?,
        }),
        NtService::NtSetContextThread => Ok(NtThreadCall::SetContext {
            thread: call.args.a0, context: UserPtr::new(call.args.a1)?,
        }),
        NtService::NtGetNlsSectionPtr => Ok(NtThreadCall::GetNlsSection {
            section: call.args.a0 as u32, id: call.args.a1 as u32, unknown: call.args.a2,
            pointer: UserPtr::new(call.args.a3)?, size: UserPtr::new(call.args.a4)?,
        }),
        _ => Err(Errno::Enosys),
    }
}
pub fn decode_window(call: NtCall) -> Result<NtWindowCall, Errno> {
    let a = call.args;
    match call.service {
        NtService::CreateWindow => Ok(NtWindowCall::Create { parent: a.a0, wndproc: a.a1 }),
        NtService::DestroyWindow => Ok(NtWindowCall::Destroy { hwnd: a.a0 }),
        NtService::PostMessage => Ok(NtWindowCall::Post { hwnd: a.a0, message: a.a1 as u32, wparam: a.a2, lparam: a.a3 as i64 }),
        NtService::PeekMessage => Ok(NtWindowCall::Peek { message: UserPtr::new(a.a0)?, hwnd: a.a1, first: a.a2 as u32, last: a.a3 as u32, remove: a.a4 as u32 }),
        NtService::GetMessage => Ok(NtWindowCall::Get { message: UserPtr::new(a.a0)?, hwnd: a.a1, first: a.a2 as u32, last: a.a3 as u32 }),
        NtService::DefaultWindowProc => Ok(NtWindowCall::DefaultProc { hwnd: a.a0, message: a.a1 as u32, wparam: a.a2, lparam: a.a3 as i64 }),
        NtService::GetWindowRect => Ok(NtWindowCall::GetRect { hwnd: a.a0, rect: UserPtr::new(a.a1)? }),
        NtService::SetWindowRect => Ok(NtWindowCall::SetRect { hwnd: a.a0, rect: UserPtr::new(a.a1)? }),
        NtService::SetWindowRectValues => Ok(NtWindowCall::SetRectValues { hwnd: a.a0, left: a.a1 as i32, top: a.a2 as i32, right: a.a3 as i32, bottom: a.a4 as i32 }),
        NtService::GetWindowText => Ok(NtWindowCall::GetText { hwnd: a.a0, text: UserPtr::new(a.a1)?, count: a.a2 as u32 }),
        NtService::SetWindowText => Ok(NtWindowCall::SetText { hwnd: a.a0, text: UserPtr::new(a.a1)? }),
        NtService::GetClientRect => Ok(NtWindowCall::GetClientRect { hwnd: a.a0, rect: UserPtr::new(a.a1)? }),
        NtService::GetParent => Ok(NtWindowCall::GetParent { hwnd: a.a0 }),
        NtService::ShowWindow => Ok(NtWindowCall::Show { hwnd: a.a0, command: a.a1 as u32 }),
        NtService::InvalidateWindow => Ok(NtWindowCall::Invalidate { hwnd: a.a0, rect: (a.a1 != 0).then(|| UserPtr::new(a.a1)).transpose()?, erase: a.a2 != 0 }),
        NtService::BeginWindowPaint => Ok(NtWindowCall::BeginPaint { hwnd: a.a0, rect: UserPtr::new(a.a1)? }),
        NtService::EndWindowPaint => Ok(NtWindowCall::EndPaint { hwnd: a.a0 }),
        NtService::PostQuitMessage => Ok(NtWindowCall::PostQuit { code: a.a0 as i32 }),
        NtService::SetFocusWindow => Ok(NtWindowCall::SetFocus { hwnd: a.a0 }),
        NtService::InjectKey => Ok(NtWindowCall::InjectKey { key: a.a0 as u16, pressed: a.a1 as u32, repeat: a.a2 as u32 }),
        NtService::SetWindowTimer => Ok(NtWindowCall::SetTimer { hwnd: a.a0, id: a.a1, timeout_ms: a.a2 as u32, proc: a.a3 }),
        NtService::KillWindowTimer => Ok(NtWindowCall::KillTimer { hwnd: a.a0, id: a.a1 }),
        NtService::DwmExtendFrame => Ok(NtWindowCall::ExtendFrame { hwnd: a.a0, left: a.a1 as i32, right: a.a2 as i32, top: a.a3 as i32, bottom: a.a4 as i32 }),
        NtService::BindClientSurface => Ok(NtWindowCall::ClientSurface { hwnd: a.a0, xid: a.a1, bind: a.a2 }),
        _ => Err(Errno::Enosys),
    }
}
pub fn decode_gdi(call: NtCall) -> Result<NtGdiCall, Errno> {
    let a = call.args;
    match call.service {
        NtService::CreateCompatibleDc => Ok(NtGdiCall::CreateDc { width: a.a0 as i32, height: a.a1 as i32 }),
        NtService::DeleteGdiObject => Ok(NtGdiCall::DeleteObject { handle: a.a0 as u32 }),
        NtService::CreateFontIndirect => Ok(NtGdiCall::CreateFont { font: UserPtr::new(a.a0)? }),
        NtService::SelectGdiFont => Ok(NtGdiCall::SelectFont { dc: a.a0 as u32, font: a.a1 as u32 }),
        NtService::GetGdiTextMetrics => Ok(NtGdiCall::GetTextMetrics { dc: a.a0 as u32, metrics: UserPtr::new(a.a1)? }),
        NtService::GetGdiTextExtent => Ok(NtGdiCall::GetTextExtent { dc: a.a0 as u32, text: UserPtr::new(a.a1)?, count: a.a2 as u32, extent: UserPtr::new(a.a3)? }),
        NtService::FillGdiRect => Ok(NtGdiCall::FillRect { dc: a.a0 as u32, left: a.a1 as i32, top: a.a2 as i32, right: a.a3 as i32, bottom: a.a4 as i32, color: a.a5 as u32 }),
        NtService::BlitGdiSurface => Ok(NtGdiCall::BlitSurface { dc: a.a0 as u32, pixels: UserPtr::new(a.a1)?, x: a.a5 as i32, y: (a.a5 >> 32) as i32, width: a.a2 as u32, height: a.a3 as u32, stride: a.a4 as u32 }),
        NtService::BitBltGdiSurface => Ok(NtGdiCall::BitBltSurface { dst: a.a0 as u32, src: a.a1 as u32, dst_x: a.a2 as i32, dst_y: (a.a2 >> 32) as i32, src_x: a.a3 as i32, src_y: (a.a3 >> 32) as i32, width: a.a4 as i32, height: a.a5 as i32 }),
        NtService::PresentGdiSurface => Ok(NtGdiCall::PresentSurface { dc: a.a0 as u32, x: a.a1 as i32, y: a.a2 as i32 }),
        NtService::PresentGdiWindow => Ok(NtGdiCall::PresentWindow { hwnd: a.a0 as u32, dc: a.a1 as u32 }),
        NtService::PresentGdiWindowRegion => Ok(NtGdiCall::PresentWindowRegion { hwnd: a.a0 as u32, dc: a.a1 as u32, left: a.a2 as i32, top: a.a3 as i32, right: a.a4 as i32, bottom: a.a5 as i32 }),
        _ => Err(Errno::Enosys),
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtVulkanCall {
    QueryCapability { info: UserPtr<NtVulkanCapability>, length: u32 },
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtVulkanCapability {
    pub version: u32,
    pub flags: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub format_mask: u64,
}

pub fn decode_vulkan(call: NtCall) -> Result<NtVulkanCall, Errno> {
    if call.service != NtService::QueryVulkanCapability { return Err(Errno::Enosys); }
    Ok(NtVulkanCall::QueryCapability { info: UserPtr::new(call.args.a0)?, length: call.args.a1 as u32 })
}

/// Validate the outer pointer for an NT file request record. Nested pointers are validated after the record is copied. # C: O(1)
pub fn decode_file(call: NtCall) -> Result<NtFileCall, Errno> {
    let a = call.args;
    match call.service {
        NtService::NtQueryAttributesFile => Ok(NtFileCall::QueryAttributes {
            attributes: UserPtr::new(a.a0)?, information: UserPtr::new(a.a1)?,
        }),
        NtService::NtQueryFullAttributesFile => Ok(NtFileCall::QueryFullAttributes {
            attributes: UserPtr::new(a.a0)?, information: UserPtr::new(a.a1)?,
        }),
        NtService::CreateFile => Ok(NtFileCall::Create { request: UserPtr::new(a.a0)? }),
        NtService::OpenFile => Ok(NtFileCall::Open { request: UserPtr::new(a.a0)? }),
        NtService::ReadFile => Ok(NtFileCall::Read { request: UserPtr::new(a.a0)? }),
        NtService::WriteFile => Ok(NtFileCall::Write { request: UserPtr::new(a.a0)? }),
        NtService::QueryInformationFile => Ok(NtFileCall::QueryInformation { request: UserPtr::new(a.a0)? }),
        NtService::NtQueryVolumeInformationFile => Ok(NtFileCall::QueryVolumeInformation {
            handle: a.a0 as u32, io_status: UserPtr::new(a.a1)?, information: UserPtr::new(a.a2)?,
            length: a.a3 as u32, information_class: a.a4 as u32,
        }),
        NtService::NtSetVolumeInformationFile => Ok(NtFileCall::SetVolumeInformation {
            handle: a.a0 as u32, io_status: UserPtr::new(a.a1)?, information: UserPtr::new(a.a2)?,
            length: a.a3 as u32, information_class: a.a4 as u32,
        }),
        NtService::SetInformationFile => Ok(NtFileCall::SetInformation { request: UserPtr::new(a.a0)? }),
        NtService::QueryDirectoryFile => Ok(NtFileCall::QueryDirectory { request: UserPtr::new(a.a0)? }),
        NtService::LockFile => Ok(NtFileCall::Lock { request: UserPtr::new(a.a0)? }),
        NtService::UnlockFile => Ok(NtFileCall::Unlock { request: UserPtr::new(a.a0)? }),
        NtService::NtCancelIoFile => Ok(NtFileCall::Cancel { handle: a.a0 as u32, io_status: UserPtr::new(a.a1)? }),
        NtService::NtCancelIoFileEx => Ok(NtFileCall::CancelEx { handle: a.a0 as u32, io: optional_ptr(a.a1)?, io_status: UserPtr::new(a.a2)? }),
        NtService::NtCancelSynchronousIoFile => Ok(NtFileCall::CancelSynchronous { handle: a.a0, io: optional_ptr(a.a1)?, io_status: UserPtr::new(a.a2)? }),
        NtService::NtFlushBuffersFile => Ok(NtFileCall::Flush { handle: a.a0 as u32, io_status: UserPtr::new(a.a1)? }),
        NtService::NtFlushBuffersFileEx => Ok(NtFileCall::FlushEx { handle: a.a0 as u32, flags: a.a1 as u32,
            params: a.a2, size: a.a3 as u32, io_status: UserPtr::new(a.a4)? }),
        _ => Err(Errno::Enosys),
    }
}

/// Validate the register shape for an event-object service. # C: O(1)
pub fn decode_object(call: NtCall) -> Result<NtObjectCall, Errno> {
    let a = call.args;
    match call.service {
        NtService::CreateEvent => Ok(NtObjectCall::CreateEvent {
            // The initial state is a one-byte BOOLEAN in a stack word whose
            // upper bytes the caller never writes.
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, attributes: a.a2,
            event_type: a.a3 as u32, initial_state: (a.a4 as u8 != 0) as u32,
        }),
        NtService::NtOpenProcess => Ok(NtObjectCall::OpenProcess {
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32,
            attributes: optional_ptr(a.a2)?, client_id: UserPtr::new(a.a3)?,
        }),
        NtService::NtOpenThread => Ok(NtObjectCall::OpenThread {
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32,
            attributes: optional_ptr(a.a2)?, client_id: UserPtr::new(a.a3)?,
        }),
        NtService::CreateSemaphore => Ok(NtObjectCall::CreateSemaphore {
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, attributes: a.a2,
            initial: a.a3 as i64, maximum: a.a4 as i64,
        }),
        NtService::ReleaseSemaphore => Ok(NtObjectCall::ReleaseSemaphore {
            handle: a.a0 as u32, count: a.a1 as u32, previous: optional_ptr(a.a2)?,
        }),
        NtService::CreateMutant => Ok(NtObjectCall::CreateMutant {
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, attributes: a.a2, initial_owner: a.a3 as u32,
        }),
        NtService::ReleaseMutant => Ok(NtObjectCall::ReleaseMutant { handle: a.a0 as u32, previous: optional_ptr(a.a1)? }),
        NtService::QueryMutant => Ok(NtObjectCall::QueryMutant { handle: a.a0 as u32, class: a.a1 as u32, info: UserPtr::new(a.a2)?, length: a.a3 as u32, return_length: optional_ptr(a.a4)? }),
        NtService::Close => Ok(NtObjectCall::Close { handle: a.a0 as u32 }),
        NtService::SetEvent => Ok(NtObjectCall::SetEvent { handle: a.a0 as u32, previous: optional_ptr(a.a1)? }),
        NtService::ResetEvent => Ok(NtObjectCall::ResetEvent { handle: a.a0 as u32, previous: optional_ptr(a.a1)? }),
        NtService::NtPulseEvent => Ok(NtObjectCall::PulseEvent { handle: a.a0 as u32, previous: optional_ptr(a.a1)? }),
        NtService::WaitForSingleObject => Ok(NtObjectCall::WaitEvent {
            handle: a.a0 as u32, alertable: a.a1 as u32, timeout: optional_ptr(a.a2)?,
        }),
        NtService::WaitForMultipleObjects => Ok(NtObjectCall::WaitMultiple {
            count: a.a0 as u32, handles: UserPtr::new(a.a1)?, wait_type: a.a2 as u32,
            alertable: a.a3 as u32, timeout: optional_ptr(a.a4)?,
        }),
        NtService::NtWaitForMultipleObjects32 => Ok(NtObjectCall::WaitMultiple32 {
            count: a.a0 as u32, handles: UserPtr::new(a.a1)?, wait_type: a.a2 as u32,
            alertable: a.a3 as u32, timeout: optional_ptr(a.a4)?,
        }),
        NtService::NtQueueApcThread => Ok(NtObjectCall::QueueApc {
            thread: a.a0, routine: a.a1, argument1: a.a2, argument2: a.a3,
            argument3: a.a4, flags: 0,
        }),
        NtService::NtQueueApcThreadEx2 => {
            // Ex2 has seven words: the final APC argument is on the x86-64
            // syscall stack and is decoded by the kernel adapter after frame
            // validation. The reserve handle is intentionally validated by
            // the adapter before this typed record is created.
            Err(Errno::Enosys)
        }
        // The oxide-native entry spends all six register words on the object
        // arguments, so it creates data sections only; the image attribute
        // reaches the kernel through the Windows-ABI entry's stack word.
        NtService::CreateSection => Ok(NtObjectCall::CreateSection {
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, size: a.a2,
            protect: a.a3 as u32, attributes: a.a4, allocation_attributes: 0, file: a.a5 as u32,
        }),
        NtService::MapViewOfSection => Ok(NtObjectCall::MapViewOfSection {
            section: a.a0 as u32, process: a.a1, base: UserPtr::new(a.a2)?, zero_bits: 0, offset: a.a3,
            size: UserPtr::new(a.a4)?, protect: a.a5 as u32,
        }),
        NtService::UnmapViewOfSection => Ok(NtObjectCall::UnmapViewOfSection {
            process: a.a0, base: a.a1,
        }),
        NtService::NtUnmapViewOfSectionEx => Ok(NtObjectCall::UnmapViewOfSectionEx {
            process: a.a0, base: a.a1, flags: a.a2 as u32,
        }),
        NtService::QuerySection => Ok(NtObjectCall::QuerySection {
            section: a.a0 as u32, class: a.a1 as u32, info: UserPtr::new(a.a2)?,
            length: a.a3 as u32, return_length: optional_ptr(a.a4)?,
        }),
        NtService::CreateThreadEx => Ok(NtObjectCall::CreateThreadEx {
            handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, attributes: a.a2,
            process: a.a3, start: a.a4, parameter: a.a5,
        }),
        NtService::TerminateThread => Ok(NtObjectCall::TerminateThread { thread: a.a0, status: a.a1 }),
        NtService::NtResumeThread => Ok(NtObjectCall::ResumeThread { thread: a.a0, count: optional_ptr(a.a1)? }),
        NtService::NtSuspendThread => Ok(NtObjectCall::SuspendThread { thread: a.a0, count: optional_ptr(a.a1)? }),
        NtService::DuplicateObject => Ok(NtObjectCall::DuplicateObject { request: UserPtr::new(a.a0)? }),
        NtService::NtDuplicateToken => Ok(NtObjectCall::DuplicateToken { token: a.a0 as u32, access: a.a1 as u32, attributes: a.a2, effective_only: a.a3 as u32, token_type: a.a4 as u32, handle: UserPtr::new(a.a5)? }),
        NtService::CreateTimer => Ok(NtObjectCall::CreateTimer { handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, attributes: a.a2, timer_type: a.a3 as u32 }),
        NtService::SetTimer => Ok(NtObjectCall::SetTimer { handle: a.a0 as u32, due_time: a.a1 as i64, period_ms: a.a2 as u32 }),
        NtService::CancelTimer => Ok(NtObjectCall::CancelTimer { handle: a.a0 as u32, previous: optional_ptr(a.a1)? }),
        NtService::CreateIoCompletion => Ok(NtObjectCall::CreateIoCompletion { handle: UserPtr::new(a.a0)?, desired_access: a.a1 as u32, concurrency: a.a2 as u32 }),
        NtService::SetIoCompletion => Ok(NtObjectCall::SetIoCompletion { request: UserPtr::new(a.a0)? }),
        NtService::RemoveIoCompletion => Ok(NtObjectCall::RemoveIoCompletion { request: UserPtr::new(a.a0)? }),
        NtService::SignalAndWait => Ok(NtObjectCall::SignalAndWait { signal: a.a0 as u32, wait: a.a1 as u32, alertable: a.a2 as u32, timeout: optional_ptr(a.a3)? }),
        NtService::OpenProcessToken => Ok(NtObjectCall::OpenProcessToken { process: a.a0, desired_access: a.a1 as u32, handle: UserPtr::new(a.a2)? }),
        NtService::OpenThreadToken => Ok(NtObjectCall::OpenThreadToken { thread: a.a0, desired_access: a.a1 as u32, open_as_self: a.a2 as u32, handle: UserPtr::new(a.a3)? }),
        NtService::QueryToken => Ok(NtObjectCall::QueryToken { token: a.a0 as u32, class: a.a1 as u32, info: optional_ptr(a.a2)?, length: a.a3 as u32, return_length: optional_ptr(a.a4)? }),
        NtService::QueryObject => Ok(NtObjectCall::QueryObject { handle: a.a0 as u32, class: a.a1 as u32, info: UserPtr::new(a.a2)?, length: a.a3 as u32, return_length: optional_ptr(a.a4)? }),
        NtService::QuerySecurityObject => Ok(NtObjectCall::QuerySecurity { handle: a.a0 as u32, security_information: a.a1 as u32, descriptor: UserPtr::new(a.a2)?, length: a.a3 as u32, return_length: optional_ptr(a.a4)? }),
        NtService::SetSecurityObject => Ok(NtObjectCall::SetSecurity { handle: a.a0 as u32, security_information: a.a1 as u32, descriptor: UserPtr::new(a.a2)? }),
        NtService::NtCompareObjects => Ok(NtObjectCall::CompareObjects { first: a.a0, second: a.a1 }),
        _ => Err(Errno::Enosys),
    }
}
/// Decode the complete eleven-word Windows process-creation ABI. # C: O(1)
pub fn decode_user_process(call: NtCall, stack: [u64; 5])
    -> Result<NtCreateUserProcessCall, Errno>
{
    if call.service != NtService::NtCreateUserProcess { return Err(Errno::Enosys); }
    let a = call.args;
    Ok(NtCreateUserProcessCall {
        process_handle: UserPtr::new(a.a0)?,
        thread_handle: UserPtr::new(a.a1)?,
        process_access: a.a2 as u32,
        thread_access: a.a3 as u32,
        process_attributes: optional_ptr(a.a4)?,
        thread_attributes: optional_ptr(a.a5)?,
        process_flags: stack[0] as u32,
        thread_flags: stack[1] as u32,
        process_parameters: UserPtr::new(stack[2])?,
        create_info: UserPtr::new(stack[3])?,
        attribute_list: UserPtr::new(stack[4])?,
    })
}

fn optional_ptr<T>(raw: u64) -> Result<Option<UserPtr<T>>, Errno> {
    if raw == 0 { Ok(None) } else { UserPtr::new(raw).map(Some) }
}
/// Decode the scalar termination shape; task teardown remains owned by the scheduler adapter. # C: O(1)
pub fn decode_terminate(call: NtCall) -> Result<(u64, u32), Errno> {
    if call.service != NtService::TerminateProcess { return Err(Errno::Enosys); }
    Ok((call.args.a0, call.args.a1 as u32))
}
#[path = "nt/ordinals.rs"] pub mod ordinals;
#[path = "nt/windows_abi.rs"] pub mod windows_abi;
#[cfg(test)] #[path = "nt/tests.rs"] mod tests;
#[cfg(test)] #[path = "nt/extend_frame_tests.rs"] mod extend_frame_tests;
