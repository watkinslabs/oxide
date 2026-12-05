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
    QueryInformationThread = 24, AllocateHeap = 25, FreeHeap = 26,
    CreateWindow = 27, DestroyWindow = 28, PostMessage = 29, PeekMessage = 30,
    GetMessage = 31, DefaultWindowProc = 32, ReallocateHeap = 33, ResolveDelayLoadedApi = 34, RtlUnwind = 35, CreateSemaphore = 36, ReleaseSemaphore = 37, ExecuteWithCatalog = 38, CreateMutant = 39, ReleaseMutant = 40, QueryMutant = 41, CreateKey = 42, OpenKey = 43, QueryValueKey = 44, SetValueKey = 45, LockFile = 46, UnlockFile = 47, DuplicateObject = 48, CreateTimer = 49, SetTimer = 50, CancelTimer = 51, CreateIoCompletion = 52, SetIoCompletion = 53, RemoveIoCompletion = 54, SignalAndWait = 55, OpenProcessToken = 56, OpenThreadToken = 57, QueryToken = 58, RtlInitUnicodeString = 59, RtlInitUnicodeStringEx = 60, QueryObject = 61, RtlInitAnsiString = 62, RtlInitAnsiStringEx = 63, QuerySecurityObject = 64, RtlQueryPerformanceCounter = 65, RtlQueryPerformanceFrequency = 66, RenameKey = 67, SetSecurityObject = 68, RtlAddAccessAllowedAce = 69, RtlAddAccessAllowedAceEx = 70, RtlAddAccessDeniedAce = 71, RtlAddAccessDeniedAceEx = 72, RtlAddAce = 73, RtlAddAuditAccessAce = 74, RtlAddAuditAccessAceEx = 75, RtlCreateAcl = 76, RtlCreateSecurityDescriptor = 77, RtlCreateUnicodeStringFromAsciiz = 78, RtlDosPathNameToNtPathNameU = 79, RtlFreeUnicodeString = 80, RtlGetAce = 81, RtlGetControlSecurityDescriptor = 82, RtlIsTextUnicode = 83, RtlLengthSecurityDescriptor = 84, RtlMakeSelfRelativeSD = 85, RtlNtStatusToDosError = 86, RtlQueryInformationAcl = 87, RtlSelfRelativeToAbsoluteSD = 88, RtlUniform = 89, RtlDeleteCriticalSection = 90, RtlEnterCriticalSection = 91, RtlLeaveCriticalSection = 92, Vsnprintf = 93,
    RtlSizeHeap = 94,
    WineGetHostVersion = 199, RtlInterlockedFlushSList = 200, RtlInterlockedPushEntrySList = 201, RtlTryEnterCriticalSection = 202, RtlAreBitsClear = 203, RtlAreBitsSet = 204, RtlInitializeBitMap = 205, RtlLookupFunctionEntry = 206, RtlPcToFileHeader = 207, RtlSetBits = 208, RtlTimeToSecondsSince1970 = 209, RtlUnwindEx = 210, Setjmp = 211, Setjmpex = 212, Longjmp = 213, WineDbgGetChannelFlags = 214, LdrGetDllFullName = 215, LdrLoadDll = 216, LdrQueryImageFileExecutionOptions = 217, CallbackReturn = 218, OpenDirectoryObject = 219, RtlFindActivationContextSectionString = 220, RtlImageDirectoryEntryToData = 221, RtlImageRvaToVa = 222, RtlInitializeNtUserPfn = 223, RtlMultiByteToUnicodeN = 224, RtlMultiByteToUnicodeSize = 225, RtlRetrieveNtUserPfn = 226, RtlResetNtUserPfn = 227, ApiSetQueryApiSetPresenceEx = 228,
    RtlExitUserThread = 95,
    RtlQueryUnbiasedInterruptTime = 96,
    DbgUiGetThreadDebugObject = 97,
    DbgUiIssueRemoteBreakin = 98,
    LdrGetDllDirectory = 99,
    LdrGetProcedureAddress = 100,
    LdrSetDllDirectory = 101,
    AddAtom = 102,
    AssignProcessToJobObject = 103, CreateJobObject = 104, CreateMailslotFile = 105, DeleteAtom = 106, DeviceIoControlFile = 107, FindAtom = 108, FsControlFile = 109, OpenJobObject = 110, PowerInformation = 111, QueryInformationAtom = 112, QueryInformationJobObject = 113, QuerySection = 114, QuerySystemInformation = 115, QuerySystemTime = 116, SetInformationDebugObject = 117, SetInformationJobObject = 118, SetInformationProcess = 119, SetInformationThread = 120, SetThreadExecutionState = 121, TerminateJobObject = 122, RtlAcquirePebLock = 123, RtlReleasePebLock = 124, RtlAddAtomToAtomTable = 125, RtlAnsiStringToUnicodeString = 126,
    RtlCaptureContext = 127, RtlCharToInteger = 128, RtlCreateAtomTable = 129, RtlCreateHeap = 130, RtlCreateUnicodeString = 131, RtlDeleteAtomFromAtomTable = 132, RtlDeregisterWait = 133, RtlDestroyAtomTable = 134, RtlDestroyHeap = 135, RtlDetermineDosPathNameTypeU = 136, RtlDosPathNameToNtPathNameUWithStatus = 137, RtlExitUserProcess = 138, RtlGetProcessHeaps = 139, RtlGetUserInfoHeap = 140, RtlImageNtHeader = 141, RtlInitializeCriticalSection = 142, RtlInitializeCriticalSectionAndSpinCount = 143, RtlIsNameLegalDOS8Dot3 = 145, RtlLockHeap = 146, RtlUnlockHeap = 147, RtlLookupAtomInAtomTable = 148, RtlOemStringToUnicodeString = 149, RtlQueryAtomInAtomTable = 150, RtlRegisterWait = 151, RtlRestoreContext = 152, RtlSetIoCompletionCallback = 153, RtlGetLastWin32Error = 154, RtlRestoreLastWin32Error = 155, RtlSetLastWin32Error = 156, RtlSetSearchPathMode = 157, RtlSetUnhandledExceptionFilter = 158, RtlSetUserValueHeap = 159, RtlTimeFieldsToTime = 160, RtlTimeToTimeFields = 161, RtlUnicodeStringToAnsiSize = 162, RtlUnicodeStringToAnsiString = 163, RtlUnicodeStringToInteger = 164, RtlUnicodeStringToOemSize = 165, RtlUnicodeStringToOemString = 166, RtlUnicodeToMultiByteN = 167, RtlUnicodeToMultiByteSize = 168, RtlUnicodeToOemN = 169, RtlUpcaseUnicodeString = 170, RtlUpperChar = 171, Wcsicmp = 172, Wcsnicmp = 173, Isalpha = 174, Islower = 175, Memcpy = 176, Memmove = 177, Memset = 178, Strcat = 179, Strchr = 180, Strcpy = 181, Strlen = 182, Strpbrk = 183, Strrchr = 184, Tolower = 185, Wcscat = 186, Wcschr = 187, Wcscmp = 188, Wcscpy = 189, Wcslen = 190, Wcsncmp = 191, Wcsrchr = 192, Wcstoul = 193, WineDbgHeader = 194, WineDbgOutput = 195, WineDbgStrdup = 196, RtlGUIDFromString = 197, RtlRandom = 198, DbgUiConnectToDbg = 229, DbgUiContinue = 230, DbgUiRemoteBreakin = 231, DbgUiStopDebugging = 232, DbgUiWaitStateChange = 233, DbgUiConvertStateChangeStructure = 234, DbgUiDebugActiveProcess = 235, LdrAccessResource = 236, LdrAddDllDirectory = 237, LdrRemoveDllDirectory = 238, LdrAddRefDll = 239, LdrDisableThreadCalloutsForDll = 240, LdrFindResourceDirectory = 241, LdrFindResource = 242, LdrGetDllHandleEx = 243, LdrGetDllPath = 244,
    RtlInitializeCriticalSectionEx = 144,
    LdrSetDefaultDllDirectories = 245,
    LdrUnloadDll = 246,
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
    NtGetTickCount = 274,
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
    RtlActivateActivationContext = 330,
    RtlActivateActivationContextEx = 331,
    RtlAddAccessAllowedObjectAce = 332,
    RtlAddAccessDeniedObjectAce = 333,
    RtlAddAuditAccessObjectAce = 334,
    RtlAddMandatoryAce = 335,
    RtlAddRefActivationContext = 336,
    RtlAllocateAndInitializeSid = 337,
    RtlAreAllAccessesGranted = 338,
    RtlAreAnyAccessesGranted = 339,
    RtlBarrier = 340,
    RtlClearBits = 341,
    RtlCompactHeap = 342,
    RtlCompareUnicodeStrings = 343,
    RtlConvertSidToUnicodeString = 344,
    RtlConvertToAutoInheritSecurityObject = 345,
    RtlCopyContext = 346,
    RtlCopySid = 347,
    RtlCreateActivationContext = 348,
    RtlCreateEnvironment = 349,
    RtlCreateProcessParametersEx = 350,
    RtlCreateTimer = 351,
    RtlCreateTimerQueue = 352,
    RtlCreateUserStack = 353,
    RtlDeactivateActivationContext = 354,
    RtlReleaseActivationContext = 355,
    RtlDeleteAce = 356,
    RtlDeleteBarrier = 357,
    RtlDeleteSecurityObject = 358,
    RtlDeleteTimer = 359,
    RtlDeleteTimerQueueEx = 360,
    RtlDeregisterWaitEx = 361,
    RtlDeriveCapabilitySidsFromName = 362,
    RtlDestroyEnvironment = 363,
    RtlDestroyProcessParameters = 364,
    RtlDoesFileExistsU = 365,
    RtlDosSearchPathU = 366,
    RtlDowncaseUnicodeChar = 367,
    RtlDuplicateUnicodeString = 368,
    RtlEqualPrefixSid = 369,
    RtlEqualSid = 370,
    RtlExpandEnvironmentStringsU = 371, RtlFindActivationContextSectionGuid = 372,
    RtlFindClearBitsAndSet = 373, RtlFindMessage = 374, RtlFirstFreeAce = 375,
    RtlFlsAlloc = 376, RtlFlsFree = 377, RtlFlsGetValue = 378, RtlFlsSetValue = 379,
    RtlFormatMessage = 380, RtlFormatMessageEx = 381, RtlFreeThreadActivationContextStack = 382,
    RtlFreeActivationContextStack = 383,
    RtlFreeAnsiString = 384,
    RtlFreeSid = 385,
    RtlFreeUserStack = 386,
    RtlGetActiveActivationContext = 387,
    RtlGetCurrentDirectoryU = 388,
    RtlGetCurrentPeb = 389,
    RtlGetDaclSecurityDescriptor = 390,
    RtlGetEnabledExtendedFeatures = 391, RtlGetExePath = 392, RtlGetExtendedContextLength2 = 393,
    RtlGetExtendedFeaturesMask = 394,
    RtlGetFullPathNameU = 395,
    RtlGetGroupSecurityDescriptor = 396,
    RtlGetLocaleFileMappingAddress = 397,
    RtlGetNativeSystemInformation = 398,
    RtlGetOwnerSecurityDescriptor = 399,
    RtlGetProductInfo = 400,
    RtlGetProcessPreferredUILanguages = 401,
    RtlGetSaclSecurityDescriptor = 402,
    RtlGetSearchPath = 403,
    RtlGetSystemPreferredUILanguages = 404,
    RtlGetSystemTimePrecise = 405,
    RtlGetThreadErrorMode = 406,
    RtlGetThreadPreferredUILanguages = 407,
    RtlGetUserPreferredUILanguages = 408,
    RtlGetVersion = 409,
    RtlIdentifierAuthoritySid = 410,
    RtlIdnToAscii = 411,
    RtlIdnToNameprepUnicode = 412,
    RtlIdnToUnicode = 413,
    RtlImpersonateSelf = 414,
    RtlInitBarrier = 415,
    RtlInitCodePageTable = 416,
    RtlInitializeExtendedContext2 = 417,
    RtlInitializeSid = 418,
    RtlIsDosDeviceNameU = 419,
    RtlIsNormalizedString = 420,
    RtlIsProcessorFeaturePresent = 421,
    RtlLengthRequiredSid = 422,
    RtlLengthSid = 423,
    RtlLocalTimeToSystemTime = 424,
    RtlLocateExtendedFeature = 425,
    RtlMapGenericMask = 426,
    RtlNewSecurityObject = 427,
    RtlNewSecurityObjectEx = 428,
    RtlNewSecurityObjectWithMultipleInheritance = 429,
    RtlNormalizeProcessParams = 430,
    RtlNormalizeString = 431,
    RtlOpenCurrentUser = 432,
    RtlProcessFlsData = 433,
    RtlQueryActivationContextApplicationSettings = 434,
    RtlQueryDynamicTimeZoneInformation = 435,
    RtlQueryEnvironmentVariableU = 436,
    RtlQueryHeapInformation = 437,
    RtlQueryInformationActivationContext = 438,
    RtlQueryTimeZoneInformation = 439,
    RtlQueueWorkItem = 440,
    RtlRaiseException = 441,
    RtlRaiseStatus = 442,
    RtlReleasePath = 443,
    RtlRunOnceBeginInitialize = 444,
    RtlRunOnceComplete = 445,
    RtlRunOnceExecuteOnce = 446,
    RtlSetControlSecurityDescriptor = 447,
    RtlSetCurrentDirectoryU = 448,
    RtlSetCurrentEnvironment = 449,
    RtlSetDaclSecurityDescriptor = 450,
    RtlSetEnvironmentVariable = 451,
    RtlSetExtendedFeaturesMask = 452,
    RtlSetGroupSecurityDescriptor = 453,
    RtlSetOwnerSecurityDescriptor = 454,
    RtlSetHeapInformation = 455,
    RtlSetProcessPreferredUILanguages = 456,
    RtlSetSaclSecurityDescriptor = 457,
    RtlSetThreadErrorMode = 458,
    RtlSetThreadPreferredUILanguages = 459,
    RtlSetTimeZoneInformation = 460,
    RtlSleepConditionVariableCS = 461,
    RtlSleepConditionVariableSRW = 462,
    RtlSubAuthorityCountSid = 463,
    RtlSubAuthoritySid = 464,
    RtlSystemTimeToLocalTime = 465,
    RtlUTF8ToUnicodeN = 466,
    RtlUnicodeToUTF8N = 467,
    RtlUpdateTimer = 468,
    RtlValidAcl = 469,
    RtlValidSecurityDescriptor = 470,
    RtlValidSid = 471,
    RtlValidateHeap = 472,
    RtlWaitOnAddress = 473,
    RtlWakeAddressAll = 474,
    RtlWakeAddressSingle = 475,
    RtlWalkHeap = 476,
    RtlWow64EnableFsRedirection = 477,
    RtlWow64EnableFsRedirectionEx = 478,
    RtlWow64GetProcessMachines = 479,
    RtlWow64GetThreadContext = 480,
    RtlWow64SetThreadContext = 481,
    RtlZombifyActivationContext = 482,
    TpAllocCleanupGroup = 483,
    TpAllocIoCompletion = 484,
    TpAllocPool = 485,
    TpAllocTimer = 486,
    TpAllocWait = 487,
    TpAllocWork = 488,
    TpCallbackMayRunLong = 489,
    TpQueryPoolStackInformation = 490,
    TpSetPoolStackInformation = 491,
    TpSimpleTryPost = 492,
    Strnicmp = 493,
    Vsnwprintf = 494,
    Isalnum = 495,
    Iswalnum = 496,
    Isxdigit = 497,
    Memcmp = 498,
    Strcmp = 499,
    Strncmp = 500,
    Strtol = 501,
    Towupper = 502,
    Wcscspn = 503,
    Wcsnlen = 504,
    Wcspbrk = 505,
    Wcsspn = 506,
    Wcsstr = 507,
    Wcstol = 508,
    LdrGetDllHandle = 509,
    RtlFindExportedRoutineByName = 510,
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
    RelayCall = 534,
    /// Inspect one Wine relay descriptor during debug startup.
    RelayProbe = 535,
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
    RtlDeNormalizeProcessParams = 545,
    /// Query the primary DRM driver's native Vulkan admission contract.
    QueryVulkanCapability = 547,
    /// Submit one previously allocated native thread-pool work object.
    TpPostWork = 548,
    /// Release one process-owned native thread-pool work object.
    TpReleaseWork = 549,
    /// Release one process-owned native thread-pool timer object.
    TpReleaseTimer = 550,
    /// Arm or cancel one process-owned native thread-pool timer object.
    TpSetTimer = 551,
    /// Bind a connected desktop bridge socket capability to the current process.
    BindCompositor = 552,
    /// Render one IPv4 address as narrow dotted-quad text.
    RtlIpv4AddressToStringA = 553,
    /// Render one IPv4 address as wide dotted-quad text.
    RtlIpv4AddressToStringW = 554,
    /// Render one IPv4 address and port as narrow text, bounded by the caller's size.
    RtlIpv4AddressToStringExA = 555,
    /// Render one IPv4 address and port as wide text, bounded by the caller's size.
    RtlIpv4AddressToStringExW = 556,
    /// Parse narrow IPv4 text, reporting where the scan stopped.
    RtlIpv4StringToAddressA = 557,
    /// Parse wide IPv4 text, reporting where the scan stopped.
    RtlIpv4StringToAddressW = 558,
    /// Parse narrow IPv4 text with its optional port suffix.
    RtlIpv4StringToAddressExA = 559,
    /// Parse wide IPv4 text with its optional port suffix.
    RtlIpv4StringToAddressExW = 560,
    /// Render one IPv6 address as narrow text.
    RtlIpv6AddressToStringA = 561,
    /// Render one IPv6 address as wide text.
    RtlIpv6AddressToStringW = 562,
    /// Render one IPv6 address, scope and port as narrow text.
    RtlIpv6AddressToStringExA = 563,
    /// Render one IPv6 address, scope and port as wide text.
    RtlIpv6AddressToStringExW = 564,
    /// Parse narrow IPv6 text, reporting where the scan stopped.
    RtlIpv6StringToAddressA = 565,
    /// Parse wide IPv6 text, reporting where the scan stopped.
    RtlIpv6StringToAddressW = 566,
    /// Parse narrow IPv6 text with its scope and bracketed port.
    RtlIpv6StringToAddressExA = 567,
    /// Parse wide IPv6 text with its scope and bracketed port.
    RtlIpv6StringToAddressExW = 568,
    /// Translate one NT status without recording it on the thread block.
    RtlNtStatusToDosErrorNoTeb = 569,
    /// Start one MD4 accumulation in the caller's context record.
    Md4Init = 570,
    /// Absorb one message run into the caller's MD4 context record.
    Md4Update = 571,
    /// Pad the held block and publish the MD4 digest.
    Md4Final = 572,
    /// Take the caller's slim reader/writer lock for writing, blocking until no owner remains.
    RtlAcquireSRWLockExclusive = 573,
    /// Take the caller's slim reader/writer lock for reading, blocking while a writer waits.
    RtlAcquireSRWLockShared = 574,
    /// Drop one exclusive slim reader/writer claim and wake the next waiter.
    RtlReleaseSRWLockExclusive = 575,
    /// Drop one shared slim reader/writer claim and wake a writer when the last reader leaves.
    RtlReleaseSRWLockShared = 576,
    /// Take the caller's slim reader/writer lock for writing without blocking.
    RtlTryAcquireSRWLockExclusive = 577,
    /// Bump one condition variable's sequence word and release a single sleeper.
    RtlWakeConditionVariable = 578,
    /// Register a static unwind function table for one dynamically generated code range.
    RtlAddFunctionTable = 579,
    /// Remove the dynamic unwind registration whose table is the caller's.
    RtlDeleteFunctionTable = 580,
    /// Register a callback that supplies unwind entries for one code range on demand.
    RtlInstallFunctionTableCallback = 581,
    /// Order two counted byte strings, optionally case-folded.
    RtlCompareString = 582,
    /// Copy one counted UTF-16 string into a caller-owned buffer, truncating to its capacity.
    RtlCopyUnicodeString = 583,
    /// Report whether two counted UTF-16 strings hold the same text.
    RtlEqualUnicodeString = 584,
    /// Accumulate the CRC-32 of one byte run onto a caller-supplied residue.
    RtlComputeCrc32 = 585,
    /// Locate the section header covering one image-relative address.
    RtlImageRvaToSection = 586,
    /// Report whether one process handle names the calling process.
    RtlIsCurrentProcess = 587,
    /// Lower-case the ASCII letters of one NUL-terminated UTF-16 string in place.
    Wcslwr = 588,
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
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtHeapCall {
    Allocate { heap: u64, flags: u64, size: u64 },
    Free { heap: u64, flags: u64, base: u64 },
    Reallocate { heap: u64, flags: u64, base: u64, size: u64 },
    Size { heap: u64, flags: u64, base: u64 },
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
pub enum NtLoaderCall { ResolveDelayLoadedApi { args: [u64; 6] }, ExecuteWithCatalog { request: UserPtr<crate::nt_exec::NtExecRequest> } }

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
    SetInformation { request: UserPtr<NtFileInformationRequest> },
    QueryDirectory { request: UserPtr<NtFileInformationRequest> },
    Lock { request: UserPtr<NtLockFileRequest> },
    Unlock { request: UserPtr<NtUnlockFileRequest> },
    Cancel { handle: u32, io_status: UserPtr<u8> },
    CancelEx { handle: u32, io: Option<UserPtr<u8>>, io_status: UserPtr<u8> },
    CancelSynchronous { handle: u64, io: Option<UserPtr<u8>>, io_status: UserPtr<u8> },
    Flush { handle: u32, io_status: UserPtr<u8> },
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtTimeout {
    Relative100ns(u64),
    Absolute100ns(u64),
}
/// Decode signed NT timeout encoding without consulting a clock; negative values are relative and positive values absolute. # C: O(1)
pub fn decode_timeout(raw: i64) -> Result<NtTimeout, Errno> {
    if raw <= 0 {
        let ticks = raw.checked_neg().ok_or(Errno::Einval)? as u64;
        Ok(NtTimeout::Relative100ns(ticks))
    } else {
        Ok(NtTimeout::Absolute100ns(raw as u64))
    }
}
/// Decode an oxide NT service selector and preserve its six arguments. # C: O(1)
pub fn decode(service: u32, args: SyscallArgs) -> Option<NtCall> {
    if service == 196 { return Some(NtCall { service: NtService::WineDbgStrdup, args }); }
    if service == 198 { return Some(NtCall { service: NtService::RtlRandom, args }); }
    if service == 199 { return Some(NtCall { service: NtService::WineGetHostVersion, args }); }
    if service == 200 { return Some(NtCall { service: NtService::RtlInterlockedFlushSList, args }); }
    if service == 201 { return Some(NtCall { service: NtService::RtlInterlockedPushEntrySList, args }); }
    if service == 202 { return Some(NtCall { service: NtService::RtlTryEnterCriticalSection, args }); }
    if service == 203 { return Some(NtCall { service: NtService::RtlAreBitsClear, args }); }
    if service == 204 { return Some(NtCall { service: NtService::RtlAreBitsSet, args }); }
    if service == 205 { return Some(NtCall { service: NtService::RtlInitializeBitMap, args }); }
    if service == 206 { return Some(NtCall { service: NtService::RtlLookupFunctionEntry, args }); }
    if service == 207 { return Some(NtCall { service: NtService::RtlPcToFileHeader, args }); }
    if service == 208 { return Some(NtCall { service: NtService::RtlSetBits, args }); }
    if service == 209 { return Some(NtCall { service: NtService::RtlTimeToSecondsSince1970, args }); }
    if service == 210 { return Some(NtCall { service: NtService::RtlUnwindEx, args }); }
    if service == 211 { return Some(NtCall { service: NtService::Setjmp, args }); }
    if service == 212 { return Some(NtCall { service: NtService::Setjmpex, args }); }
    if service == 213 { return Some(NtCall { service: NtService::Longjmp, args }); }
    if service == 214 { return Some(NtCall { service: NtService::WineDbgGetChannelFlags, args }); }
    if service == 215 { return Some(NtCall { service: NtService::LdrGetDllFullName, args }); }
    if service == 216 { return Some(NtCall { service: NtService::LdrLoadDll, args }); }
    if service == 217 { return Some(NtCall { service: NtService::LdrQueryImageFileExecutionOptions, args }); }
    if service == 218 { return Some(NtCall { service: NtService::CallbackReturn, args }); }
    if service == 219 { return Some(NtCall { service: NtService::OpenDirectoryObject, args }); }
    if service == 220 { return Some(NtCall { service: NtService::RtlFindActivationContextSectionString, args }); }
    if service == 221 { return Some(NtCall { service: NtService::RtlImageDirectoryEntryToData, args }); }
    if service == 222 { return Some(NtCall { service: NtService::RtlImageRvaToVa, args }); }
    if service == 223 { return Some(NtCall { service: NtService::RtlInitializeNtUserPfn, args }); }
    if service == 224 { return Some(NtCall { service: NtService::RtlMultiByteToUnicodeN, args }); }
    if service == 225 { return Some(NtCall { service: NtService::RtlMultiByteToUnicodeSize, args }); }
    if service == 226 { return Some(NtCall { service: NtService::RtlRetrieveNtUserPfn, args }); }
    if service == 227 { return Some(NtCall { service: NtService::RtlResetNtUserPfn, args }); }
    if service == 228 { return Some(NtCall { service: NtService::ApiSetQueryApiSetPresenceEx, args }); }
    if service == 372 { return Some(NtCall { service: NtService::RtlFindActivationContextSectionGuid, args }); }
    if service == 373 { return Some(NtCall { service: NtService::RtlFindClearBitsAndSet, args }); }
    if service == 374 { return Some(NtCall { service: NtService::RtlFindMessage, args }); }
    if service == 375 { return Some(NtCall { service: NtService::RtlFirstFreeAce, args }); }
    if service == 376 { return Some(NtCall { service: NtService::RtlFlsAlloc, args }); }
    if service == 377 { return Some(NtCall { service: NtService::RtlFlsFree, args }); }
    if service == 378 { return Some(NtCall { service: NtService::RtlFlsGetValue, args }); }
    if service == 379 { return Some(NtCall { service: NtService::RtlFlsSetValue, args }); }
    if service == 380 { return Some(NtCall { service: NtService::RtlFormatMessage, args }); }
    if service == 381 { return Some(NtCall { service: NtService::RtlFormatMessageEx, args }); }
    if service == 382 { return Some(NtCall { service: NtService::RtlFreeThreadActivationContextStack, args }); }
    if service == 383 { return Some(NtCall { service: NtService::RtlFreeActivationContextStack, args }); }
    if service == 384 { return Some(NtCall { service: NtService::RtlFreeAnsiString, args }); }
    if service == 385 { return Some(NtCall { service: NtService::RtlFreeSid, args }); }
    if service == 386 { return Some(NtCall { service: NtService::RtlFreeUserStack, args }); }
    if service == 387 { return Some(NtCall { service: NtService::RtlGetActiveActivationContext, args }); }
    if service == 388 { return Some(NtCall { service: NtService::RtlGetCurrentDirectoryU, args }); }
    if service == 389 { return Some(NtCall { service: NtService::RtlGetCurrentPeb, args }); }
    if service == 390 { return Some(NtCall { service: NtService::RtlGetDaclSecurityDescriptor, args }); }
    if service == 391 { return Some(NtCall { service: NtService::RtlGetEnabledExtendedFeatures, args }); }
    if service == 392 { return Some(NtCall { service: NtService::RtlGetExePath, args }); }
    if service == 393 { return Some(NtCall { service: NtService::RtlGetExtendedContextLength2, args }); }
    if service == 394 { return Some(NtCall { service: NtService::RtlGetExtendedFeaturesMask, args }); }
    if service == 395 { return Some(NtCall { service: NtService::RtlGetFullPathNameU, args }); }
    if service == 396 { return Some(NtCall { service: NtService::RtlGetGroupSecurityDescriptor, args }); }
    if service == 397 { return Some(NtCall { service: NtService::RtlGetLocaleFileMappingAddress, args }); }
    if service == 398 { return Some(NtCall { service: NtService::RtlGetNativeSystemInformation, args }); }
    if service == 399 { return Some(NtCall { service: NtService::RtlGetOwnerSecurityDescriptor, args }); }
    if service == 400 { return Some(NtCall { service: NtService::RtlGetProductInfo, args }); }
    if service == 401 { return Some(NtCall { service: NtService::RtlGetProcessPreferredUILanguages, args }); }
    if service == 402 { return Some(NtCall { service: NtService::RtlGetSaclSecurityDescriptor, args }); }
    if service == 403 { return Some(NtCall { service: NtService::RtlGetSearchPath, args }); }
    if service == 404 { return Some(NtCall { service: NtService::RtlGetSystemPreferredUILanguages, args }); }
    if service == 405 { return Some(NtCall { service: NtService::RtlGetSystemTimePrecise, args }); }
    if service == 406 { return Some(NtCall { service: NtService::RtlGetThreadErrorMode, args }); }
    if service == 407 { return Some(NtCall { service: NtService::RtlGetThreadPreferredUILanguages, args }); }
    if service == 408 { return Some(NtCall { service: NtService::RtlGetUserPreferredUILanguages, args }); }
    if service == 409 { return Some(NtCall { service: NtService::RtlGetVersion, args }); }
    if service == 410 { return Some(NtCall { service: NtService::RtlIdentifierAuthoritySid, args }); }
    if service == 411 { return Some(NtCall { service: NtService::RtlIdnToAscii, args }); }
    if service == 412 { return Some(NtCall { service: NtService::RtlIdnToNameprepUnicode, args }); }
    if service == 413 { return Some(NtCall { service: NtService::RtlIdnToUnicode, args }); }
    if service == 414 { return Some(NtCall { service: NtService::RtlImpersonateSelf, args }); }
    if service == 415 { return Some(NtCall { service: NtService::RtlInitBarrier, args }); }
    if service == 416 { return Some(NtCall { service: NtService::RtlInitCodePageTable, args }); }
    if service == 417 { return Some(NtCall { service: NtService::RtlInitializeExtendedContext2, args }); }
    if service == 418 { return Some(NtCall { service: NtService::RtlInitializeSid, args }); }
    if service == 419 { return Some(NtCall { service: NtService::RtlIsDosDeviceNameU, args }); }
    if service == 420 { return Some(NtCall { service: NtService::RtlIsNormalizedString, args }); }
    if service == 421 { return Some(NtCall { service: NtService::RtlIsProcessorFeaturePresent, args }); }
    if service == 422 { return Some(NtCall { service: NtService::RtlLengthRequiredSid, args }); }
    if service == 423 { return Some(NtCall { service: NtService::RtlLengthSid, args }); }
    if service == 424 { return Some(NtCall { service: NtService::RtlLocalTimeToSystemTime, args }); }
    if service == 425 { return Some(NtCall { service: NtService::RtlLocateExtendedFeature, args }); }
    if service == 426 { return Some(NtCall { service: NtService::RtlMapGenericMask, args }); }
    if service == 427 { return Some(NtCall { service: NtService::RtlNewSecurityObject, args }); }
    if service == 428 { return Some(NtCall { service: NtService::RtlNewSecurityObjectEx, args }); }
    if service == 429 { return Some(NtCall { service: NtService::RtlNewSecurityObjectWithMultipleInheritance, args }); }
    if service == 430 { return Some(NtCall { service: NtService::RtlNormalizeProcessParams, args }); }
    if service == 431 { return Some(NtCall { service: NtService::RtlNormalizeString, args }); }
    if service == 432 { return Some(NtCall { service: NtService::RtlOpenCurrentUser, args }); }
    if service == 433 { return Some(NtCall { service: NtService::RtlProcessFlsData, args }); }
    if service == 434 { return Some(NtCall { service: NtService::RtlQueryActivationContextApplicationSettings, args }); }
    if service == 435 { return Some(NtCall { service: NtService::RtlQueryDynamicTimeZoneInformation, args }); }
    if service == 436 { return Some(NtCall { service: NtService::RtlQueryEnvironmentVariableU, args }); }
    if service == 437 { return Some(NtCall { service: NtService::RtlQueryHeapInformation, args }); }
    if service == 438 { return Some(NtCall { service: NtService::RtlQueryInformationActivationContext, args }); }
    if service == 439 { return Some(NtCall { service: NtService::RtlQueryTimeZoneInformation, args }); }
    if service == 440 { return Some(NtCall { service: NtService::RtlQueueWorkItem, args }); }
    if service == 441 { return Some(NtCall { service: NtService::RtlRaiseException, args }); }
    if service == 442 { return Some(NtCall { service: NtService::RtlRaiseStatus, args }); }
    if service == 443 { return Some(NtCall { service: NtService::RtlReleasePath, args }); }
    if service == 444 { return Some(NtCall { service: NtService::RtlRunOnceBeginInitialize, args }); }
    if service == 445 { return Some(NtCall { service: NtService::RtlRunOnceComplete, args }); }
    if service == 446 { return Some(NtCall { service: NtService::RtlRunOnceExecuteOnce, args }); }
    if service == 447 { return Some(NtCall { service: NtService::RtlSetControlSecurityDescriptor, args }); }
    if service == 448 { return Some(NtCall { service: NtService::RtlSetCurrentDirectoryU, args }); }
    if service == 449 { return Some(NtCall { service: NtService::RtlSetCurrentEnvironment, args }); }
    if service == 450 { return Some(NtCall { service: NtService::RtlSetDaclSecurityDescriptor, args }); }
    if service == 451 { return Some(NtCall { service: NtService::RtlSetEnvironmentVariable, args }); }
    if service == 452 { return Some(NtCall { service: NtService::RtlSetExtendedFeaturesMask, args }); }
    if service == 453 { return Some(NtCall { service: NtService::RtlSetGroupSecurityDescriptor, args }); }
    if service == 454 { return Some(NtCall { service: NtService::RtlSetOwnerSecurityDescriptor, args }); }
    if service == 455 { return Some(NtCall { service: NtService::RtlSetHeapInformation, args }); }
    if service == 456 { return Some(NtCall { service: NtService::RtlSetProcessPreferredUILanguages, args }); }
    if service == 457 { return Some(NtCall { service: NtService::RtlSetSaclSecurityDescriptor, args }); }
    if service == 458 { return Some(NtCall { service: NtService::RtlSetThreadErrorMode, args }); }
    if service == 459 { return Some(NtCall { service: NtService::RtlSetThreadPreferredUILanguages, args }); }
    if service == 460 { return Some(NtCall { service: NtService::RtlSetTimeZoneInformation, args }); }
    if service == 461 { return Some(NtCall { service: NtService::RtlSleepConditionVariableCS, args }); }
    if service == 462 { return Some(NtCall { service: NtService::RtlSleepConditionVariableSRW, args }); }
    if service == 463 { return Some(NtCall { service: NtService::RtlSubAuthorityCountSid, args }); }
    if service == 464 { return Some(NtCall { service: NtService::RtlSubAuthoritySid, args }); }
    if service == 465 { return Some(NtCall { service: NtService::RtlSystemTimeToLocalTime, args }); }
    if service == 466 { return Some(NtCall { service: NtService::RtlUTF8ToUnicodeN, args }); }
    if service == 467 { return Some(NtCall { service: NtService::RtlUnicodeToUTF8N, args }); }
    if service == 468 { return Some(NtCall { service: NtService::RtlUpdateTimer, args }); }
    if service == 469 { return Some(NtCall { service: NtService::RtlValidAcl, args }); }
    if service == 470 { return Some(NtCall { service: NtService::RtlValidSecurityDescriptor, args }); }
    if service == 471 { return Some(NtCall { service: NtService::RtlValidSid, args }); }
    if service == 472 { return Some(NtCall { service: NtService::RtlValidateHeap, args }); }
    if service == 473 { return Some(NtCall { service: NtService::RtlWaitOnAddress, args }); }
    if service == 474 { return Some(NtCall { service: NtService::RtlWakeAddressAll, args }); }
    if service == 475 { return Some(NtCall { service: NtService::RtlWakeAddressSingle, args }); }
    if service == 476 { return Some(NtCall { service: NtService::RtlWalkHeap, args }); }
    if service == 477 { return Some(NtCall { service: NtService::RtlWow64EnableFsRedirection, args }); }
    if service == 478 { return Some(NtCall { service: NtService::RtlWow64EnableFsRedirectionEx, args }); }
    if service == 479 { return Some(NtCall { service: NtService::RtlWow64GetProcessMachines, args }); }
    if service == 480 { return Some(NtCall { service: NtService::RtlWow64GetThreadContext, args }); }
    if service == 481 { return Some(NtCall { service: NtService::RtlWow64SetThreadContext, args }); }
    if service == 482 { return Some(NtCall { service: NtService::RtlZombifyActivationContext, args }); }
    if service == 483 { return Some(NtCall { service: NtService::TpAllocCleanupGroup, args }); }
    if service == 484 { return Some(NtCall { service: NtService::TpAllocIoCompletion, args }); }
    if service == 485 { return Some(NtCall { service: NtService::TpAllocPool, args }); }
    if service == 486 { return Some(NtCall { service: NtService::TpAllocTimer, args }); }
    if service == 487 { return Some(NtCall { service: NtService::TpAllocWait, args }); }
    if service == 488 { return Some(NtCall { service: NtService::TpAllocWork, args }); }
    if service == 489 { return Some(NtCall { service: NtService::TpCallbackMayRunLong, args }); }
    if service == 490 { return Some(NtCall { service: NtService::TpQueryPoolStackInformation, args }); }
    if service == 491 { return Some(NtCall { service: NtService::TpSetPoolStackInformation, args }); }
    if service == 492 { return Some(NtCall { service: NtService::TpSimpleTryPost, args }); }
    if service == 548 { return Some(NtCall { service: NtService::TpPostWork, args }); }
    if service == 549 { return Some(NtCall { service: NtService::TpReleaseWork, args }); }
    if service == 550 { return Some(NtCall { service: NtService::TpReleaseTimer, args }); }
    if service == 551 { return Some(NtCall { service: NtService::TpSetTimer, args }); }
    if service == 552 { return Some(NtCall { service: NtService::BindCompositor, args }); }
    if service == 493 { return Some(NtCall { service: NtService::Strnicmp, args }); }
    if service == 494 { return Some(NtCall { service: NtService::Vsnwprintf, args }); }
    if service == 495 { return Some(NtCall { service: NtService::Isalnum, args }); }
    if service == 496 { return Some(NtCall { service: NtService::Iswalnum, args }); }
    if service == 497 { return Some(NtCall { service: NtService::Isxdigit, args }); }
    if service == 498 { return Some(NtCall { service: NtService::Memcmp, args }); }
    if service == 499 { return Some(NtCall { service: NtService::Strcmp, args }); }
    if service == 500 { return Some(NtCall { service: NtService::Strncmp, args }); }
    if service == 501 { return Some(NtCall { service: NtService::Strtol, args }); }
    if service == 502 { return Some(NtCall { service: NtService::Towupper, args }); }
    if service == 503 { return Some(NtCall { service: NtService::Wcscspn, args }); }
    if service == 504 { return Some(NtCall { service: NtService::Wcsnlen, args }); }
    if service == 505 { return Some(NtCall { service: NtService::Wcspbrk, args }); }
    if service == 506 { return Some(NtCall { service: NtService::Wcsspn, args }); }
    if service == 507 { return Some(NtCall { service: NtService::Wcsstr, args }); }
    if service == 508 { return Some(NtCall { service: NtService::Wcstol, args }); }
    if service == 509 { return Some(NtCall { service: NtService::LdrGetDllHandle, args }); }
    if service == 510 { return Some(NtCall { service: NtService::RtlFindExportedRoutineByName, args }); }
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
    if service == 534 { return Some(NtCall { service: NtService::RelayCall, args }); }
    if service == 535 { return Some(NtCall { service: NtService::RelayProbe, args }); }
    if service == 536 { return Some(NtCall { service: NtService::WineSyscall, args }); }
    if service == 537 { return Some(NtCall { service: NtService::SetWindowRectValues, args }); }
    if service == 538 { return Some(NtCall { service: NtService::WineUnixCall, args }); }
    if service == 229 { return Some(NtCall { service: NtService::DbgUiConnectToDbg, args }); }
    if service == 230 { return Some(NtCall { service: NtService::DbgUiContinue, args }); }
    if service == 231 { return Some(NtCall { service: NtService::DbgUiRemoteBreakin, args }); }
    if service == 232 { return Some(NtCall { service: NtService::DbgUiStopDebugging, args }); }
    if service == 233 { return Some(NtCall { service: NtService::DbgUiWaitStateChange, args }); }
    if service == 234 { return Some(NtCall { service: NtService::DbgUiConvertStateChangeStructure, args }); }
    if service == 235 { return Some(NtCall { service: NtService::DbgUiDebugActiveProcess, args }); }
    if service == 236 { return Some(NtCall { service: NtService::LdrAccessResource, args }); }
    if service == 237 { return Some(NtCall { service: NtService::LdrAddDllDirectory, args }); }
    if service == 238 { return Some(NtCall { service: NtService::LdrRemoveDllDirectory, args }); }
    if service == 239 { return Some(NtCall { service: NtService::LdrAddRefDll, args }); }
    if service == 240 { return Some(NtCall { service: NtService::LdrDisableThreadCalloutsForDll, args }); }
    if service == 241 { return Some(NtCall { service: NtService::LdrFindResourceDirectory, args }); }
    if service == 242 { return Some(NtCall { service: NtService::LdrFindResource, args }); }
    if service == 243 { return Some(NtCall { service: NtService::LdrGetDllHandleEx, args }); }
    if service == 244 { return Some(NtCall { service: NtService::LdrGetDllPath, args }); }
    if service == 245 { return Some(NtCall { service: NtService::LdrSetDefaultDllDirectories, args }); }
    if service == 246 { return Some(NtCall { service: NtService::LdrUnloadDll, args }); }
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
    if service == 274 { return Some(NtCall { service: NtService::NtGetTickCount, args }); }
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
    if service == 543 { return Some(NtCall { service: NtService::NtMakePermanentObject, args }); }
    if service == 545 { return Some(NtCall { service: NtService::RtlDeNormalizeProcessParams, args }); }
    if service == 330 { return Some(NtCall { service: NtService::RtlActivateActivationContext, args }); }
    if service == 331 { return Some(NtCall { service: NtService::RtlActivateActivationContextEx, args }); }
    if service == 332 { return Some(NtCall { service: NtService::RtlAddAccessAllowedObjectAce, args }); }
    if service == 333 { return Some(NtCall { service: NtService::RtlAddAccessDeniedObjectAce, args }); }
    if service == 334 { return Some(NtCall { service: NtService::RtlAddAuditAccessObjectAce, args }); }
    if service == 335 { return Some(NtCall { service: NtService::RtlAddMandatoryAce, args }); }
    if service == 336 { return Some(NtCall { service: NtService::RtlAddRefActivationContext, args }); }
    if service == 337 { return Some(NtCall { service: NtService::RtlAllocateAndInitializeSid, args }); }
    if service == 338 { return Some(NtCall { service: NtService::RtlAreAllAccessesGranted, args }); }
    if service == 339 { return Some(NtCall { service: NtService::RtlAreAnyAccessesGranted, args }); }
    if service == 340 { return Some(NtCall { service: NtService::RtlBarrier, args }); }
    if service == 341 { return Some(NtCall { service: NtService::RtlClearBits, args }); }
    if service == 342 { return Some(NtCall { service: NtService::RtlCompactHeap, args }); }
    if service == 343 { return Some(NtCall { service: NtService::RtlCompareUnicodeStrings, args }); }
    if service == 344 { return Some(NtCall { service: NtService::RtlConvertSidToUnicodeString, args }); }
    if service == 345 { return Some(NtCall { service: NtService::RtlConvertToAutoInheritSecurityObject, args }); }
    if service == 346 { return Some(NtCall { service: NtService::RtlCopyContext, args }); }
    if service == 347 { return Some(NtCall { service: NtService::RtlCopySid, args }); }
    if service == 348 { return Some(NtCall { service: NtService::RtlCreateActivationContext, args }); }
    if service == 349 { return Some(NtCall { service: NtService::RtlCreateEnvironment, args }); }
    if service == 350 { return Some(NtCall { service: NtService::RtlCreateProcessParametersEx, args }); }
    if service == 351 { return Some(NtCall { service: NtService::RtlCreateTimer, args }); }
    if service == 352 { return Some(NtCall { service: NtService::RtlCreateTimerQueue, args }); }
    if service == 353 { return Some(NtCall { service: NtService::RtlCreateUserStack, args }); }
    if service == 354 { return Some(NtCall { service: NtService::RtlDeactivateActivationContext, args }); }
    if service == 355 { return Some(NtCall { service: NtService::RtlReleaseActivationContext, args }); }
    if service == 356 { return Some(NtCall { service: NtService::RtlDeleteAce, args }); }
    if service == 357 { return Some(NtCall { service: NtService::RtlDeleteBarrier, args }); }
    if service == 358 { return Some(NtCall { service: NtService::RtlDeleteSecurityObject, args }); }
    if service == 359 { return Some(NtCall { service: NtService::RtlDeleteTimer, args }); }
    if service == 360 { return Some(NtCall { service: NtService::RtlDeleteTimerQueueEx, args }); }
    if service == 361 { return Some(NtCall { service: NtService::RtlDeregisterWaitEx, args }); }
    if service == 362 { return Some(NtCall { service: NtService::RtlDeriveCapabilitySidsFromName, args }); }
    if service == 363 { return Some(NtCall { service: NtService::RtlDestroyEnvironment, args }); }
    if service == 364 { return Some(NtCall { service: NtService::RtlDestroyProcessParameters, args }); }
    if service == 365 { return Some(NtCall { service: NtService::RtlDoesFileExistsU, args }); }
    if service == 366 { return Some(NtCall { service: NtService::RtlDosSearchPathU, args }); }
    if service == 367 { return Some(NtCall { service: NtService::RtlDowncaseUnicodeChar, args }); }
    if service == 368 { return Some(NtCall { service: NtService::RtlDuplicateUnicodeString, args }); }
    if service == 369 { return Some(NtCall { service: NtService::RtlEqualPrefixSid, args }); }
    if service == 370 { return Some(NtCall { service: NtService::RtlEqualSid, args }); }
    if service == 371 { return Some(NtCall { service: NtService::RtlExpandEnvironmentStringsU, args }); }
    if service == 197 { return Some(NtCall { service: NtService::RtlGUIDFromString, args }); }
    if service == 195 { return Some(NtCall { service: NtService::WineDbgOutput, args }); }
    if service == 194 { return Some(NtCall { service: NtService::WineDbgHeader, args }); }
    if service == 193 { return Some(NtCall { service: NtService::Wcstoul, args }); }
    if service == 192 { return Some(NtCall { service: NtService::Wcsrchr, args }); }
    if service == 191 { return Some(NtCall { service: NtService::Wcsncmp, args }); }
    if service == 190 { return Some(NtCall { service: NtService::Wcslen, args }); }
    if service == 189 { return Some(NtCall { service: NtService::Wcscpy, args }); }
    if service == 539 { return Some(NtCall { service: NtService::SetWindowTimer, args }); }
    if service == 540 { return Some(NtCall { service: NtService::KillWindowTimer, args }); }
    if service == 541 { return Some(NtCall { service: NtService::NtTestAlert, args }); }
    if service == 542 { return Some(NtCall { service: NtService::NtContinue, args }); }
    if service == 553 { return Some(NtCall { service: NtService::RtlIpv4AddressToStringA, args }); }
    if service == 554 { return Some(NtCall { service: NtService::RtlIpv4AddressToStringW, args }); }
    if service == 555 { return Some(NtCall { service: NtService::RtlIpv4AddressToStringExA, args }); }
    if service == 556 { return Some(NtCall { service: NtService::RtlIpv4AddressToStringExW, args }); }
    if service == 557 { return Some(NtCall { service: NtService::RtlIpv4StringToAddressA, args }); }
    if service == 558 { return Some(NtCall { service: NtService::RtlIpv4StringToAddressW, args }); }
    if service == 559 { return Some(NtCall { service: NtService::RtlIpv4StringToAddressExA, args }); }
    if service == 560 { return Some(NtCall { service: NtService::RtlIpv4StringToAddressExW, args }); }
    if service == 561 { return Some(NtCall { service: NtService::RtlIpv6AddressToStringA, args }); }
    if service == 562 { return Some(NtCall { service: NtService::RtlIpv6AddressToStringW, args }); }
    if service == 563 { return Some(NtCall { service: NtService::RtlIpv6AddressToStringExA, args }); }
    if service == 564 { return Some(NtCall { service: NtService::RtlIpv6AddressToStringExW, args }); }
    if service == 565 { return Some(NtCall { service: NtService::RtlIpv6StringToAddressA, args }); }
    if service == 566 { return Some(NtCall { service: NtService::RtlIpv6StringToAddressW, args }); }
    if service == 567 { return Some(NtCall { service: NtService::RtlIpv6StringToAddressExA, args }); }
    if service == 568 { return Some(NtCall { service: NtService::RtlIpv6StringToAddressExW, args }); }
    if service == 569 { return Some(NtCall { service: NtService::RtlNtStatusToDosErrorNoTeb, args }); }
    if service == 570 { return Some(NtCall { service: NtService::Md4Init, args }); }
    if service == 571 { return Some(NtCall { service: NtService::Md4Update, args }); }
    if service == 572 { return Some(NtCall { service: NtService::Md4Final, args }); }
    if service == 573 { return Some(NtCall { service: NtService::RtlAcquireSRWLockExclusive, args }); }
    if service == 574 { return Some(NtCall { service: NtService::RtlAcquireSRWLockShared, args }); }
    if service == 575 { return Some(NtCall { service: NtService::RtlReleaseSRWLockExclusive, args }); }
    if service == 576 { return Some(NtCall { service: NtService::RtlReleaseSRWLockShared, args }); }
    if service == 577 { return Some(NtCall { service: NtService::RtlTryAcquireSRWLockExclusive, args }); }
    if service == 578 { return Some(NtCall { service: NtService::RtlWakeConditionVariable, args }); }
    if service == 579 { return Some(NtCall { service: NtService::RtlAddFunctionTable, args }); }
    if service == 580 { return Some(NtCall { service: NtService::RtlDeleteFunctionTable, args }); }
    if service == 581 { return Some(NtCall { service: NtService::RtlInstallFunctionTableCallback, args }); }
    if service == 582 { return Some(NtCall { service: NtService::RtlCompareString, args }); }
    if service == 583 { return Some(NtCall { service: NtService::RtlCopyUnicodeString, args }); }
    if service == 584 { return Some(NtCall { service: NtService::RtlEqualUnicodeString, args }); }
    if service == 585 { return Some(NtCall { service: NtService::RtlComputeCrc32, args }); }
    if service == 586 { return Some(NtCall { service: NtService::RtlImageRvaToSection, args }); }
    if service == 587 { return Some(NtCall { service: NtService::RtlIsCurrentProcess, args }); }
    if service == 588 { return Some(NtCall { service: NtService::Wcslwr, args }); }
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
        25 => NtService::AllocateHeap,
        26 => NtService::FreeHeap,
        27 => NtService::CreateWindow,
        28 => NtService::DestroyWindow,
        29 => NtService::PostMessage,
        30 => NtService::PeekMessage,
        31 => NtService::GetMessage, 32 => NtService::DefaultWindowProc, 33 => NtService::ReallocateHeap, 34 => NtService::ResolveDelayLoadedApi, 35 => NtService::RtlUnwind, 36 => NtService::CreateSemaphore, 37 => NtService::ReleaseSemaphore, 38 => NtService::ExecuteWithCatalog, 39 => NtService::CreateMutant, 40 => NtService::ReleaseMutant, 41 => NtService::QueryMutant, 42 => NtService::CreateKey, 43 => NtService::OpenKey, 44 => NtService::QueryValueKey, 45 => NtService::SetValueKey, 46 => NtService::LockFile, 47 => NtService::UnlockFile, 48 => NtService::DuplicateObject, 49 => NtService::CreateTimer, 50 => NtService::SetTimer, 51 => NtService::CancelTimer, 52 => NtService::CreateIoCompletion, 53 => NtService::SetIoCompletion, 54 => NtService::RemoveIoCompletion, 55 => NtService::SignalAndWait, 56 => NtService::OpenProcessToken, 57 => NtService::OpenThreadToken, 58 => NtService::QueryToken, 59 => NtService::RtlInitUnicodeString, 60 => NtService::RtlInitUnicodeStringEx, 61 => NtService::QueryObject, 62 => NtService::RtlInitAnsiString, 63 => NtService::RtlInitAnsiStringEx, 64 => NtService::QuerySecurityObject, 65 => NtService::RtlQueryPerformanceCounter, 66 => NtService::RtlQueryPerformanceFrequency, 67 => NtService::RenameKey, 68 => NtService::SetSecurityObject,
        69 => NtService::RtlAddAccessAllowedAce,
        70 => NtService::RtlAddAccessAllowedAceEx,
        71 => NtService::RtlAddAccessDeniedAce,
        72 => NtService::RtlAddAccessDeniedAceEx,
        73 => NtService::RtlAddAce,
        74 => NtService::RtlAddAuditAccessAce,
        75 => NtService::RtlAddAuditAccessAceEx,
        76 => NtService::RtlCreateAcl,
        77 => NtService::RtlCreateSecurityDescriptor,
        78 => NtService::RtlCreateUnicodeStringFromAsciiz,
        79 => NtService::RtlDosPathNameToNtPathNameU,
        80 => NtService::RtlFreeUnicodeString,
        81 => NtService::RtlGetAce,
        82 => NtService::RtlGetControlSecurityDescriptor,
        83 => NtService::RtlIsTextUnicode,
        84 => NtService::RtlLengthSecurityDescriptor,
        85 => NtService::RtlMakeSelfRelativeSD,
        86 => NtService::RtlNtStatusToDosError,
        87 => NtService::RtlQueryInformationAcl,
        88 => NtService::RtlSelfRelativeToAbsoluteSD,
        89 => NtService::RtlUniform,
        90 => NtService::RtlDeleteCriticalSection,
        91 => NtService::RtlEnterCriticalSection,
        92 => NtService::RtlLeaveCriticalSection,
        93 => NtService::Vsnprintf,
        94 => NtService::RtlSizeHeap,
        95 => NtService::RtlExitUserThread,
        96 => NtService::RtlQueryUnbiasedInterruptTime,
        97 => NtService::DbgUiGetThreadDebugObject,
        98 => NtService::DbgUiIssueRemoteBreakin,
        99 => NtService::LdrGetDllDirectory,
        100 => NtService::LdrGetProcedureAddress,
        101 => NtService::LdrSetDllDirectory,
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
        123 => NtService::RtlAcquirePebLock, 124 => NtService::RtlReleasePebLock, 125 => NtService::RtlAddAtomToAtomTable, 126 => NtService::RtlAnsiStringToUnicodeString, 127 => NtService::RtlCaptureContext, 128 => NtService::RtlCharToInteger, 129 => NtService::RtlCreateAtomTable, 130 => NtService::RtlCreateHeap, 131 => NtService::RtlCreateUnicodeString, 132 => NtService::RtlDeleteAtomFromAtomTable, 133 => NtService::RtlDeregisterWait, 134 => NtService::RtlDestroyAtomTable, 135 => NtService::RtlDestroyHeap, 136 => NtService::RtlDetermineDosPathNameTypeU, 137 => NtService::RtlDosPathNameToNtPathNameUWithStatus, 138 => NtService::RtlExitUserProcess, 139 => NtService::RtlGetProcessHeaps, 140 => NtService::RtlGetUserInfoHeap, 141 => NtService::RtlImageNtHeader, 142 => NtService::RtlInitializeCriticalSection, 143 => NtService::RtlInitializeCriticalSectionAndSpinCount, 144 => NtService::RtlInitializeCriticalSectionEx, 145 => NtService::RtlIsNameLegalDOS8Dot3, 146 => NtService::RtlLockHeap, 147 => NtService::RtlUnlockHeap, 148 => NtService::RtlLookupAtomInAtomTable, 149 => NtService::RtlOemStringToUnicodeString, 150 => NtService::RtlQueryAtomInAtomTable, 151 => NtService::RtlRegisterWait, 152 => NtService::RtlRestoreContext, 153 => NtService::RtlSetIoCompletionCallback, 154 => NtService::RtlGetLastWin32Error, 155 => NtService::RtlRestoreLastWin32Error, 156 => NtService::RtlSetLastWin32Error, 157 => NtService::RtlSetSearchPathMode, 158 => NtService::RtlSetUnhandledExceptionFilter, 159 => NtService::RtlSetUserValueHeap, 160 => NtService::RtlTimeFieldsToTime, 161 => NtService::RtlTimeToTimeFields, 162 => NtService::RtlUnicodeStringToAnsiSize, 163 => NtService::RtlUnicodeStringToAnsiString, 164 => NtService::RtlUnicodeStringToInteger, 165 => NtService::RtlUnicodeStringToOemSize, 166 => NtService::RtlUnicodeStringToOemString, 167 => NtService::RtlUnicodeToMultiByteN, 168 => NtService::RtlUnicodeToMultiByteSize, 169 => NtService::RtlUnicodeToOemN, 170 => NtService::RtlUpcaseUnicodeString, 171 => NtService::RtlUpperChar, 172 => NtService::Wcsicmp, 173 => NtService::Wcsnicmp, 174 => NtService::Isalpha, 175 => NtService::Islower, 176 => NtService::Memcpy, 177 => NtService::Memmove, 178 => NtService::Memset, 179 => NtService::Strcat, 180 => NtService::Strchr, 181 => NtService::Strcpy, 182 => NtService::Strlen, 183 => NtService::Strpbrk, 184 => NtService::Strrchr, 185 => NtService::Tolower, 186 => NtService::Wcscat, 187 => NtService::Wcschr, 188 => NtService::Wcscmp,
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
        NtService::RelayProbe | NtService::SetWindowRectValues | NtService::BindCompositor | NtService::DwmExtendFrame | NtService::BindClientSurface => Err(Errno::Enosys),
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
        NtService::NtGetTickCount => Err(Errno::Enosys),
        NtService::NtGetWriteWatch => Err(Errno::Enosys),
        NtService::NtImpersonateAnonymousToken => Err(Errno::Enosys),
        NtService::NtIsProcessInJob => Err(Errno::Enosys),
        NtService::NtLoadKey => Err(Errno::Enosys),
        NtService::TerminateProcess => Err(Errno::Enosys),
        NtService::Wcscat => Err(Errno::Enosys),
        NtService::Wcschr => Err(Errno::Enosys),
        NtService::Wcscmp => Err(Errno::Enosys),
        NtService::Wcscpy => Err(Errno::Enosys),
        NtService::Wcslen => Err(Errno::Enosys),
        NtService::Wcsncmp => Err(Errno::Enosys),
        NtService::Wcsrchr => Err(Errno::Enosys),
        NtService::Wcstoul | NtService::WineDbgHeader | NtService::WineDbgOutput | NtService::WineDbgStrdup | NtService::RtlGUIDFromString | NtService::RtlRandom | NtService::WineGetHostVersion | NtService::RtlInterlockedFlushSList | NtService::RtlInterlockedPushEntrySList | NtService::RtlTryEnterCriticalSection | NtService::RtlAreBitsClear | NtService::RtlAreBitsSet | NtService::RtlInitializeBitMap | NtService::RtlLookupFunctionEntry | NtService::RtlPcToFileHeader | NtService::RtlSetBits | NtService::RtlTimeToSecondsSince1970 | NtService::RtlUnwindEx | NtService::Setjmp | NtService::Setjmpex | NtService::Longjmp | NtService::WineDbgGetChannelFlags | NtService::LdrGetDllFullName | NtService::LdrLoadDll | NtService::LdrQueryImageFileExecutionOptions | NtService::CallbackReturn | NtService::OpenDirectoryObject | NtService::RtlFindActivationContextSectionString | NtService::RtlActivateActivationContext | NtService::RtlImageDirectoryEntryToData | NtService::RtlImageRvaToVa | NtService::RtlInitializeNtUserPfn | NtService::RtlMultiByteToUnicodeN | NtService::RtlMultiByteToUnicodeSize | NtService::RtlRetrieveNtUserPfn | NtService::RtlResetNtUserPfn | NtService::ApiSetQueryApiSetPresenceEx | NtService::DbgUiConnectToDbg | NtService::DbgUiContinue | NtService::DbgUiRemoteBreakin | NtService::DbgUiStopDebugging | NtService::DbgUiWaitStateChange | NtService::DbgUiConvertStateChangeStructure | NtService::DbgUiDebugActiveProcess | NtService::LdrAccessResource | NtService::LdrAddDllDirectory | NtService::LdrRemoveDllDirectory | NtService::LdrAddRefDll | NtService::LdrDisableThreadCalloutsForDll | NtService::LdrFindResourceDirectory | NtService::LdrFindResource | NtService::LdrGetDllHandleEx => Err(Errno::Enosys),
        NtService::RtlActivateActivationContextEx => Err(Errno::Enosys),
        NtService::RtlQueryActivationContextApplicationSettings => Err(Errno::Enosys),
        NtService::RtlQueryDynamicTimeZoneInformation => Err(Errno::Enosys),
        NtService::RtlQueryEnvironmentVariableU => Err(Errno::Enosys),
        NtService::RtlQueryHeapInformation => Err(Errno::Enosys),
        NtService::RtlQueryInformationActivationContext => Err(Errno::Enosys),
        NtService::RtlQueryTimeZoneInformation => Err(Errno::Enosys),
        NtService::RtlQueueWorkItem => Err(Errno::Enosys),
        NtService::RtlRaiseException => Err(Errno::Enosys),
        NtService::RtlRaiseStatus => Err(Errno::Enosys),
        NtService::RtlReleasePath => Err(Errno::Enosys),
        NtService::RtlRunOnceBeginInitialize => Err(Errno::Enosys),
        NtService::RtlRunOnceComplete => Err(Errno::Enosys),
        NtService::RtlRunOnceExecuteOnce => Err(Errno::Enosys),
        NtService::RtlSetControlSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlSetCurrentDirectoryU => Err(Errno::Enosys),
        NtService::RtlSetCurrentEnvironment => Err(Errno::Enosys),
        NtService::RtlSetDaclSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlSetEnvironmentVariable => Err(Errno::Enosys),
        NtService::RtlSetExtendedFeaturesMask => Err(Errno::Enosys),
        NtService::RtlSetGroupSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlSetOwnerSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlSetHeapInformation => Err(Errno::Enosys),
        NtService::RtlSetProcessPreferredUILanguages => Err(Errno::Enosys),
        NtService::RtlSetSaclSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlSetThreadErrorMode => Err(Errno::Enosys),
        NtService::RtlSetThreadPreferredUILanguages => Err(Errno::Enosys),
        NtService::RtlSetTimeZoneInformation => Err(Errno::Enosys),
        NtService::RtlSleepConditionVariableCS => Err(Errno::Enosys),
        NtService::RtlSleepConditionVariableSRW => Err(Errno::Enosys),
        NtService::RtlSubAuthorityCountSid => Err(Errno::Enosys),
        NtService::RtlSubAuthoritySid => Err(Errno::Enosys),
        NtService::RtlSystemTimeToLocalTime => Err(Errno::Enosys),
        NtService::RtlUTF8ToUnicodeN => Err(Errno::Enosys),
        NtService::RtlUnicodeToUTF8N => Err(Errno::Enosys),
        NtService::RtlUpdateTimer => Err(Errno::Enosys),
        NtService::RtlValidAcl => Err(Errno::Enosys),
        NtService::RtlValidSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlValidSid => Err(Errno::Enosys),
        NtService::RtlValidateHeap => Err(Errno::Enosys),
        NtService::RtlWaitOnAddress | NtService::RtlWakeAddressAll | NtService::RtlWakeAddressSingle => Err(Errno::Enosys),
        NtService::RtlWalkHeap => Err(Errno::Enosys),
        NtService::RtlWow64EnableFsRedirection | NtService::RtlWow64EnableFsRedirectionEx | NtService::RtlWow64GetProcessMachines | NtService::RtlWow64GetThreadContext | NtService::RtlWow64SetThreadContext | NtService::RtlZombifyActivationContext | NtService::TpAllocCleanupGroup | NtService::TpAllocIoCompletion | NtService::TpAllocPool | NtService::TpAllocTimer | NtService::TpAllocWait | NtService::TpAllocWork | NtService::TpCallbackMayRunLong | NtService::TpQueryPoolStackInformation | NtService::TpSetPoolStackInformation | NtService::TpSimpleTryPost | NtService::TpPostWork | NtService::TpReleaseWork | NtService::TpReleaseTimer | NtService::TpSetTimer | NtService::Strnicmp | NtService::Vsnwprintf | NtService::Isalnum | NtService::Iswalnum | NtService::Isxdigit | NtService::Memcmp | NtService::Strcmp | NtService::Strncmp | NtService::Strtol | NtService::Towupper | NtService::Wcscspn | NtService::Wcsnlen | NtService::Wcspbrk | NtService::Wcsspn | NtService::Wcsstr | NtService::Wcstol | NtService::LdrGetDllHandle | NtService::RtlFindExportedRoutineByName => Err(Errno::Enosys),
        NtService::RtlAddAccessAllowedObjectAce => Err(Errno::Enosys),
        NtService::RtlAddAccessDeniedObjectAce => Err(Errno::Enosys),
        NtService::RtlAddAuditAccessObjectAce => Err(Errno::Enosys),
        NtService::RtlAddMandatoryAce => Err(Errno::Enosys),
        NtService::RtlAcquireSRWLockExclusive | NtService::RtlAcquireSRWLockShared | NtService::RtlReleaseSRWLockExclusive | NtService::RtlReleaseSRWLockShared | NtService::RtlTryAcquireSRWLockExclusive | NtService::RtlWakeConditionVariable | NtService::RtlAddFunctionTable | NtService::RtlDeleteFunctionTable | NtService::RtlInstallFunctionTableCallback | NtService::RtlCompareString | NtService::RtlCopyUnicodeString | NtService::RtlEqualUnicodeString | NtService::RtlComputeCrc32 | NtService::RtlImageRvaToSection | NtService::RtlIsCurrentProcess | NtService::Wcslwr | NtService::NtAlertThreadByThreadId | NtService::NtAlertMultipleThreadByThreadId | NtService::NtWaitForAlertByThreadId | NtService::NtCreateKeyedEvent | NtService::NtOpenKeyedEvent | NtService::NtWaitForKeyedEvent | NtService::NtReleaseKeyedEvent | NtService::NtGetCurrentProcessorNumber | NtService::NtAreMappedFilesTheSame | NtService::NtContinueEx | NtService::NtGetNextThread | NtService::NtInitializeNlsFiles | NtService::NtSetDefaultLocale | NtService::NtSetDefaultUILanguage => Err(Errno::Enosys), NtService::NtOpenIoCompletion | NtService::NtQueryIoCompletion => Err(Errno::Enosys), NtService::NtOpenProcessTokenEx | NtService::NtOpenThreadTokenEx | NtService::NtSuspendProcess | NtService::NtResumeProcess | NtService::NtGetNextProcess | NtService::NtCreateDirectoryObject | NtService::NtNotifyChangeMultipleKeys | NtService::NtLoadKey2 | NtService::NtLoadKeyEx | NtService::NtQueryMultipleValueKey | NtService::NtSetInformationKey | NtService::NtReplaceKey | NtService::NtRestoreKey | NtService::NtCreateKeyTransacted | NtService::NtOpenKeyTransacted | NtService::NtOpenKeyTransactedEx | NtService::NtCreateDebugObject | NtService::NtDebugActiveProcess | NtService::NtRemoveProcessDebug | NtService::NtWaitForDebugEvent | NtService::NtDebugContinue => Err(Errno::Enosys), NtService::NtQueryEvent | NtService::NtClearEvent | NtService::NtQuerySemaphore | NtService::NtQueryTimer => Err(Errno::Enosys),
        NtService::RtlAddRefActivationContext => Err(Errno::Enosys),
        NtService::RtlAllocateAndInitializeSid => Err(Errno::Enosys),
        NtService::RtlAreAllAccessesGranted => Err(Errno::Enosys),
        NtService::RtlAreAnyAccessesGranted => Err(Errno::Enosys),
        NtService::RtlBarrier => Err(Errno::Enosys),
        NtService::RtlClearBits => Err(Errno::Enosys),
        NtService::RtlCompactHeap => Err(Errno::Enosys),
        NtService::RtlCompareUnicodeStrings => Err(Errno::Enosys),
        NtService::RtlConvertSidToUnicodeString => Err(Errno::Enosys),
        NtService::RtlConvertToAutoInheritSecurityObject => Err(Errno::Enosys),
        NtService::RtlCopyContext => Err(Errno::Enosys),
        NtService::RtlCopySid => Err(Errno::Enosys),
        NtService::RtlCreateActivationContext => Err(Errno::Enosys),
        NtService::RtlCreateEnvironment => Err(Errno::Enosys),
        NtService::RtlCreateProcessParametersEx => Err(Errno::Enosys),
        NtService::RtlCreateTimer => Err(Errno::Enosys),
        NtService::RtlCreateTimerQueue => Err(Errno::Enosys),
        NtService::RtlCreateUserStack => Err(Errno::Enosys),
        NtService::RtlDeactivateActivationContext => Err(Errno::Enosys),
        NtService::RtlReleaseActivationContext => Err(Errno::Enosys),
        NtService::RtlDeleteAce => Err(Errno::Enosys),
        NtService::RtlDeleteBarrier => Err(Errno::Enosys),
        NtService::RtlDeleteSecurityObject => Err(Errno::Enosys),
        NtService::RtlDeleteTimer => Err(Errno::Enosys),
        NtService::RtlDeleteTimerQueueEx => Err(Errno::Enosys),
        NtService::RtlDeregisterWaitEx => Err(Errno::Enosys),
        NtService::RtlDeriveCapabilitySidsFromName => Err(Errno::Enosys),
        NtService::RtlDestroyEnvironment => Err(Errno::Enosys),
        NtService::RtlDestroyProcessParameters => Err(Errno::Enosys),
        NtService::RtlDoesFileExistsU => Err(Errno::Enosys),
        NtService::RtlDosSearchPathU => Err(Errno::Enosys),
        NtService::RtlDowncaseUnicodeChar => Err(Errno::Enosys),
        NtService::RtlDuplicateUnicodeString => Err(Errno::Enosys),
        NtService::RtlEqualPrefixSid => Err(Errno::Enosys),
        NtService::RtlEqualSid => Err(Errno::Enosys),
        NtService::RtlExpandEnvironmentStringsU => Err(Errno::Enosys),
        NtService::RtlFindActivationContextSectionGuid => Err(Errno::Enosys),
        NtService::RtlFindClearBitsAndSet => Err(Errno::Enosys),
        NtService::RtlFindMessage => Err(Errno::Enosys),
        NtService::RtlFirstFreeAce => Err(Errno::Enosys),
        NtService::RtlFlsAlloc => Err(Errno::Enosys),
        NtService::RtlFlsFree => Err(Errno::Enosys),
        NtService::RtlFlsGetValue => Err(Errno::Enosys),
        NtService::RtlFlsSetValue => Err(Errno::Enosys),
        NtService::RtlProcessFlsData => Err(Errno::Enosys),
        NtService::RtlFormatMessage => Err(Errno::Enosys),
        NtService::RtlFormatMessageEx => Err(Errno::Enosys),
        NtService::RtlFreeThreadActivationContextStack => Err(Errno::Enosys),
        NtService::RtlFreeActivationContextStack => Err(Errno::Enosys),
        NtService::RtlFreeAnsiString => Err(Errno::Enosys),
        NtService::RtlFreeSid => Err(Errno::Enosys),
        NtService::RtlFreeUserStack => Err(Errno::Enosys),
        NtService::RtlGetActiveActivationContext => Err(Errno::Enosys),
        NtService::RtlGetCurrentDirectoryU => Err(Errno::Enosys),
        NtService::RtlGetCurrentPeb => Err(Errno::Enosys),
        NtService::RtlGetDaclSecurityDescriptor => Err(Errno::Enosys),
        NtService::RtlGetEnabledExtendedFeatures | NtService::RtlGetExePath | NtService::RtlGetExtendedContextLength2 | NtService::RtlGetExtendedFeaturesMask | NtService::RtlGetFullPathNameU | NtService::RtlGetGroupSecurityDescriptor | NtService::RtlGetLocaleFileMappingAddress | NtService::RtlGetNativeSystemInformation | NtService::RtlGetOwnerSecurityDescriptor | NtService::RtlGetProductInfo | NtService::RtlGetProcessPreferredUILanguages | NtService::RtlGetSaclSecurityDescriptor | NtService::RtlGetSearchPath | NtService::RtlGetSystemPreferredUILanguages | NtService::RtlGetSystemTimePrecise | NtService::RtlGetThreadErrorMode | NtService::RtlGetThreadPreferredUILanguages | NtService::RtlGetUserPreferredUILanguages | NtService::RtlGetVersion | NtService::RtlIdnToAscii | NtService::RtlIdnToNameprepUnicode | NtService::RtlIdnToUnicode | NtService::RtlIdentifierAuthoritySid | NtService::RtlImpersonateSelf | NtService::RtlInitBarrier | NtService::RtlInitCodePageTable | NtService::RtlInitializeExtendedContext2 | NtService::RtlInitializeSid | NtService::RtlIsDosDeviceNameU | NtService::RtlIsNormalizedString | NtService::RtlIsProcessorFeaturePresent | NtService::RtlLengthRequiredSid | NtService::RtlLengthSid | NtService::RtlLocalTimeToSystemTime | NtService::RtlLocateExtendedFeature | NtService::RtlMapGenericMask | NtService::RtlNewSecurityObject | NtService::RtlNewSecurityObjectEx | NtService::RtlNewSecurityObjectWithMultipleInheritance | NtService::RtlNormalizeProcessParams | NtService::RtlNormalizeString | NtService::RtlOpenCurrentUser => Err(Errno::Enosys),
        NtService::RtlAddAccessAllowedAce | NtService::RtlAddAccessAllowedAceEx | NtService::RtlAddAccessDeniedAce | NtService::RtlAddAccessDeniedAceEx | NtService::RtlAddAce | NtService::RtlAddAuditAccessAce | NtService::RtlAddAuditAccessAceEx | NtService::RtlCreateAcl | NtService::RtlCreateSecurityDescriptor | NtService::RtlCreateUnicodeStringFromAsciiz | NtService::RtlDosPathNameToNtPathNameU | NtService::RtlFreeUnicodeString | NtService::RtlGetAce | NtService::RtlGetControlSecurityDescriptor | NtService::RtlIsTextUnicode | NtService::RtlLengthSecurityDescriptor | NtService::RtlMakeSelfRelativeSD | NtService::RtlNtStatusToDosError | NtService::RtlQueryInformationAcl | NtService::RtlSelfRelativeToAbsoluteSD | NtService::RtlUniform | NtService::RtlDeleteCriticalSection | NtService::RtlEnterCriticalSection | NtService::RtlLeaveCriticalSection | NtService::Vsnprintf | NtService::RtlSizeHeap | NtService::RtlQueryUnbiasedInterruptTime | NtService::RtlExitUserThread | NtService::DbgUiGetThreadDebugObject | NtService::DbgUiIssueRemoteBreakin | NtService::LdrGetDllDirectory | NtService::LdrGetProcedureAddress | NtService::LdrSetDllDirectory | NtService::AddAtom | NtService::AssignProcessToJobObject | NtService::CreateJobObject | NtService::CreateMailslotFile | NtService::DeleteAtom | NtService::DeviceIoControlFile | NtService::FindAtom | NtService::FsControlFile | NtService::OpenJobObject | NtService::PowerInformation | NtService::QueryInformationAtom | NtService::QueryInformationJobObject | NtService::QuerySection | NtService::QuerySystemInformation | NtService::QuerySystemTime => Err(Errno::Enosys),
        NtService::SetInformationDebugObject | NtService::SetInformationJobObject | NtService::SetInformationProcess | NtService::SetInformationThread | NtService::SetThreadExecutionState | NtService::TerminateJobObject | NtService::RtlAcquirePebLock | NtService::RtlReleasePebLock | NtService::RtlAddAtomToAtomTable | NtService::RtlAnsiStringToUnicodeString | NtService::RtlCaptureContext | NtService::RtlCharToInteger | NtService::RtlCreateAtomTable | NtService::RtlCreateHeap | NtService::RtlCreateUnicodeString | NtService::RtlDeleteAtomFromAtomTable | NtService::RtlDeregisterWait | NtService::RtlDestroyAtomTable | NtService::RtlDestroyHeap | NtService::RtlDetermineDosPathNameTypeU | NtService::RtlDosPathNameToNtPathNameUWithStatus | NtService::RtlExitUserProcess | NtService::RtlGetProcessHeaps | NtService::RtlGetUserInfoHeap | NtService::RtlImageNtHeader | NtService::RtlInitializeCriticalSection | NtService::RtlInitializeCriticalSectionAndSpinCount | NtService::RtlInitializeCriticalSectionEx | NtService::RtlIsNameLegalDOS8Dot3 | NtService::RtlLockHeap | NtService::RtlUnlockHeap | NtService::RtlLookupAtomInAtomTable | NtService::RtlOemStringToUnicodeString | NtService::RtlQueryAtomInAtomTable | NtService::RtlRegisterWait | NtService::RtlRestoreContext | NtService::RtlSetIoCompletionCallback | NtService::RtlGetLastWin32Error | NtService::RtlRestoreLastWin32Error | NtService::RtlSetLastWin32Error | NtService::RtlSetSearchPathMode | NtService::RtlSetUnhandledExceptionFilter | NtService::RtlSetUserValueHeap | NtService::RtlTimeFieldsToTime | NtService::RtlTimeToTimeFields | NtService::RtlUnicodeStringToAnsiSize | NtService::RtlUnicodeStringToAnsiString | NtService::RtlUnicodeStringToInteger | NtService::RtlUnicodeStringToOemSize | NtService::RtlUnicodeStringToOemString | NtService::RtlUnicodeToMultiByteN | NtService::RtlUnicodeToMultiByteSize | NtService::RtlUnicodeToOemN | NtService::RtlUpcaseUnicodeString | NtService::RtlUpperChar | NtService::Wcsicmp | NtService::Wcsnicmp | NtService::Isalpha | NtService::Islower | NtService::Memcpy | NtService::Memmove | NtService::Memset | NtService::Strcat | NtService::Strchr | NtService::Strcpy | NtService::Strlen | NtService::Strpbrk | NtService::Strrchr | NtService::Tolower => Err(Errno::Enosys),
        NtService::CreateEvent | NtService::Close | NtService::SetEvent | NtService::ResetEvent
        | NtService::WaitForSingleObject | NtService::WaitForMultipleObjects | NtService::CreateFile | NtService::OpenFile
        | NtService::ReadFile | NtService::WriteFile | NtService::QueryInformationFile
        | NtService::SetInformationFile | NtService::QueryDirectoryFile
        | NtService::CreateSection | NtService::MapViewOfSection | NtService::UnmapViewOfSection
        | NtService::QueryInformationProcess | NtService::CreateThreadEx
        | NtService::TerminateThread | NtService::QueryInformationThread
        | NtService::AllocateHeap | NtService::FreeHeap | NtService::CreateWindow
        | NtService::DestroyWindow | NtService::PostMessage | NtService::PeekMessage
        | NtService::GetMessage | NtService::DefaultWindowProc | NtService::ReallocateHeap | NtService::ResolveDelayLoadedApi | NtService::RtlUnwind
        | NtService::CreateSemaphore | NtService::ReleaseSemaphore | NtService::ExecuteWithCatalog
        | NtService::CreateMutant | NtService::ReleaseMutant | NtService::QueryMutant
        | NtService::CreateKey | NtService::OpenKey | NtService::QueryValueKey | NtService::SetValueKey
        | NtService::LockFile | NtService::UnlockFile | NtService::DuplicateObject
        | NtService::CreateTimer | NtService::SetTimer | NtService::CancelTimer
        | NtService::CreateIoCompletion | NtService::SetIoCompletion | NtService::RemoveIoCompletion
        | NtService::SignalAndWait | NtService::OpenProcessToken | NtService::OpenThreadToken | NtService::QueryToken | NtService::RtlInitUnicodeString | NtService::RtlInitUnicodeStringEx | NtService::QueryObject | NtService::RtlInitAnsiString | NtService::RtlInitAnsiStringEx | NtService::QuerySecurityObject | NtService::RtlQueryPerformanceCounter | NtService::RtlQueryPerformanceFrequency | NtService::NtQueryPerformanceCounter | NtService::NtQuerySystemInformationEx | NtService::RenameKey | NtService::SetSecurityObject => Err(Errno::Enosys),
        NtService::NtMakePermanentObject => Err(Errno::Enosys),
        NtService::RtlDeNormalizeProcessParams => Err(Errno::Enosys),
        NtService::RtlIpv4AddressToStringA | NtService::RtlIpv4AddressToStringW | NtService::RtlIpv4AddressToStringExA | NtService::RtlIpv4AddressToStringExW | NtService::RtlIpv4StringToAddressA | NtService::RtlIpv4StringToAddressW | NtService::RtlIpv4StringToAddressExA | NtService::RtlIpv4StringToAddressExW | NtService::RtlIpv6AddressToStringA | NtService::RtlIpv6AddressToStringW | NtService::RtlIpv6AddressToStringExA | NtService::RtlIpv6AddressToStringExW | NtService::RtlIpv6StringToAddressA | NtService::RtlIpv6StringToAddressW | NtService::RtlIpv6StringToAddressExA | NtService::RtlIpv6StringToAddressExW | NtService::RtlNtStatusToDosErrorNoTeb | NtService::Md4Init | NtService::Md4Update | NtService::Md4Final => Err(Errno::Enosys),
        NtService::NtQueryValueKey | NtService::NtQueryVolumeInformationFile | NtService::NtQueueApcThread | NtService::NtQueueApcThreadEx2 | NtService::NtRaiseException | NtService::NtReadFileScatter | NtService::NtReadVirtualMemory | NtService::NtRemoveIoCompletionEx | NtService::NtResetWriteWatch | NtService::NtResumeThread | NtService::NtSaveKey | NtService::NtSetContextThread | NtService::NtSetInformationObject | NtService::NtSetInformationToken | NtService::NtSetInformationVirtualMemory | NtService::NtSetSystemInformation | NtService::NtSetSystemTime | NtService::NtSetValueKey | NtService::NtSuspendThread | NtService::NtTestAlert | NtService::NtContinue | NtService::NtUnloadKey | NtService::NtWriteVirtualMemory | NtService::NtYieldExecution => Err(Errno::Enosys),
        NtService::BitBltGdiSurface => Err(Errno::Enosys),
        NtService::LdrGetDllPath => Err(Errno::Enosys),
        NtService::LdrSetDefaultDllDirectories => Err(Errno::Enosys),
        NtService::LdrUnloadDll => Err(Errno::Enosys),
        NtService::NtAccessCheck => Err(Errno::Enosys),
        NtService::NtAdjustGroupsToken => Err(Errno::Enosys),
        NtService::NtAdjustPrivilegesToken => Err(Errno::Enosys),
        NtService::NtAllocateLocallyUniqueId => Err(Errno::Enosys),
        NtService::NtCancelIoFile | NtService::NtCancelIoFileEx => Err(Errno::Enosys),
        NtService::NtCancelSynchronousIoFile | NtService::NtCompareObjects | NtService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter | NtService::NtCreateNamedPipeFile | NtService::NtCreateSectionEx | NtService::NtCreateSymbolicLinkObject | NtService::NtCreateUserProcess | NtService::NtDelayExecution | NtService::NtDeleteKey | NtService::NtDeleteValueKey | NtService::NtDuplicateToken | NtService::NtEnumerateKey | NtService::NtEnumerateValueKey | NtService::NtFilterToken | NtService::NtFlushBuffersFile | NtService::NtFlushInstructionCache | NtService::NtFlushKey | NtService::NtMakeTemporaryObject | NtService::NtMapViewOfSectionEx | NtService::NtNotifyChangeDirectoryFile | NtService::NtNotifyChangeKey | NtService::NtOpenEvent | NtService::NtOpenKeyEx | NtService::NtOpenMutant | NtService::NtOpenProcess | NtService::NtOpenSection | NtService::NtOpenSemaphore | NtService::NtOpenSymbolicLinkObject | NtService::NtOpenThread | NtService::NtOpenTimer | NtService::NtPrivilegeCheck | NtService::NtPulseEvent | NtService::NtQueryAttributesFile | NtService::NtQueryDefaultLocale | NtService::NtQueryDefaultUILanguage | NtService::NtQueryDirectoryObject | NtService::NtQueryFullAttributesFile | NtService::NtQueryInstallUILanguage | NtService::NtQueryKey | NtService::NtQuerySymbolicLinkObject | NtService::NtUnmapViewOfSectionEx | NtService::NtWriteFileGather | NtService::SetWindowText | NtService::SetWindowTimer | NtService::KillWindowTimer | NtService::GetWindowRect | NtService::SetWindowRect | NtService::CreateCompatibleDc | NtService::DeleteGdiObject | NtService::CreateFontIndirect | NtService::SelectGdiFont | NtService::GetGdiTextMetrics | NtService::GetGdiTextExtent | NtService::GetWindowText | NtService::GetClientRect | NtService::ShowWindow | NtService::InvalidateWindow | NtService::BeginWindowPaint | NtService::EndWindowPaint | NtService::FillGdiRect | NtService::BlitGdiSurface | NtService::PresentGdiSurface | NtService::PresentGdiWindow | NtService::PresentGdiWindowRegion | NtService::PostQuitMessage | NtService::SetFocusWindow | NtService::InjectKey | NtService::RelayCall | NtService::GetParent | NtService::WineSyscall | NtService::WineUnixCall | NtService::QueryVulkanCapability => Err(Errno::Enosys),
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
pub fn decode_heap(call: NtCall) -> Result<NtHeapCall, Errno> {
    match call.service {
        NtService::AllocateHeap => Ok(NtHeapCall::Allocate { heap: call.args.a0, flags: call.args.a1, size: call.args.a2 }),
        NtService::FreeHeap => Ok(NtHeapCall::Free { heap: call.args.a0, flags: call.args.a1, base: call.args.a2 }),
        NtService::ReallocateHeap => Ok(NtHeapCall::Reallocate { heap: call.args.a0, flags: call.args.a1, base: call.args.a2, size: call.args.a3 }),
        NtService::RtlSizeHeap => Ok(NtHeapCall::Size { heap: call.args.a0, flags: call.args.a1, base: call.args.a2 }),
        _ => Err(Errno::Enosys),
    }
}
pub fn decode_loader(call: NtCall) -> Result<NtLoaderCall, Errno> {
    match call.service {
        NtService::ResolveDelayLoadedApi => Ok(NtLoaderCall::ResolveDelayLoadedApi { args: [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5] }),
        NtService::ExecuteWithCatalog => Ok(NtLoaderCall::ExecuteWithCatalog { request: UserPtr::new(call.args.a0)? }),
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
        NtService::SetInformationFile => Ok(NtFileCall::SetInformation { request: UserPtr::new(a.a0)? }),
        NtService::QueryDirectoryFile => Ok(NtFileCall::QueryDirectory { request: UserPtr::new(a.a0)? }),
        NtService::LockFile => Ok(NtFileCall::Lock { request: UserPtr::new(a.a0)? }),
        NtService::UnlockFile => Ok(NtFileCall::Unlock { request: UserPtr::new(a.a0)? }),
        NtService::NtCancelIoFile => Ok(NtFileCall::Cancel { handle: a.a0 as u32, io_status: UserPtr::new(a.a1)? }),
        NtService::NtCancelIoFileEx => Ok(NtFileCall::CancelEx { handle: a.a0 as u32, io: optional_ptr(a.a1)?, io_status: UserPtr::new(a.a2)? }),
        NtService::NtCancelSynchronousIoFile => Ok(NtFileCall::CancelSynchronous { handle: a.a0, io: optional_ptr(a.a1)?, io_status: UserPtr::new(a.a2)? }),
        NtService::NtFlushBuffersFile => Ok(NtFileCall::Flush { handle: a.a0 as u32, io_status: UserPtr::new(a.a1)? }),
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
