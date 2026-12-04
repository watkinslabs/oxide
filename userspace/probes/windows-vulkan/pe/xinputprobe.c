/* Gamepad probe. Reports, one line each, every link from XInput down to the
 * HID device, then every XInput state change and the winmm joystick view, for
 * <seconds> (argv[1], default 60):
 *   cm      CM_Get_Device_Interface_ListW for the XInput and HID interface
 *           classes, present and all devices;
 *   reg     DeviceClasses subkeys of the XInput class and their Control\Linked;
 *   setupdi SetupDiGetClassDevsW(DIGCF_PRESENT) interface paths;
 *   open    CreateFileW of each path as XInput opens it, HidD attributes,
 *           preparsed caps, and one overlapped input report read;
 *   pipe    opens of the service manager and Plug and Play RPC pipes;
 *   obj     object-directory entries of \?? and \Device naming HID devices
 *           or pipes, each link's target and an open of that target.
 * The log is written beside the executable (xinputprobe.log), else in
 * %TEMP%, else standard output, and flushed per line. */
#include <windows.h>
#include <initguid.h>
#include <xinput.h>
#include <mmsystem.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>

DEFINE_GUID(probe_xinput_class, 0x6c53d5fd, 0x6480, 0x440f, 0xb6, 0x18, 0x47, 0x67, 0x50, 0xc5, 0xe1, 0xa6);
DEFINE_GUID(probe_hid_class, 0x4d1e55b2, 0xf16f, 0x11cf, 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30);
#define READ_WAIT_MS 3000

static FILE *log_file;

static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(log_file, fmt, ap);
    va_end(ap);
    fflush(log_file);
}

static FILE *open_log(char *path)
{
    DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH - 20);
    char *slash = n ? strrchr(path, '\\') : NULL;
    FILE *f = NULL;
    if (slash) { lstrcpyA(slash + 1, "xinputprobe.log"); f = fopen(path, "w"); }
    if (!f) { n = GetTempPathA(MAX_PATH - 20, path); lstrcpyA(path + n, "xinputprobe.log"); f = fopen(path, "w"); }
    if (!f) { lstrcpyA(path, "stdout"); f = stdout; }
    return f;
}

static void cm_list(const char *name, GUID *guid, ULONG flags)
{
    ULONG size = 0;
    CONFIGRET cr = CM_Get_Device_Interface_List_SizeW(&size, guid, NULL, flags);
    say("cm %s flags=%lu size_cr=%lu size=%lu\n", name, flags, cr, size);
    if (cr || size <= 1) return;
    WCHAR *paths = calloc(size, sizeof(WCHAR));
    cr = CM_Get_Device_Interface_ListW(guid, NULL, paths, size, flags);
    say("cm %s list_cr=%lu\n", name, cr);
    for (WCHAR *p = paths; !cr && *p; p += lstrlenW(p) + 1) say("cm %s path %ls\n", name, p);
    free(paths);
}

static void reg_classes(void)
{
    HKEY cls, iface, control;
    WCHAR sub[512];
    const WCHAR *root = L"System\\CurrentControlSet\\Control\\DeviceClasses\\{6c53d5fd-6480-440f-b618-476750c5e1a6}";
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, root, 0, KEY_READ, &cls);
    say("reg open xinput class r=%ld\n", r);
    if (r) return;
    for (DWORD i = 0;; i++) {
        DWORD len = ARRAYSIZE(sub);
        if (RegEnumKeyExW(cls, i, sub, &len, NULL, NULL, NULL, NULL)) break;
        say("reg iface %ls\n", sub);
        if (RegOpenKeyExW(cls, sub, 0, KEY_READ, &iface)) continue;
        for (DWORD j = 0;; j++) {
            WCHAR ref[256];
            DWORD rlen = ARRAYSIZE(ref), linked = 0, size = sizeof(linked);
            if (RegEnumKeyExW(iface, j, ref, &rlen, NULL, NULL, NULL, NULL)) break;
            lstrcatW(ref, L"\\Control");
            r = RegOpenKeyExW(iface, ref, 0, KEY_READ, &control);
            if (!r) { r = RegQueryValueExW(control, L"Linked", NULL, NULL, (BYTE *)&linked, &size); RegCloseKey(control); }
            say("reg   %ls r=%ld linked=%lu\n", ref, r, linked);
        }
        RegCloseKey(iface);
    }
    RegCloseKey(cls);
}

static void open_device(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    say("open %ls handle=%p error=%lu\n", path, h, h == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    if (h == INVALID_HANDLE_VALUE) return;
    HIDD_ATTRIBUTES attr = { sizeof(attr) };
    BOOL ok = HidD_GetAttributes(h, &attr);
    say("open attributes ok=%d error=%lu vid=%04x pid=%04x ver=%04x\n", ok, ok ? 0 : GetLastError(), attr.VendorID, attr.ProductID, attr.VersionNumber);
    PHIDP_PREPARSED_DATA pre = NULL;
    HIDP_CAPS caps = {0};
    ok = HidD_GetPreparsedData(h, &pre);
    say("open preparsed ok=%d error=%lu\n", ok, ok ? 0 : GetLastError());
    if (ok) {
        NTSTATUS st = HidP_GetCaps(pre, &caps);
        say("open caps status=%#lx page=%04x usage=%04x input=%u buttons=%u values=%u\n", st, caps.UsagePage, caps.Usage,
            caps.InputReportByteLength, caps.NumberInputButtonCaps, caps.NumberInputValueCaps);
        HidD_FreePreparsedData(pre);
    }
    if (caps.InputReportByteLength) {
        BYTE *buf = calloc(caps.InputReportByteLength, 1);
        OVERLAPPED ov = {0};
        DWORD got = 0;
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ok = ReadFile(h, buf, caps.InputReportByteLength, NULL, &ov);
        DWORD err = ok ? 0 : GetLastError();
        DWORD wait = err == ERROR_IO_PENDING ? WaitForSingleObject(ov.hEvent, READ_WAIT_MS) : WAIT_OBJECT_0;
        ok = wait == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &got, FALSE);
        say("open read start_error=%lu wait=%lu ok=%d bytes=%lu first=%02x %02x %02x %02x\n", err, wait, ok, got, buf[0], buf[1], buf[2], buf[3]);
        if (wait != WAIT_OBJECT_0) CancelIoEx(h, &ov);
        CloseHandle(ov.hEvent);
        free(buf);
    }
    CloseHandle(h);
}

static void setupdi_list(const char *name, const GUID *guid)
{
    char buffer[sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) + MAX_PATH * sizeof(WCHAR)];
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buffer;
    SP_DEVICE_INTERFACE_DATA iface = { sizeof(iface) };
    HDEVINFO set = SetupDiGetClassDevsW(guid, NULL, NULL, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    say("setupdi %s set=%p error=%lu\n", name, set, set == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    if (set == INVALID_HANDLE_VALUE) return;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, guid, i, &iface); i++) {
        detail->cbSize = sizeof(*detail);
        if (!SetupDiGetDeviceInterfaceDetailW(set, &iface, detail, sizeof(buffer), NULL, NULL)) { say("setupdi %s %lu detail error=%lu\n", name, i, GetLastError()); continue; }
        say("setupdi %s %lu %ls\n", name, i, detail->DevicePath);
        open_device(detail->DevicePath);
    }
    say("setupdi %s end error=%lu\n", name, GetLastError());
    SetupDiDestroyDeviceInfoList(set);
}

static void pipe_open(const char *name)
{
    HANDLE h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("pipe %s handle=%p error=%lu\n", name, h, h == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

typedef struct { UNICODE_STRING Name; UNICODE_STRING TypeName; } PROBE_DIRECTORY_INFORMATION;
NTSTATUS NTAPI NtOpenDirectoryObject(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
NTSTATUS NTAPI NtQueryDirectoryObject(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
NTSTATUS NTAPI NtOpenSymbolicLinkObject(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
NTSTATUS NTAPI NtQuerySymbolicLinkObject(HANDLE, UNICODE_STRING *, ULONG *);
#define PROBE_DIRECTORY_QUERY 0x0001
#define PROBE_SYMBOLIC_LINK_QUERY 0x0001

static void object_open(const WCHAR *path)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attr;
    IO_STATUS_BLOCK io;
    HANDLE h = NULL;
    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenFile(&h, GENERIC_READ | SYNCHRONIZE, &attr, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    say("obj   open %ls status=%#lx\n", path, st);
    if (!st) CloseHandle(h);
}

static void object_link(const WCHAR *dir, const UNICODE_STRING *leaf)
{
    WCHAR path[512], target[512];
    UNICODE_STRING name, value = { 0, sizeof(target) - sizeof(WCHAR), target };
    OBJECT_ATTRIBUTES attr;
    HANDLE h;
    swprintf(path, ARRAYSIZE(path), L"%ls\\%.*ls", dir, leaf->Length / 2, leaf->Buffer);
    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenSymbolicLinkObject(&h, PROBE_SYMBOLIC_LINK_QUERY, &attr);
    if (!st) { st = NtQuerySymbolicLinkObject(h, &value, NULL); CloseHandle(h); }
    target[st ? 0 : value.Length / 2] = 0;
    say("obj   link status=%#lx target=%ls\n", st, target);
    if (!st) object_open(target);
    object_open(path);
}

static void object_dir(const WCHAR *dir)
{
    BYTE buffer[4096];
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attr;
    HANDLE h;
    ULONG context = 0, entries = 0;
    RtlInitUnicodeString(&name, dir);
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenDirectoryObject(&h, PROBE_DIRECTORY_QUERY, &attr);
    say("obj %ls open status=%#lx\n", dir, st);
    if (st) return;
    while (!NtQueryDirectoryObject(h, buffer, sizeof(buffer), TRUE, context == 0, &context, NULL)) {
        PROBE_DIRECTORY_INFORMATION *info = (PROBE_DIRECTORY_INFORMATION *)buffer;
        entries++;
        WCHAR leaf[256];
        swprintf(leaf, ARRAYSIZE(leaf), L"%.*ls", info->Name.Length / 2, info->Name.Buffer);
        if (!wcsstr(_wcsupr(leaf), L"HID") && !wcsstr(leaf, L"PIPE") && wcsncmp(dir, L"\\Device", 7)) continue;
        say("obj %ls entry %.*ls type %.*ls\n", dir, info->Name.Length / 2, info->Name.Buffer, info->TypeName.Length / 2, info->TypeName.Buffer);
        if (info->TypeName.Length == 24 && !wcsncmp(info->TypeName.Buffer, L"SymbolicLink", 12)) object_link(dir, &info->Name);
    }
    say("obj %ls entries=%lu\n", dir, entries);
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 60;
    char path[MAX_PATH];
    log_file = open_log(path);
    XINPUT_STATE last[XUSER_MAX_COUNT] = {0};
    DWORD present[XUSER_MAX_COUNT];
    say("log %s\n", path);
    cm_list("xinput", (GUID *)&probe_xinput_class, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
    cm_list("xinput", (GUID *)&probe_xinput_class, CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES);
    cm_list("hid", (GUID *)&probe_hid_class, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
    reg_classes();
    setupdi_list("xinput", &probe_xinput_class);
    setupdi_list("hid", &probe_hid_class);
    pipe_open("\\\\.\\pipe\\svcctl");
    pipe_open("\\\\.\\pipe\\wine_plugplay");
    object_dir(L"\\??");
    object_dir(L"\\Device");
    DWORD start = GetTickCount();
    UINT joys = joyGetNumDevs();
    say("start joyGetNumDevs=%u\n", joys);
    for (DWORD i = 0; i < XUSER_MAX_COUNT; i++) present[i] = ERROR_DEVICE_NOT_CONNECTED + 1;
    for (UINT j = 0; j < joys && j < 4; j++) {
        JOYCAPSW caps;
        MMRESULT r = joyGetDevCapsW(j, &caps, sizeof(caps));
        if (r == JOYERR_NOERROR) say("joy %u caps axes=%u buttons=%u mid=%04x pid=%04x\n", j, caps.wNumAxes, caps.wNumButtons, caps.wMid, caps.wPid);
    }
    while ((int)(GetTickCount() - start) < seconds * 1000) {
        for (DWORD i = 0; i < XUSER_MAX_COUNT; i++) {
            XINPUT_STATE s;
            DWORD r = XInputGetState(i, &s);
            if (r != present[i]) { say("xinput %lu %s\n", i, r == ERROR_SUCCESS ? "connected" : "absent"); present[i] = r; }
            if (r != ERROR_SUCCESS || s.dwPacketNumber == last[i].dwPacketNumber) continue;
            say("xinput %lu packet=%lu buttons=%04x lt=%u rt=%u lx=%d ly=%d rx=%d ry=%d\n", i, s.dwPacketNumber,
                s.Gamepad.wButtons, s.Gamepad.bLeftTrigger, s.Gamepad.bRightTrigger,
                s.Gamepad.sThumbLX, s.Gamepad.sThumbLY, s.Gamepad.sThumbRX, s.Gamepad.sThumbRY);
            last[i] = s;
        }
        for (UINT j = 0; j < joys && j < 4; j++) {
            static JOYINFOEX prev[4];
            JOYINFOEX info = { sizeof(info), JOY_RETURNALL };
            if (joyGetPosEx(j, &info) != JOYERR_NOERROR) continue;
            if (info.dwButtons == prev[j].dwButtons && info.dwXpos == prev[j].dwXpos && info.dwYpos == prev[j].dwYpos) continue;
            say("joy %u buttons=%08lx x=%lu y=%lu z=%lu r=%lu\n", j, info.dwButtons, info.dwXpos, info.dwYpos, info.dwZpos, info.dwRpos);
            prev[j] = info;
        }
        Sleep(16);
    }
    say("done\n");
    if (log_file != stdout) fclose(log_file);
    return 0;
}
