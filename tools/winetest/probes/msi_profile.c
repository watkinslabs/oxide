/* Focused userspace probe (x86_64 PE) for the elevated installer re-run:
 * the profile a process started under the linked administrator token sees
 * (token user, environment, HKCU shell folders), whether that process may
 * create the per-machine install locations, whether a version resource
 * rewritten in place reads back, and how many threads it may create.
 *
 *   msi_profile.exe [unit]       exit status: number of failed steps
 */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>

static int failures;
static const char *side = "parent";

static void step(const char *what, BOOL ok)
{
    printf("msi_profile[%s]: %s %s (error %lu)\n", side, ok ? "ok  " : "FAIL", what, ok ? 0 : GetLastError());
    if (!ok) failures++;
}

static void facts(void)
{
    static const char *const names[] = { "USERNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "ALLUSERSPROFILE", "ProgramFiles" };
    char text[MAX_PATH], *sid = NULL;
    BYTE buf[256];
    DWORD size, type, elevation = 0;
    HANDLE token;
    HKEY key;
    unsigned i;
    HRESULT (WINAPI *folder)(HWND, int, HANDLE, DWORD, char *);
    HMODULE shell;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        if (GetTokenInformation(token, TokenUser, buf, sizeof(buf), &size) && ConvertSidToStringSidA(((TOKEN_USER *)buf)->User.Sid, &sid))
            printf("msi_profile[%s]: token user %s\n", side, sid);
        if (GetTokenInformation(token, TokenElevationType, &elevation, sizeof(elevation), &size))
            printf("msi_profile[%s]: elevation type %lu\n", side, elevation);
        CloseHandle(token);
    }
    for (i = 0; i < ARRAYSIZE(names); i++)
        if (GetEnvironmentVariableA(names[i], text, MAX_PATH)) printf("msi_profile[%s]: %s=%s\n", side, names[i], text);
        else printf("msi_profile[%s]: %s unset\n", side, names[i]);
    size = MAX_PATH;
    if (GetTempPathA(MAX_PATH, text)) printf("msi_profile[%s]: GetTempPath %s\n", side, text);
    if (!RegOpenKeyA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", &key)) {
        size = MAX_PATH;
        if (!RegQueryValueExA(key, "AppData", 0, &type, (BYTE *)text, &size)) printf("msi_profile[%s]: Shell Folders AppData %s\n", side, text);
        else printf("msi_profile[%s]: Shell Folders AppData absent\n", side);
        RegCloseKey(key);
    } else printf("msi_profile[%s]: Shell Folders key absent\n", side);
    if (!RegOpenKeyA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", &key)) {
        size = MAX_PATH;
        if (!RegQueryValueExA(key, "AppData", 0, &type, (BYTE *)text, &size)) printf("msi_profile[%s]: User Shell Folders AppData %s\n", side, text);
        RegCloseKey(key);
    } else printf("msi_profile[%s]: User Shell Folders key absent\n", side);
    shell = LoadLibraryA("shell32.dll");
    folder = shell ? (void *)GetProcAddress(shell, "SHGetFolderPathA") : NULL;
    if (folder && folder(NULL, 0x1a /* CSIDL_APPDATA */, NULL, 0, text) == S_OK) printf("msi_profile[%s]: SHGetFolderPath APPDATA %s\n", side, text);
    if (folder && folder(NULL, 0x26 /* CSIDL_PROGRAM_FILES */, NULL, 0, text) == S_OK) printf("msi_profile[%s]: SHGetFolderPath PROGRAM_FILES %s\n", side, text);
    LocalFree(sid);
}

static void machine_locations(void)
{
    static const char *const dirs[] = { "C:\\Program Files\\oxide_probe", "C:\\windows\\Installer", "C:\\windows\\Installer\\oxide_probe", "C:\\ProgramData\\oxide_probe" };
    char file[MAX_PATH];
    unsigned i;
    HANDLE h;
    for (i = 0; i < ARRAYSIZE(dirs); i++) {
        BOOL made = CreateDirectoryA(dirs[i], NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
        step(dirs[i], made);
        printf("msi_profile[%s]: %s attributes 0x%lx\n", side, dirs[i], GetFileAttributesA(dirs[i]));
        sprintf(file, "%s\\probe.txt", dirs[i]);
        h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        step(file, h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); DeleteFileA(file); }
    }
    RemoveDirectoryA(dirs[0]); RemoveDirectoryA(dirs[2]); RemoveDirectoryA(dirs[3]);
}

/* Whether the file's bytes hold a fixed version record naming ms.ls. */
static BOOL file_has_version(const char *path, DWORD ms, DWORD ls)
{
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, 0);
    DWORD size = GetFileSize(file, NULL), done, i, found = 0;
    BYTE *bytes;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    bytes = malloc(size);
    ReadFile(file, bytes, size, &done, NULL);
    CloseHandle(file);
    for (i = 0; i + sizeof(VS_FIXEDFILEINFO) <= done; i += 4) {
        VS_FIXEDFILEINFO *fixed = (VS_FIXEDFILEINFO *)(bytes + i);
        if (fixed->dwSignature != VS_FFI_SIGNATURE) continue;
        printf("msi_profile[%s]: file record at 0x%lx version %lx.%lx\n", side, i, fixed->dwFileVersionMS, fixed->dwFileVersionLS);
        if (fixed->dwFileVersionMS == ms && fixed->dwFileVersionLS == ls) found = 1;
    }
    free(bytes);
    return found;
}

/* A write through a shared writable view reaches the file a later read sees,
 * before and after the file grows between two views (the resource updater's
 * resize). */
static void shared_view_writes(void)
{
    char path[MAX_PATH];
    BYTE page[3 * 4096];
    HANDLE file, mapping;
    BYTE *view;
    DWORD done;
    GetTempPathA(MAX_PATH, path);
    strcat(path, "oxide_probe_view.bin");
    memset(page, 'a', sizeof(page));
    file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, 0);
    WriteFile(file, page, 2 * 4096, &done, NULL);
    mapping = CreateFileMappingA(file, NULL, PAGE_READWRITE, 0, 0, NULL);
    view = mapping ? MapViewOfFile(mapping, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 2 * 4096) : NULL;
    CloseHandle(mapping);
    step("shared view mapped", view != NULL);
    if (!view) { CloseHandle(file); return; }
    view[100] = 'b';
    UnmapViewOfFile(view);
    SetFilePointer(file, 3 * 4096, NULL, FILE_BEGIN);
    step("SetEndOfFile grows the file", SetEndOfFile(file));
    mapping = CreateFileMappingA(file, NULL, PAGE_READWRITE, 0, 0, NULL);
    view = mapping ? MapViewOfFile(mapping, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 3 * 4096) : NULL;
    CloseHandle(mapping);
    step("second shared view mapped", view != NULL);
    if (view) { step("second view sees the first view's write", view[100] == 'b'); view[9000] = 'c'; memmove(view + 4096, view, 4096); UnmapViewOfFile(view); }
    CloseHandle(file);
    file = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, 0);
    memset(page, 0, sizeof(page));
    step("read back", ReadFile(file, page, sizeof(page), &done, NULL) && done == sizeof(page));
    CloseHandle(file);
    printf("msi_profile[%s]: read back [100]=%c [4196]=%c [9000]=%c\n", side, page[100], page[4196], page[9000]);
    step("view writes reach the file", page[100] == 'b' && page[4196] == 'b' && page[9000] == 'c');
    DeleteFileA(path);
}

static DWORD WINAPI quick(void *arg) { return 0; }
static DWORD WINAPI parked(void *event) { WaitForSingleObject(event, INFINITE); return 0; }

/* Thread creation over a long run: created and reaped one at a time, then
 * held alive together; the first refusal and its error. */
static void thread_churn(void)
{
    enum { SERIAL = 3000, HELD = 300 };
    HANDLE held[HELD], event = CreateEventA(NULL, TRUE, FALSE, NULL), thread;
    unsigned i, alive = 0;
    DWORD error = 0;
    for (i = 0; i < SERIAL; i++) {
        if (!(thread = CreateThread(NULL, 0, quick, NULL, 0, NULL))) { error = GetLastError(); break; }
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
    }
    printf("msi_profile[%s]: serial threads %u of %u (error %lu)\n", side, i, SERIAL, error);
    step("serial thread churn", i == SERIAL);
    for (alive = 0; alive < HELD; alive++)
        if (!(held[alive] = CreateThread(NULL, 0, parked, event, 0, NULL))) { error = GetLastError(); break; }
    printf("msi_profile[%s]: held threads %u of %u (error %lu)\n", side, alive, HELD, error);
    step("held threads", alive == HELD);
    SetEvent(event);
    for (i = 0; i < alive; i++) { WaitForSingleObject(held[i], INFINITE); CloseHandle(held[i]); }
    CloseHandle(event);
}

/* Rewrite the version resource of a copy of version.dll, then read it back. */
static void version_rewrite(void)
{
    DWORD (WINAPI *size_of)(const char *, DWORD *);
    BOOL (WINAPI *info_of)(const char *, DWORD, DWORD, void *);
    BOOL (WINAPI *query)(const void *, const char *, void **, UINT *);
    HMODULE version = LoadLibraryA("version.dll");
    char system[MAX_PATH], path[MAX_PATH];
    VS_FIXEDFILEINFO *fixed;
    DWORD handle, size;
    BYTE *buffer, *ofs;
    UINT len;
    HANDLE update;
    WCHAR *key;

    size_of = (void *)GetProcAddress(version, "GetFileVersionInfoSizeA");
    info_of = (void *)GetProcAddress(version, "GetFileVersionInfoA");
    query = (void *)GetProcAddress(version, "VerQueryValueA");
    GetSystemDirectoryA(system, MAX_PATH);
    strcat(system, "\\version.dll");
    GetTempPathA(MAX_PATH, path);
    strcat(path, "oxide_probe_version.dll");
    step("CopyFile version.dll", CopyFileA(system, path, FALSE));
    size = size_of(system, &handle);
    step("source version info size", size != 0);
    if (!size) return;
    buffer = malloc(size);
    step("source version info", info_of(system, 0, size, buffer));
    key = (WCHAR *)(buffer + 6);
    ofs = (BYTE *)(key + lstrlenW(key) + 1);
    fixed = (VS_FIXEDFILEINFO *)(buffer + (((ofs - buffer) + 3) & ~3));
    fixed->dwFileVersionMS = MAKELONG(2, 1);
    fixed->dwFileVersionLS = MAKELONG(4, 3);
    update = BeginUpdateResourceA(path, FALSE);
    step("BeginUpdateResource", update != NULL);
    step("UpdateResource RT_VERSION", update && UpdateResourceA(update, (LPCSTR)RT_VERSION, MAKEINTRESOURCEA(VS_VERSION_INFO), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), buffer, size));
    step("EndUpdateResource", update && EndUpdateResourceA(update, FALSE));
    free(buffer);
    {
        /* As the installer units do: clear the export directory so no loader
         * takes the copy for the module it was copied from. */
        HANDLE file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, 0);
        BYTE head[4096];
        IMAGE_NT_HEADERS *nt;
        DWORD done;
        if (file != INVALID_HANDLE_VALUE && ReadFile(file, head, sizeof(head), &done, NULL)) {
            nt = (IMAGE_NT_HEADERS *)(head + ((IMAGE_DOS_HEADER *)head)->e_lfanew);
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0;
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0;
            SetFilePointer(file, 0, NULL, FILE_BEGIN);
            WriteFile(file, head, sizeof(head), &done, NULL);
        }
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    }
    step("rewritten file bytes carry 1.2.3.4", file_has_version(path, MAKELONG(2, 1), MAKELONG(4, 3)));
    size = size_of(path, &handle);
    step("rewritten version info size", size != 0);
    if (!size) return;
    buffer = malloc(size);
    step("rewritten version info", info_of(path, 0, size, buffer));
    step("rewritten fixed info", query(buffer, "\\", (void **)&fixed, &len) && len >= sizeof(*fixed));
    printf("msi_profile[%s]: rewritten version %lx.%lx\n", side, fixed->dwFileVersionMS, fixed->dwFileVersionLS);
    step("rewritten version 1.2.3.4", fixed->dwFileVersionMS == MAKELONG(2, 1) && fixed->dwFileVersionLS == MAKELONG(4, 3));
    free(buffer);
    DeleteFileA(path);
}

int main(int argc, char **argv)
{
    TOKEN_LINKED_TOKEN linked;
    DWORD size, code = 0, elevation = 0;
    HANDLE token;
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    WCHAR cmd[MAX_PATH * 2];

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[argc - 1], "child")) side = "child";
    facts();
    if (!strcmp(side, "child")) {
        machine_locations();
        shared_view_writes();
        version_rewrite();
        thread_churn();
        printf("msi_profile[child]: %d failures\n", failures);
        return failures;
    }
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        GetTokenInformation(token, TokenElevationType, &elevation, sizeof(elevation), &size);
        if (elevation == TokenElevationTypeLimited && GetTokenInformation(token, TokenLinkedToken, &linked, sizeof(linked), &size)) {
            GetModuleFileNameW(NULL, cmd, MAX_PATH);
            wcscat(cmd, L" child");
            step("CreateProcessAsUserW linked token", CreateProcessAsUserW(linked.LinkedToken, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &code);
            failures += code;
            CloseHandle(linked.LinkedToken);
        } else { side = "unsplit"; machine_locations(); shared_view_writes(); version_rewrite(); thread_churn(); }
        CloseHandle(token);
    }
    printf("msi_profile: %d failures\n", failures);
    return failures;
}
