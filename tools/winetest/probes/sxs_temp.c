/* Focused userspace probe (x86_64 PE): where the process's temporary files
 * go and whether a file there can be created and recreated, and which
 * common-controls module a 6.0 activation context binds.
 *
 *   sxs_temp.exe [unit]          exit status: number of failed steps
 */
#include <windows.h>
#include <stdio.h>

static int failures;

static void step(const char *what, BOOL ok)
{
    printf("sxs_temp: %s %s (error %lu)\n", ok ? "ok  " : "FAIL", what, ok ? 0 : GetLastError());
    if (!ok) failures++;
}

static BOOL create_always(const WCHAR *path, DWORD share)
{
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, share, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(file, "x", 1, &written, NULL);
    CloseHandle(file);
    return TRUE;
}

static const char manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
    "<assemblyIdentity type=\"win32\" name=\"Oxide.SxsTemp.Probe\" version=\"1.0.0.0\" processorArchitecture=\"amd64\"/>\n"
    "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"microsoft.windows.common-controls\""
    " version=\"6.0.0.0\" processorArchitecture=\"amd64\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
    "</dependentAssembly></dependency></assembly>\n";

int main(void)
{
    WCHAR temp[MAX_PATH], file[MAX_PATH], name[MAX_PATH], env[MAX_PATH];
    char path[MAX_PATH];
    WIN32_FIND_DATAA find;
    HANDLE found, actctx;
    ACTCTXA ctx = { sizeof(ctx) };
    ULONG_PTR cookie;
    HMODULE module;
    DWORD written;

    setvbuf(stdout, NULL, _IONBF, 0);
    {
        static const WCHAR *const names[] = { L"USER", L"USERNAME", L"USERPROFILE", L"APPDATA", L"LOCALAPPDATA", L"WINEUSERNAME", L"HOME" };
        DWORD size = MAX_PATH;
        unsigned i;
        for (i = 0; i < ARRAYSIZE(names); i++)
            if (GetEnvironmentVariableW(names[i], env, MAX_PATH)) printf("sxs_temp: %ls=%ls\n", names[i], env);
            else printf("sxs_temp: %ls unset\n", names[i]);
        if (GetUserNameW(env, &size)) printf("sxs_temp: GetUserNameW=%ls\n", env);
        printf("sxs_temp: C:\\users attributes 0x%lx\n", GetFileAttributesW(L"C:\\users"));
    }
    if (GetEnvironmentVariableW(L"TEMP", env, MAX_PATH)) printf("sxs_temp: TEMP=%ls\n", env); else printf("sxs_temp: TEMP unset\n");
    if (GetEnvironmentVariableW(L"TMP", env, MAX_PATH)) printf("sxs_temp: TMP=%ls\n", env); else printf("sxs_temp: TMP unset\n");
    step("GetTempPathW", GetTempPathW(MAX_PATH, temp) != 0);
    printf("sxs_temp: temp path %ls attributes 0x%lx\n", temp, GetFileAttributesW(temp));
    swprintf(file, MAX_PATH, L"%lsoxide_probe_%lu.tmp", temp, GetCurrentProcessId());
    step("CREATE_ALWAYS new file in temp", create_always(file, 0));
    step("CREATE_ALWAYS existing file in temp", create_always(file, 0));
    step("DeleteFileW temp file", DeleteFileW(file));
    step("GetTempFileNameW", GetTempFileNameW(temp, L"OXP", 0, name) != 0);
    printf("sxs_temp: temp file %ls attributes 0x%lx\n", name, GetFileAttributesW(name));
    step("CREATE_ALWAYS over GetTempFileName file", create_always(name, 0));
    DeleteFileW(name);
    step("CREATE_ALWAYS new file in cwd", create_always(L"oxide_probe_cwd.tmp", 0));
    step("CREATE_ALWAYS existing file in cwd", create_always(L"oxide_probe_cwd.tmp", 0));
    DeleteFileW(L"oxide_probe_cwd.tmp");

    found = FindFirstFileA("C:\\windows\\winsxs\\manifests\\*common-controls*", &find);
    step("winsxs common-controls manifest present", found != INVALID_HANDLE_VALUE);
    if (found != INVALID_HANDLE_VALUE) { do printf("sxs_temp: manifest %s\n", find.cFileName); while (FindNextFileA(found, &find)); FindClose(found); }
    found = FindFirstFileA("C:\\windows\\winsxs\\*common-controls*", &find);
    step("winsxs common-controls assembly directory present", found != INVALID_HANDLE_VALUE);
    if (found != INVALID_HANDLE_VALUE) { do printf("sxs_temp: assembly %s\n", find.cFileName); while (FindNextFileA(found, &find)); FindClose(found); }

    sprintf(path, "sxs_temp_%lu.manifest", GetCurrentProcessId());
    {
        HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        step("write manifest in cwd", h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) { WriteFile(h, manifest, sizeof(manifest) - 1, &written, NULL); CloseHandle(h); }
    }
    ctx.lpSource = path;
    actctx = CreateActCtxA(&ctx);
    step("CreateActCtx common-controls 6.0", actctx != INVALID_HANDLE_VALUE);
    step("ActivateActCtx", actctx != INVALID_HANDLE_VALUE && ActivateActCtx(actctx, &cookie));
    module = LoadLibraryA("comctl32.dll");
    step("LoadLibrary comctl32 under 6.0", module != NULL);
    if (module && GetModuleFileNameA(module, path, MAX_PATH)) printf("sxs_temp: comctl32 module %s\n", path);
    step("v6 export LoadIconWithScaleDown", module && GetProcAddress(module, "LoadIconWithScaleDown") != NULL);
    sprintf(path, "sxs_temp_%lu.manifest", GetCurrentProcessId());
    DeleteFileA(path);
    printf("sxs_temp: %d failures\n", failures);
    return failures;
}
