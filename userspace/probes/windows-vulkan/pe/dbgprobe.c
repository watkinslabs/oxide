/* Debugger probe: this program debugs a second copy of itself and prints
 * one line, DBGPROBE PASS or DBGPROBE FAIL <reason>. The debugger checks:
 *   create   CreateProcess(DEBUG_ONLY_THIS_PROCESS) delivers the
 *            create-process event with a file handle that names this .exe;
 *   dll      at least one LOAD_DLL event carries a file handle;
 *   context  at the child's own breakpoint GetThreadContext reads RAX = 1,
 *            SetThreadContext moves RIP past the breakpoint and sets
 *            RAX = PROBE_VALUE;
 *   observe  the child returns the RAX it observed as its exit code.
 * The line is also written beside the executable (dbgprobe.log). */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define PROBE_VALUE 0x5a17u
#define EVENT_WAIT_MS 60000

/* Load 1 into EAX, stop at a breakpoint, return EAX. A debugger that moves
 * RIP to the RET and sets RAX makes this return the debugger's value. */
extern unsigned int probe_site(void);
extern char probe_break[];
__asm__(".text\n.globl probe_site\nprobe_site:\n\tmovl $1, %eax\n.globl probe_break\nprobe_break:\n\tint3\n\tret\n");

static FILE *log_file;

static int report(const char *verdict)
{
    printf("DBGPROBE %s\n", verdict);
    fflush(stdout);
    if (log_file) { fprintf(log_file, "DBGPROBE %s\n", verdict); fclose(log_file); }
    return strcmp(verdict, "PASS") ? 1 : 0;
}

static int ends_with_exe(const WCHAR *path, const WCHAR *exe)
{
    size_t lp = wcslen(path), le = wcslen(exe);
    return lp >= le && !_wcsicmp(path + lp - le, exe) && (lp == le || path[lp - le - 1] == L'\\');
}

static int child(void)
{
    return (int)probe_site();
}

int main(int argc, char **argv)
{
    WCHAR self[MAX_PATH], final[MAX_PATH], cmd[MAX_PATH + 16];
    char logpath[MAX_PATH], *slash;
    const WCHAR *base;
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev;
    BYTE *image = NULL;
    int created = 0, dll_files = 0, context_done = 0;
    DWORD exit_code = 0;
    static char reason[256];

    if (argc > 1 && !strcmp(argv[1], "child")) return child();

    if (!GetModuleFileNameA(NULL, logpath, MAX_PATH) || !(slash = strrchr(logpath, '\\'))) return report("FAIL module-name");
    strcpy(slash + 1, "dbgprobe.log");
    log_file = fopen(logpath, "w");
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return report("FAIL module-name");
    base = wcsrchr(self, L'\\') ? wcsrchr(self, L'\\') + 1 : self;
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", self);
    if (!CreateProcessW(self, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) {
        sprintf(reason, "FAIL create-process err=%lu", GetLastError());
        return report(reason);
    }
    for (;;) {
        DWORD status = DBG_CONTINUE;
        if (!WaitForDebugEvent(&ev, EVENT_WAIT_MS)) { sprintf(reason, "FAIL wait err=%lu", GetLastError()); return report(reason); }
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            created = 1;
            image = ev.u.CreateProcessInfo.lpBaseOfImage;
            if (!ev.u.CreateProcessInfo.hFile) return report("FAIL create-event-no-file");
            if (!GetFinalPathNameByHandleW(ev.u.CreateProcessInfo.hFile, final, MAX_PATH, 0)) {
                sprintf(reason, "FAIL final-path err=%lu", GetLastError());
                return report(reason);
            }
            if (!ends_with_exe(final, base)) return report("FAIL final-path-names-another-file");
            CloseHandle(ev.u.CreateProcessInfo.hFile);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) { dll_files++; CloseHandle(ev.u.LoadDll.hFile); }
            break;
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *rec = &ev.u.Exception.ExceptionRecord;
            BYTE *site = image + (probe_break - (char *)GetModuleHandleW(NULL));
            if (rec->ExceptionCode != EXCEPTION_BREAKPOINT) { status = DBG_EXCEPTION_NOT_HANDLED; break; }
            if ((BYTE *)rec->ExceptionAddress != site) break;
            {
                CONTEXT ctx;
                HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, ev.dwThreadId);
                if (!thread) return report("FAIL open-thread");
                memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                if (!GetThreadContext(thread, &ctx)) return report("FAIL get-context");
                if ((DWORD)ctx.Rax != 1) { sprintf(reason, "FAIL rax-before=%llx", (unsigned long long)ctx.Rax); return report(reason); }
                ctx.Rip = (DWORD64)(site + 1);
                ctx.Rax = PROBE_VALUE;
                if (!SetThreadContext(thread, &ctx)) return report("FAIL set-context");
                CloseHandle(thread);
                context_done = 1;
            }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            exit_code = ev.u.ExitProcess.dwExitCode;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            if (!created) return report("FAIL no-create-event");
            if (!dll_files) return report("FAIL no-dll-file");
            if (!context_done) return report("FAIL breakpoint-not-seen");
            if (exit_code != PROBE_VALUE) { sprintf(reason, "FAIL child-observed=%lx", exit_code); return report(reason); }
            return report("PASS");
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
    }
}
