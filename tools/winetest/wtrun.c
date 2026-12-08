/* winetest-x86 unit runner (x86_64 PE).
 *
 *   wtrun.exe <log> <timeout-ms> <test.exe> <unit>
 *
 * Starts `<test.exe> <unit>` with standard output and error bound to <log>
 * (parent-supplied standard handles), waits up to <timeout-ms>, terminates it
 * on expiry. Exit status: the unit's exit code, or 124 on expiry. The status
 * alone cannot mark a deadline (a unit exits with its failure count), so the
 * log carries the verdict: `wtrun: timeout` on expiry, otherwise the full
 * 32-bit exit code as `wtrun: exit=0x........`.
 *
 * A PE started directly from a Unix shell has no standard handles bound to
 * the shell's descriptors (KI-1419), so a Unix redirect cannot capture it.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RC_USAGE   2
#define RC_TIMEOUT 124
#define RC_START   125

int main(int argc, char **argv)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    HANDLE log, nul;
    int attempt;
    DWORD code = 0, wait, written;
    char cmd[1024], tail[64];

    if (argc != 5) { fprintf(stderr, "usage: wtrun <log> <timeout-ms> <exe> <unit>\n"); return RC_USAGE; }
    log = CreateFileA(argv[1], GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (log == INVALID_HANDLE_VALUE) { fprintf(stderr, "wtrun: cannot create %s (%lu)\n", argv[1], GetLastError()); return RC_START; }
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", argv[3], argv[4]);
    nul = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    /* Attempt 1: explicit standard handles (stdin = NUL). Attempt 2: the
     * runner's own standard handles become the log and the child inherits
     * them without STARTF_USESTDHANDLES. Each refusal is logged. */
    for (attempt = 1; attempt <= 2; attempt++)
    {
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        if (attempt == 1)
        {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = nul;
            si.hStdOutput = log;
            si.hStdError = log;
        }
        else
        {
            SetStdHandle(STD_INPUT_HANDLE, nul);
            SetStdHandle(STD_OUTPUT_HANDLE, log);
            SetStdHandle(STD_ERROR_HANDLE, log);
        }
        if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) break;
        snprintf(tail, sizeof(tail), "wtrun: CreateProcess attempt %d failed %lu\n", attempt, GetLastError());
        WriteFile(log, tail, (DWORD)strlen(tail), &written, NULL);
        if (attempt == 2) { CloseHandle(log); return RC_START; }
    }
    wait = WaitForSingleObject(pi.hProcess, (DWORD)strtoul(argv[2], NULL, 10));
    if (wait != WAIT_OBJECT_0)
    {
        TerminateProcess(pi.hProcess, RC_TIMEOUT);
        WaitForSingleObject(pi.hProcess, 5000);
        snprintf(tail, sizeof(tail), "wtrun: timeout\n");
        WriteFile(log, tail, (DWORD)strlen(tail), &written, NULL);
        CloseHandle(log);
        return RC_TIMEOUT;
    }
    GetExitCodeProcess(pi.hProcess, &code);
    snprintf(tail, sizeof(tail), "wtrun: exit=0x%08lx\n", code);
    WriteFile(log, tail, (DWORD)strlen(tail), &written, NULL);
    CloseHandle(log);
    return (int)code;
}
