/* Named-object probe: one line per Win32 named-object behaviour the object
 * namespace must give, then MUTEXPROBE PASS or FAIL. Expected:
 *   mutex1            a new named mutex, last error 0;
 *   mutex2            the same name again opens it, ERROR_ALREADY_EXISTS;
 *   open_local        opening an absent Local\ name, ERROR_FILE_NOT_FOUND;
 *   event_same_name   an event under the mutex's name, ERROR_INVALID_HANDLE
 *                     (object type mismatch);
 *   mutex_other_case  Win32 names compare exactly: a new mutex, error 0;
 *   wait_self         the running process is unsignalled: WAIT_TIMEOUT.
 * The log is written beside the executable (mutexprobe.log). */
#include <windows.h>
#include <stdio.h>

static FILE *log_file;

static void line(const char *name, HANDLE handle, DWORD error)
{
    fprintf(log_file, "%s handle=%016llx err=%lu\n", name, (unsigned long long)(ULONG_PTR)handle, error);
    fflush(log_file);
}

int main(void)
{
    char path[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, path, MAX_PATH);
    char *slash;
    HANDLE mutex1, mutex2, absent, event, other;
    DWORD e1, e2, e3, e4, e5, wait;
    if (!len || len >= MAX_PATH || !(slash = strrchr(path, '\\'))) return 2;
    strcpy(slash + 1, "mutexprobe.log");
    if (!(log_file = fopen(path, "w"))) return 2;

    SetLastError(0xdead); mutex1 = CreateMutexW(NULL, FALSE, L"Local\\oxide-mutexprobe"); e1 = GetLastError();
    line("mutex1", mutex1, e1);
    SetLastError(0xdead); mutex2 = CreateMutexW(NULL, FALSE, L"Local\\oxide-mutexprobe"); e2 = GetLastError();
    line("mutex2", mutex2, e2);
    SetLastError(0xdead); absent = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\oxide-mutexprobe-absent"); e3 = GetLastError();
    line("open_local", absent, e3);
    SetLastError(0xdead); event = CreateEventW(NULL, FALSE, FALSE, L"Local\\oxide-mutexprobe"); e4 = GetLastError();
    line("event_same_name", event, e4);
    SetLastError(0xdead); other = CreateMutexW(NULL, FALSE, L"Local\\OXIDE-MUTEXPROBE"); e5 = GetLastError();
    line("mutex_other_case", other, e5);
    wait = WaitForSingleObject(GetCurrentProcess(), 0);
    fprintf(log_file, "wait_self=%lu\n", wait);

    BOOL pass = mutex1 && e1 == 0 && mutex2 && e2 == ERROR_ALREADY_EXISTS && !absent && e3 == ERROR_FILE_NOT_FOUND
        && !event && e4 == ERROR_INVALID_HANDLE && other && other != mutex1 && e5 == 0 && wait == WAIT_TIMEOUT;
    fprintf(log_file, "MUTEXPROBE %s\n", pass ? "PASS" : "FAIL");
    fclose(log_file);
    return pass ? 0 : 1;
}
