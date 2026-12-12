/* Last-error behavior for HWND queries used by dialogs and controls. */
#include <windows.h>
#include <stdio.h>

static unsigned checks, failures;
static const DWORD sentinel = 0xdeadbeef;

static void check(const char *name, HWND hwnd, BOOL ok, DWORD expected)
{
    DWORD actual = GetLastError();
    ++checks;
    if (!ok || actual != expected)
    {
        ++failures;
        printf("hwnd_error.c:%d: Test failed: %s(%p) expected error %lu, got %lu, result matched %d\n",
               __LINE__, name, hwnd, expected, actual, ok);
    }
}

static void invalid(HWND hwnd)
{
    WINDOWINFO info = {0};
    RECT rect;
    DWORD pid = sentinel;
    info.cbSize = sizeof(info);
    SetLastError(sentinel);
    check("IsWindow", hwnd, !IsWindow(hwnd), hwnd ? ERROR_INVALID_WINDOW_HANDLE : sentinel);
    SetLastError(sentinel);
    check("GetWindowInfo", hwnd, !GetWindowInfo(hwnd, &info), ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(sentinel);
    check("GetWindowRect", hwnd, !GetWindowRect(hwnd, &rect), ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(sentinel);
    check("GetClientRect", hwnd, !GetClientRect(hwnd, &rect), ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(sentinel);
    check("GetWindowThreadProcessId", hwnd, !GetWindowThreadProcessId(hwnd, &pid) && pid == sentinel,
          ERROR_INVALID_WINDOW_HANDLE);
}

int main(void)
{
    HWND hwnd = CreateWindowW(L"STATIC", L"test", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    if (!hwnd) return 2;
    SetLastError(sentinel);
    check("IsWindow", hwnd, IsWindow(hwnd), sentinel);
    invalid(NULL);
    invalid((HWND)(UINT_PTR)0x4444);
    if (!DestroyWindow(hwnd)) return 3;
    invalid(hwnd);
    printf("%04lx:hwnd_error: %u tests executed (0 marked as todo, 0 as flaky, %u failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
