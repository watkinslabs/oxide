/* KI-2174. Compare the public entry and the win32u entry before any
 * subsequent Win32 calls can overwrite the last error. */
#include <windows.h>
#include <stdio.h>

typedef BOOL (WINAPI *icon_info_fn)(HICON, ICONINFO *, void *, void *, DWORD *, LONG);

int main(void)
{
    HMODULE module = LoadLibraryW(L"win32u.dll");
    icon_info_fn query = module ? (icon_info_fn)GetProcAddress(module, "NtUserGetIconInfo") : NULL;
    ICONINFO info = {0};
    DWORD errors[2];
    BOOL results[2];
    int failures = 0;
    if (!query) return 2;
    SetLastError(0xdeadbeef);
    results[0] = GetIconInfo(NULL, &info);
    errors[0] = GetLastError();
    SetLastError(0xdeadbeef);
    results[1] = query(NULL, &info, NULL, NULL, NULL, 0);
    errors[1] = GetLastError();
    for (int i = 0; i < 2; ++i)
    {
        int failed = results[i] || errors[i] != ERROR_INVALID_CURSOR_HANDLE;
        failures += failed;
        printf("icon_error.c:%d: %s%s returned %d, error %lu\n", __LINE__,
               failed ? "Test failed: " : "", i ? "NtUserGetIconInfo" : "GetIconInfo", results[i], errors[i]);
    }
    printf("%04lx:icon_error: 2 tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), failures);
    return failures;
}
