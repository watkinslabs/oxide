/* KI-2174. Populate the process cursor table before querying the null
 * handle through the imaging factory, USER32 and win32u. */
#define COBJMACROS
#include <windows.h>
#include <wincodec.h>
#include <stdio.h>

typedef BOOL (WINAPI *icon_info_fn)(HICON, ICONINFO *, void *, void *, DWORD *, LONG);

static int check_factory(void)
{
    IWICImagingFactory *factory = NULL;
    ICONINFO input = {0};
    static const BYTE bits[64] = {0};
    HICON icon;
    HRESULT hr;
    int failures = 0;
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return 1;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWICImagingFactory, (void **)&factory);
    if (FAILED(hr))
    {
        printf("icon_error.c:%d: Test failed: factory activation %#lx\n", __LINE__, hr);
        CoUninitialize();
        return 1;
    }
    input.fIcon = TRUE;
    input.hbmMask = CreateBitmap(16, 32, 1, 1, bits);
    icon = CreateIconIndirect(&input);
    DeleteObject(input.hbmMask);
    if (!icon)
    {
        printf("icon_error.c:%d: Test failed: CreateIconIndirect failed\n", __LINE__);
        ++failures;
    }
    hr = IWICImagingFactory_CreateBitmapFromHICON(factory, NULL, NULL);
    if (hr != E_INVALIDARG)
    {
        printf("icon_error.c:%d: Test failed: null output returned %#lx\n", __LINE__, hr);
        ++failures;
    }
    for (int i = 0; i < 2; ++i)
    {
        IWICBitmap *image = NULL;
        SetLastError(i ? 0xdeadbeef : 0);
        hr = IWICImagingFactory_CreateBitmapFromHICON(factory, NULL, &image);
        DWORD error = GetLastError();
        int failed = hr != HRESULT_FROM_WIN32(ERROR_INVALID_CURSOR_HANDLE);
        failures += failed;
        printf("icon_error.c:%d: %sWIC null icon attempt %d hr=%#lx last=%lu image=%p\n",
               __LINE__, failed ? "Test failed: " : "", i, hr, error, image);
        if (image) IWICBitmap_Release(image);
    }
    if (icon) DestroyIcon(icon);
    IWICImagingFactory_Release(factory);
    CoUninitialize();
    return failures;
}

int main(void)
{
    HMODULE module = LoadLibraryW(L"win32u.dll");
    icon_info_fn query = module ? (icon_info_fn)GetProcAddress(module, "NtUserGetIconInfo") : NULL;
    ICONINFO info = {0};
    DWORD errors[2];
    BOOL results[2];
    int failures = check_factory();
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
    printf("%04lx:icon_error: 6 tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), failures);
    return failures;
}
