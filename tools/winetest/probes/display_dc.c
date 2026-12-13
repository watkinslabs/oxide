/* Exercise the PE-visible lifetime of a class DC and display-table readback. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("display_dc.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void class_lifetime(void)
{
    WNDCLASSA cls = {0};
    HDC first = NULL;
    cls.style = CS_CLASSDC;
    cls.lpfnWndProc = DefWindowProcA;
    cls.hInstance = GetModuleHandleA(NULL);
    cls.lpszClassName = "DisplayDcLifetime";
    ATOM atom = RegisterClassA(&cls);
    CHECK(atom != 0);
    if (!atom) return;
    for (int i = 0; i < 2; i++) {
        HWND window = CreateWindowA(cls.lpszClassName, "", WS_POPUP, 0, 0, 64, 48,
                                     NULL, NULL, cls.hInstance, NULL);
        CHECK(window != NULL);
        if (!window) break;
        HDC dc = GetDC(window);
        CHECK(dc != NULL);
        if (!i) {
            first = dc;
            CHECK(SetTextColor(dc, RGB(11,22,33)) != CLR_INVALID);
        } else {
            CHECK(first == dc);
            CHECK(GetTextColor(dc) == RGB(11,22,33));
        }
        CHECK(ReleaseDC(window,dc) != 0);
        CHECK(DestroyWindow(window));
        CHECK(GetObjectType(dc) == OBJ_DC);
        CHECK(GetDeviceCaps(dc,TECHNOLOGY) == DT_RASDISPLAY);
    }
    CHECK(UnregisterClassA(cls.lpszClassName,cls.hInstance));
    CHECK(GetDeviceCaps(first,TECHNOLOGY) == 0);
}

static void display_table(void)
{
    WORD original[3][256] = {{0}}, requested[3][256], result[3][256] = {{0}};
    HDC dc = GetDC(NULL);
    CHECK(dc != NULL);
    if (!dc) return;
    BOOL read = GetDeviceGammaRamp(dc,original);
    CHECK(read);
    if (read) {
        memcpy(requested,original,sizeof(requested));
        for (int i = 0; i < 256; ++i) requested[0][i] = (WORD)(256*i);
        CHECK(SetDeviceGammaRamp(dc,requested));
        CHECK(GetDeviceGammaRamp(dc,result));
        CHECK(!memcmp(requested,result,sizeof(result)));
        CHECK(SetDeviceGammaRamp(dc,original));
        CHECK(GetDeviceGammaRamp(dc,result));
        CHECK(!memcmp(original,result,sizeof(result)));
    }
    CHECK(ReleaseDC(NULL,dc) != 0);
}

int main(void)
{
    class_lifetime();
    display_table();
    printf("%04lx:display_dc: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(),checks,failures);
    return failures;
}
