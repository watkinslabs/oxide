/* KI-2004. Compare each masked picture pass and map each DC independently. */
#include <windows.h>
#include <stdio.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("blit_map.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static HBITMAP surface(HDC dc, DWORD **bits)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 8, -8, 1, 32, BI_RGB}};
    return CreateDIBSection(dc, &info, DIB_RGB_COLORS, (void **)bits, NULL, 0);
}

int main(void)
{
    HDC src = CreateCompatibleDC(NULL), dst = CreateCompatibleDC(NULL);
    DWORD *pixels, *output;
    HBITMAP color = surface(src, &pixels), target = surface(dst, &output);
    WORD zero[8] = {0};
    HBITMAP mask = CreateBitmap(8, 8, 1, 1, zero);
    HGDIOBJ old_src, old_dst;
    int i;
    CHECK(src && dst && color && target && mask);
    if (failures) return 1;
    for (i = 0; i < 64; ++i) {
        pixels[i] = i < 32 ? 0x00ff0000 : 0x0000ff00;
        output[i] = 0x00223344;
    }
    old_src = SelectObject(src, mask);
    old_dst = SelectObject(dst, target);
    CHECK(old_src && old_dst);
    CHECK(SetMapMode(src, MM_ANISOTROPIC));
    CHECK(SetWindowExtEx(src, 212, 212, NULL));
    CHECK(SetViewportOrgEx(src, 0, 8, NULL));
    CHECK(SetViewportExtEx(src, 8, -8, NULL));
    CHECK(StretchBlt(dst, 1, 1, 6, 6, src, 0, 212, 212, -212, SRCAND));
    CHECK(GetPixel(dst, 3, 3) == RGB(0,0,0));
    CHECK(SelectObject(src, color) == mask);
    CHECK(StretchBlt(dst, 1, 1, 6, 6, src, 0, 212, 212, -212, SRCPAINT));
    CHECK(GetPixel(dst, 3, 2) == RGB(255,0,0));
    CHECK(GetPixel(dst, 3, 5) == RGB(0,255,0));
    CHECK(GetPixel(dst, 7, 7) == RGB(0x22,0x33,0x44));
    CHECK(SetWindowExtEx(src, 8, 8, NULL));
    CHECK(SetViewportOrgEx(src, 0, 0, NULL));
    CHECK(SetViewportExtEx(src, 8, 8, NULL));
    CHECK(SetMapMode(dst, MM_ANISOTROPIC));
    CHECK(SetWindowExtEx(dst, 4, 4, NULL));
    CHECK(SetViewportExtEx(dst, 8, 8, NULL));
    CHECK(BitBlt(dst, 0, 0, 2, 2, src, 0, 4, SRCCOPY));
    CHECK(GetPixel(dst, 1, 1) == RGB(0,255,0));
    CHECK(SetMapMode(dst, MM_TEXT));
    CHECK(GetPixel(dst, 3, 3) == RGB(0,255,0));
    CHECK(GetPixel(dst, 4, 3) == RGB(255,0,0));
    SelectObject(src, old_src);
    SelectObject(dst, old_dst);
    DeleteObject(mask);
    DeleteObject(color);
    DeleteObject(target);
    DeleteDC(src);
    DeleteDC(dst);
    printf("%04lx:blit_map: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
