/* KI-2004. Inspect device pixels after restoring each DC's logical mapping. */
#include <windows.h>
#include <stdio.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("draw_map.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

int main(void)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 128, -96, 1, 32, BI_RGB}};
    DWORD *pixels;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP image = CreateDIBSection(dc, &info, DIB_RGB_COLORS, (void **)&pixels, NULL, 0);
    HBRUSH red = CreateSolidBrush(RGB(255,0,0));
    HPEN green = CreatePen(PS_SOLID, 0, RGB(0,255,0));
    HGDIOBJ old_bitmap, old_brush, old_pen;
    RECT opaque = {21, 1, 29, 6};
    POINT pos;
    int x, y, ink = 0;
    XFORM world = {2,0,0,2,4,6};

    CHECK(dc && image && red && green);
    if (failures) return 1;
    old_bitmap = SelectObject(dc, image);
    old_brush = SelectObject(dc, red);
    old_pen = SelectObject(dc, green);
    CHECK(old_bitmap && old_brush && old_pen);
    CHECK(PatBlt(dc, 0, 0, 128, 96, BLACKNESS));
    CHECK(SetMapMode(dc, MM_ANISOTROPIC));
    CHECK(SetWindowExtEx(dc, 1, 1, NULL));
    CHECK(SetViewportExtEx(dc, 2, 2, NULL));
    CHECK(PatBlt(dc, 1, 1, 4, 4, PATCOPY));
    CHECK(MoveToEx(dc, 7, 1, NULL));
    CHECK(LineTo(dc, 7, 7));
    CHECK(GetCurrentPositionEx(dc, &pos) && pos.x == 7 && pos.y == 7);
    CHECK(Rectangle(dc, 10, 1, 19, 7));
    CHECK(SetBkColor(dc, RGB(0,0,255)) != CLR_INVALID);
    CHECK(ExtTextOutW(dc, 0, 0, ETO_OPAQUE, &opaque, NULL, 0, NULL));
    CHECK(SetTextColor(dc, RGB(255,255,255)) != CLR_INVALID);
    CHECK(SetBkMode(dc, TRANSPARENT));
    CHECK(TextOutW(dc, 20, 15, L"Ab", 2));
    CHECK(SetMapMode(dc, MM_TEXT));
    CHECK(GetPixel(dc, 2, 2) == RGB(255,0,0));
    CHECK(GetPixel(dc, 9, 9) == RGB(255,0,0));
    CHECK(GetPixel(dc, 10, 9) == 0);
    CHECK(GetPixel(dc, 14, 13) == RGB(0,255,0));
    CHECK(GetPixel(dc, 14, 14) == 0);
    CHECK(GetPixel(dc, 20, 2) == RGB(0,255,0));
    CHECK(GetPixel(dc, 30, 8) == RGB(255,0,0));
    CHECK(GetPixel(dc, 57, 11) == RGB(0,0,255));
    CHECK(GetPixel(dc, 58, 11) == 0);
    for (y = 30; y < 80; ++y)
        for (x = 40; x < 112; ++x)
        {
            COLORREF color = GetPixel(dc, x, y);
            if (color != 0 && color != CLR_INVALID) ++ink;
        }
    CHECK(ink > 0);
    CHECK(SetLayout(dc, LAYOUT_RTL) != GDI_ERROR);
    CHECK(PatBlt(dc, 0, 0, 5, 5, PATCOPY));
    CHECK(Rectangle(dc, 7, 0, 20, 10));
    HRGN region = CreateRectRgn(10, 12, 13, 15);
    CHECK(region && PaintRgn(dc, region));
    DeleteObject(region);
    CHECK(SetLayout(dc, 0) != GDI_ERROR);
    CHECK(GetPixel(dc, 127, 0) == RGB(255,0,0));
    CHECK(GetPixel(dc, 122, 1) == 0);
    CHECK(GetPixel(dc, 108, 0) == RGB(0,255,0));
    CHECK(GetPixel(dc, 110, 3) == RGB(255,0,0));
    CHECK(GetPixel(dc, 114, 12) == RGB(255,0,0));
    CHECK(GetPixel(dc, 117, 12) == 0);
    CHECK(GetPixel(dc, 10, 12) == 0);
    CHECK(SetGraphicsMode(dc, GM_ADVANCED));
    CHECK(SetWorldTransform(dc, &world));
    CHECK(PatBlt(dc, 1, 36, 5, 3, PATCOPY));
    CHECK(ModifyWorldTransform(dc, NULL, MWT_IDENTITY));
    CHECK(GetPixel(dc, 6, 78) == RGB(255,0,0));
    CHECK(GetPixel(dc, 16, 78) == 0);
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    SelectObject(dc, old_bitmap);
    DeleteObject(green);
    DeleteObject(red);
    DeleteObject(image);
    DeleteDC(dc);
    printf("%04lx:draw_map: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
