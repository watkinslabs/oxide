/* KI-2169. Query logical colors and check pixels before and after a palette edit. */
#include <windows.h>
#include <stdio.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("palette_draw.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

int main(void)
{
    struct { WORD version, count; PALETTEENTRY entries[2]; } data =
        {0x300, 2, {{0,0,0,0}, {210,42,70,0}}};
    PALETTEENTRY next = {13,61,231,0};
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 12, -4, 1, 32, BI_RGB}};
    void *pixels;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP image = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, NULL, 0);
    HPALETTE palette = CreatePalette((LOGPALETTE *)&data);
    HBRUSH brush = CreateSolidBrush(PALETTEINDEX(1));
    HPEN pen = CreatePen(PS_SOLID, 1, PALETTEINDEX(1));
    HGDIOBJ old_image, old_brush, old_pen;
    HPALETTE old_palette;
    LOGBRUSH lb;
    LOGPEN lp;

    CHECK(dc && image && palette && brush && pen);
    if (failures) return 1;
    old_image = SelectObject(dc, image);
    old_palette = SelectPalette(dc, palette, FALSE);
    old_brush = SelectObject(dc, brush);
    old_pen = SelectObject(dc, pen);
    CHECK(old_image && old_palette && old_brush && old_pen);
    CHECK(GetObjectW(brush, sizeof(lb), &lb) == sizeof(lb) && lb.lbColor == PALETTEINDEX(1));
    CHECK(GetObjectW(pen, sizeof(lp), &lp) == sizeof(lp) && lp.lopnColor == PALETTEINDEX(1));
    CHECK(PatBlt(dc, 0, 0, 4, 1, PATCOPY));
    CHECK(MoveToEx(dc, 0, 1, NULL) && LineTo(dc, 4, 1));
    CHECK(SetPaletteEntries(palette, 1, 1, &next) == 1);
    CHECK(PatBlt(dc, 4, 0, 4, 1, PATCOPY));
    CHECK(LineTo(dc, 8, 1));
    CHECK(GetPixel(dc, 0, 0) == RGB(210,42,70));
    CHECK(GetPixel(dc, 0, 1) == RGB(210,42,70));
    CHECK(GetPixel(dc, 4, 0) == RGB(13,61,231));
    CHECK(GetPixel(dc, 4, 1) == RGB(13,61,231));
    CHECK(SelectObject(dc, GetStockObject(DC_BRUSH)) == brush);
    CHECK(SelectObject(dc, GetStockObject(DC_PEN)) == pen);
    CHECK(SetDCBrushColor(dc, PALETTEINDEX(1)) != CLR_INVALID);
    CHECK(SetDCPenColor(dc, PALETTEINDEX(1)) != CLR_INVALID);
    CHECK(PatBlt(dc, 8, 0, 4, 1, PATCOPY));
    CHECK(LineTo(dc, 12, 1));
    CHECK(GetPixel(dc, 8, 0) == RGB(13,61,231));
    CHECK(GetPixel(dc, 8, 1) == RGB(13,61,231));
    CHECK(SetDCBrushColor(dc, RGB(1,2,3)) == PALETTEINDEX(1));
    CHECK(SetDCPenColor(dc, RGB(3,2,1)) == PALETTEINDEX(1));
    CHECK(SetPixel(dc, 1, 2, RGB(17,34,51)) == RGB(17,34,51));
    CHECK(SetROP2(dc, R2_XORPEN) == R2_COPYPEN);
    CHECK(SetPixel(dc, 1, 2, RGB(255,255,255)) == RGB(255,255,255));
    CHECK(GetPixel(dc, 1, 2) == RGB(238,221,204));
    CHECK(SetROP2(dc, R2_COPYPEN) == R2_XORPEN);
    HBRUSH hatch = CreateHatchBrush(HS_HORIZONTAL, PALETTEINDEX(1));
    CHECK(hatch && SelectObject(dc, hatch) == GetStockObject(DC_BRUSH));
    CHECK(GetObjectW(hatch, sizeof(lb), &lb) == sizeof(lb) && lb.lbColor == PALETTEINDEX(1));
    CHECK(PatBlt(dc, 0, 3, 4, 1, PATCOPY));
    CHECK(GetPixel(dc, 0, 3) == RGB(13,61,231));
    CHECK(SetPaletteEntries(palette, 1, 1, &data.entries[1]) == 1);
    CHECK(PatBlt(dc, 4, 3, 4, 1, PATCOPY));
    CHECK(GetPixel(dc, 4, 3) == RGB(210,42,70));
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    SelectPalette(dc, old_palette, FALSE);
    SelectObject(dc, old_image);
    DeleteObject(hatch);
    DeleteObject(pen);
    DeleteObject(brush);
    DeleteObject(palette);
    DeleteObject(image);
    DeleteDC(dc);
    printf("%04lx:palette_draw: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
