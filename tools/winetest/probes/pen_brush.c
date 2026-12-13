/* Compare strokes with fills made from the same brush at the same origin. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("pen_brush.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void compare(HDC dc, DWORD *pixels, LOGBRUSH *logical, HBITMAP source)
{
    HPEN pen = ExtCreatePen(PS_GEOMETRIC | PS_ENDCAP_FLAT | PS_JOIN_BEVEL, 6, logical, 0, NULL);
    HBRUSH brush = CreateBrushIndirect(logical);
    HGDIOBJ old_pen, old_brush;
    EXTLOGPEN record = {0};
    int pass, x, y;
    CHECK(pen && brush);
    if (source) CHECK(DeleteObject(source));
    if (!pen || !brush) return;
    CHECK(GetObjectW(pen, sizeof(record), &record) > 0);
    CHECK(record.elpBrushStyle == logical->lbStyle && record.elpHatch == logical->lbHatch);
    old_pen = SelectObject(dc, pen);
    old_brush = SelectObject(dc, brush);
    CHECK(old_pen && old_brush);
    for (pass = 0; pass < 2; ++pass)
    {
        int wrong = 0, painted = 0;
        for (x = 0; x < 32 * 32; ++x) pixels[x] = 0x00334455;
        CHECK(SetTextColor(dc, pass ? RGB(0,255,0) : RGB(255,0,0)) != CLR_INVALID);
        CHECK(SetBkColor(dc, pass ? RGB(0,0,255) : RGB(255,255,0)) != CLR_INVALID);
        CHECK(SetBkMode(dc, pass ? TRANSPARENT : OPAQUE));
        CHECK(SetBrushOrgEx(dc, pass ? -3 : 0, pass ? 1 : 0, NULL));
        CHECK(PatBlt(dc, 0, 16, 32, 16, PATCOPY));
        CHECK(MoveToEx(dc, 2, 8, NULL) && LineTo(dc, 30, 8));
        CHECK(GdiFlush());
        for (y = 5; y < 11; ++y)
            for (x = 2; x < 30; ++x)
            {
                DWORD actual = pixels[y * 32 + x];
                if (actual != pixels[(y + 16) * 32 + x]) ++wrong;
                if (actual != 0x00334455) ++painted;
            }
        printf("style %u pass %d painted %d mismatches %d\n", logical->lbStyle, pass, painted, wrong);
        CHECK(painted > 0 && wrong == 0);
        CHECK(pixels[8 * 32 + 30] == 0x00334455);
        /* Polyline reads the same client DC colours and brush origin as LineTo. */
        {
            POINT points[] = {{2,8},{30,8}};
            for (x = 0; x < 32 * 16; ++x) pixels[x] = 0x00334455;
            CHECK(Polyline(dc, points, 2));
            CHECK(GdiFlush());
            wrong = 0;
            for (y = 5; y < 11; ++y)
                for (x = 2; x < 30; ++x)
                    if (pixels[y * 32 + x] != pixels[(y + 16) * 32 + x]) ++wrong;
            CHECK(wrong == 0);
        }
    }
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    CHECK(DeleteObject(pen));
    CHECK(DeleteObject(brush));
}

static void check_dash(HDC dc, DWORD *pixels, LOGBRUSH *bitmap)
{
    HPEN pen = ExtCreatePen(PS_GEOMETRIC | PS_ENDCAP_FLAT | PS_DASH, 1, bitmap, 0, NULL);
    HGDIOBJ previous;
    int x;
    CHECK(pen != NULL);
    if (!pen) return;
    previous = SelectObject(dc, pen);
    CHECK(previous != NULL);
    CHECK(SetBkMode(dc, OPAQUE));
    CHECK(SetTextColor(dc, RGB(255,0,0)) != CLR_INVALID);
    CHECK(SetBkColor(dc, RGB(0,0,255)) != CLR_INVALID);
    for (x = 0; x < 16; ++x) pixels[x] = 0x00334455;
    CHECK(MoveToEx(dc, 0, 0, NULL) && LineTo(dc, 16, 0));
    CHECK(GdiFlush());
    for (x = 0; x < 16; ++x)
    {
        DWORD expected = (x % 4 == 3) ? 0x00334455 : (x % 2 ? 0x0000ff : 0xff0000);
        CHECK(pixels[x] == expected);
    }
    SelectObject(dc, previous);
    CHECK(DeleteObject(pen));
}

int main(void)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 32, -32, 1, 32, BI_RGB}};
    DWORD *pixels = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP image = CreateDIBSection(dc, &info, DIB_RGB_COLORS, (void **)&pixels, NULL, 0);
    HGDIOBJ old = SelectObject(dc, image);
    const BYTE bits[] = {0x55,0,0xaa,0};
    HBITMAP tile = CreateBitmap(8, 2, 1, 1, bits);
    LOGBRUSH bitmap = {BS_PATTERN, 0, (ULONG_PTR)tile};
    LOGBRUSH hatch = {BS_HATCHED, RGB(12,34,56), HS_DIAGCROSS};
    struct { BITMAPINFOHEADER header; DWORD cells[4]; } packed = {
        {sizeof(BITMAPINFOHEADER), 2, -2, 1, 32, BI_RGB},
        {0x112233, 0x44aa66, 0x772299, 0xaabbcc}
    };
    LOGBRUSH dib = {BS_DIBPATTERNPT, DIB_RGB_COLORS, (ULONG_PTR)&packed};
    CHECK(dc && image && old && pixels && tile);
    if (failures) return 1;
    check_dash(dc, pixels, &bitmap);
    compare(dc, pixels, &bitmap, tile);
    compare(dc, pixels, &hatch, NULL);
    compare(dc, pixels, &dib, NULL);
    SelectObject(dc, old);
    DeleteObject(image);
    DeleteDC(dc);
    printf("%04lx:pen_brush: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
