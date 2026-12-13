/* Compare glyph positioning and coverage with the selected font's own outline. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("text_coverage.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void draw(HDC dc, BYTE quality, int mode, int overlap)
{
    MAT2 identity = {0};
    GLYPHMETRICS gm;
    BYTE coverage[8192];
    DWORD size, pitch;
    int x, y, ink = 0, intermediate = 0, wrong = 0;
    HFONT font = CreateFontW(32, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                            quality, DEFAULT_PITCH, L"Tahoma");
    HFONT old = SelectObject(dc, font);
    CHECK(font && old);
    identity.eM11.value = identity.eM22.value = 1;
    CHECK(PatBlt(dc, 0, 0, 96, 64, BLACKNESS));
    CHECK(SetTextAlign(dc, TA_BASELINE) != GDI_ERROR);
    CHECK(SetTextColor(dc, RGB(255,255,255)) != CLR_INVALID);
    CHECK(SetBkColor(dc, 0) != CLR_INVALID);
    CHECK(SetBkMode(dc, mode));
    if (overlap)
    {
        const INT advances[] = {0, 0};
        CHECK(ExtTextOutW(dc, 12, 44, ETO_IGNORELANGUAGE, NULL, L"RR", 2, advances));
    }
    else CHECK(TextOutW(dc, 12, 44, L"R", 1));
    size = GetGlyphOutlineW(dc, L'R', GGO_BITMAP, &gm, sizeof(coverage), coverage, &identity);
    CHECK(size && size != GDI_ERROR);
    if (!size || size == GDI_ERROR) goto done;
    pitch = ((gm.gmBlackBoxX + 31) / 32) * 4;
    CHECK(pitch && gm.gmBlackBoxY <= size / pitch);
    if (!pitch || gm.gmBlackBoxY > size / pitch) goto done;
    for (y = 0; y < 64; ++y)
        for (x = 0; x < 96; ++x)
        {
            int col = x - 12 - gm.gmptGlyphOrigin.x;
            int row = y - 44 + gm.gmptGlyphOrigin.y;
            COLORREF pixel = GetPixel(dc, x, y);
            int bit = (DWORD)col < gm.gmBlackBoxX && (DWORD)row < gm.gmBlackBoxY &&
                      (coverage[row * pitch + col / 8] & (0x80 >> (col % 8)));
            if (pixel == CLR_INVALID) { ++wrong; continue; }
            if (pixel) ++ink;
            if (pixel && pixel != RGB(255,255,255)) ++intermediate;
            if (quality == NONANTIALIASED_QUALITY && !!pixel != bit) ++wrong;
        }
    printf("quality %u mode %d overlap %d ink %d intermediate %d wrong %d\n", quality, mode, overlap, ink, intermediate, wrong);
    CHECK(ink > 0);
    CHECK(wrong == 0);
    CHECK(quality == NONANTIALIASED_QUALITY ? intermediate == 0 : intermediate > 0);
done:
    SelectObject(dc, old);
    DeleteObject(font);
}

/* Check an ANSI run with a space, repeated letters and unequal advances.
 * Read mapped DIB storage directly, including the untouched background. */
static void check_run(HDC dc, DWORD *pixels)
{
    static const char label[] = "Tall i";
    BYTE bits[10000], expected[64][96] = {{0}};
    MAT2 identity = {0};
    GLYPHMETRICS gm;
    SIZE extent = {0}, wide = {0};
    int i, x, y, pen = 4, wrong = 0, ink = 0;
    HFONT font = CreateFontA(24, 0, 0, 0, 0, FALSE, FALSE, FALSE, ANSI_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, NONANTIALIASED_QUALITY, DEFAULT_PITCH, "Tahoma");
    HFONT old = SelectObject(dc, font);
    identity.eM11.value = identity.eM22.value = 1;
    CHECK(font && old);
    CHECK(SetBkMode(dc, TRANSPARENT));
    CHECK(SetTextColor(dc, RGB(255,0,0)) != CLR_INVALID);
    CHECK(SetTextAlign(dc, TA_BASELINE) != GDI_ERROR);
    memset(pixels, 0, 96 * 64 * sizeof(*pixels));
    CHECK(ExtTextOutA(dc, pen, 40, 0, NULL, label, sizeof(label) - 1, NULL));
    CHECK(GdiFlush());
    CHECK(GetTextExtentPoint32A(dc, label, sizeof(label) - 1, &extent));
    for (i = 0; label[i]; ++i)
    {
        DWORD size, pitch;
        memset(&gm, 0, sizeof(gm));
        size = GetGlyphOutlineA(dc, label[i], GGO_BITMAP, &gm, 0, NULL, &identity);
        printf("glyph %c pen %d size %lu advance %d origin %ld %ld box %u %u\n",
               label[i], pen, size, gm.gmCellIncX, gm.gmptGlyphOrigin.x, gm.gmptGlyphOrigin.y,
               gm.gmBlackBoxX, gm.gmBlackBoxY);
        CHECK(size != GDI_ERROR && size <= sizeof(bits));
        if (size > sizeof(bits)) break;
        if (size)
        {
            DWORD copied = GetGlyphOutlineA(dc, label[i], GGO_BITMAP, &gm, sizeof(bits), bits, &identity);
            pitch = ((gm.gmBlackBoxX + 31) / 32) * 4;
            CHECK(copied == size && pitch && gm.gmBlackBoxY <= size / pitch);
            if (copied != size || !pitch || gm.gmBlackBoxY > size / pitch) break;
            for (y = 0; y < (int)gm.gmBlackBoxY; ++y)
                for (x = 0; x < (int)gm.gmBlackBoxX; ++x)
                {
                    int dx = pen + gm.gmptGlyphOrigin.x + x, dy = 40 - gm.gmptGlyphOrigin.y + y;
                    if ((unsigned)dx < 96 && (unsigned)dy < 64 && (bits[y * pitch + x / 8] & (128 >> (x % 8))))
                        expected[dy][dx] = 1;
                }
        }
        pen += gm.gmCellIncX;
    }
    /* A run can round differently from the sum of isolated advances. */
    CHECK(GetTextExtentPoint32W(dc, L"Tall i", sizeof(label) - 1, &wide) &&
          wide.cx == extent.cx && wide.cy == extent.cy);
    for (y = 0; y < 64; ++y)
        for (x = 0; x < 96; ++x)
        {
            DWORD pixel = pixels[96 * y + x];
            if (pixel) ++ink;
            if (pixel != (expected[y][x] ? 0xff0000 : 0))
            {
                if (wrong < 5) printf("mismatch %d,%d pixel %08lx expected ink %d\n", x, y, pixel, expected[y][x]);
                ++wrong;
            }
        }
    printf("run width %ld pen %d ink %d wrong %d\n", extent.cx, pen, ink, wrong);
    CHECK(ink > 0 && !wrong);
    SelectObject(dc, old);
    DeleteObject(font);
}

int main(void)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 96, -64, 1, 32, BI_RGB}};
    void *pixels;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP image = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, NULL, 0);
    HGDIOBJ old = SelectObject(dc, image);
    CHECK(dc && image && old);
    if (failures) return 1;
    draw(dc, NONANTIALIASED_QUALITY, TRANSPARENT, 0);
    draw(dc, NONANTIALIASED_QUALITY, OPAQUE, 0);
    draw(dc, ANTIALIASED_QUALITY, TRANSPARENT, 0);
    draw(dc, ANTIALIASED_QUALITY, OPAQUE, 0);
    draw(dc, NONANTIALIASED_QUALITY, TRANSPARENT, 1);
    draw(dc, NONANTIALIASED_QUALITY, OPAQUE, 1);
    check_run(dc, pixels);
    SelectObject(dc, old);
    DeleteObject(image);
    DeleteDC(dc);
    printf("%04lx:text_coverage: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
