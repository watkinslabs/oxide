/* Inspect the stored pixels, including the alpha byte and palette indices. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("gradient_draw.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void gradients(HDC dc, DWORD *bits)
{
    TRIVERTEX ramp[] = {{0, 0, 0xff, 0xffff, 0, 0x2000}, {2, 2, 0x1ff, 0, 0xff00, 0x8000}};
    GRADIENT_RECT reversed = {1, 0};
    TRIVERTEX split[] = {
        {0,0,256,0,0,0}, {3,0,256,0,0,0}, {0,3,256,0,0,0},
        {3,0,512,0,0,0}, {0,3,512,0,0,0}, {3,3,512,0,0,0}
    };
    GRADIENT_TRIANGLE triangles[] = {{5,4,3},{2,1,0}};
    int x, y;
    memset(bits, 0, 32 * 32 * sizeof(*bits));
    CHECK(IntersectClipRect(dc, 1, 0, 2, 2) == SIMPLEREGION);
    CHECK(GdiGradientFill(dc, ramp, 2, &reversed, 1, GRADIENT_FILL_RECT_H));
    CHECK(GdiFlush());
    CHECK(!bits[0] && !bits[32]);
    CHECK(bits[1] == 0x50017f7f && bits[33] == 0x50017f7f);
    CHECK(SelectClipRgn(dc, NULL) != ERROR);
    CHECK(GdiGradientFill(dc, ramp, 2, &reversed, 1, GRADIENT_FILL_RECT_V));
    CHECK(GdiFlush());
    CHECK(bits[0] == 0x2000ff00 && bits[32] == 0x50017f7f);
    CHECK(GdiGradientFill(dc, split, 6, triangles, 2, GRADIENT_FILL_TRIANGLE));
    CHECK(GdiFlush());
    for (y = 0; y < 3; ++y)
        for (x = 0; x < 3; ++x)
            CHECK(bits[y * 32 + x] == (x + y < 3 ? 0x10000 : 0x20000));
}

static void palette(HDC src, DWORD *pixels)
{
    struct { BITMAPINFOHEADER header; RGBQUAD table[256]; } info = {
        {sizeof(BITMAPINFOHEADER), 32, -32, 1, 8, BI_RGB, 0, 0, 0, 4},
        {{0,0,0,0},{4,4,4,0},{7,7,7,0},{12,12,12,0}}
    };
    BLENDFUNCTION blend = {AC_SRC_OVER, 0, 128, 0};
    RGBQUAD swap[] = {{12,12,12,0},{7,7,7,0},{4,4,4,0}};
    HDC dst = CreateCompatibleDC(NULL);
    BYTE *bits = NULL;
    HBITMAP bitmap = CreateDIBSection(dst, (BITMAPINFO *)&info, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ old = SelectObject(dst, bitmap);
    int i, wrong = 0;
    CHECK(dst && bitmap && old && bits);
    if (!bits || !old) goto done;
    for (i = 0; i < 1024; ++i) pixels[i] = (i & 1) ? 0x080808 : 0x070707;
    CHECK(BitBlt(dst, 0, 0, 32, 32, src, 0, 0, SRCCOPY));
    CHECK(GdiFlush());
    for (i = 0; i < 1024; ++i) wrong += bits[i] != ((i & 1) ? 3 : 1);
    printf("bulk indices %u %u mismatches %d\n", bits[0], bits[1], wrong);
    CHECK(!wrong);
    CHECK(SetPixel(dst, 0, 0, RGB(7,7,7)) == RGB(7,7,7));
    CHECK(GdiFlush() && bits[0] == 2);
    memset(bits, 0, 1024);
    pixels[0] = 0x0e0e0e;
    pixels[1] = 0x101010;
    CHECK(GdiAlphaBlend(dst, 0, 0, 2, 1, src, 0, 0, 2, 1, blend));
    CHECK(GdiFlush() && bits[0] == 1 && bits[1] == 3);
    CHECK(SetDIBColorTable(dst, 1, 3, swap) == 3);
    CHECK(BitBlt(dst, 0, 0, 32, 32, src, 0, 0, SRCCOPY));
    CHECK(GdiFlush() && bits[2] == 3 && bits[3] == 1);
    SelectObject(dst, old);
done:
    DeleteObject(bitmap);
    DeleteDC(dst);
}

int main(void)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 32, -32, 1, 32, BI_RGB}};
    HDC dc = CreateCompatibleDC(NULL);
    DWORD *pixels = NULL;
    HBITMAP bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, (void **)&pixels, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bitmap);
    CHECK(dc && bitmap && old && pixels);
    if (old && pixels)
    {
        gradients(dc, pixels);
        palette(dc, pixels);
        SelectObject(dc, old);
    }
    DeleteObject(bitmap);
    DeleteDC(dc);
    printf("%04lx:gradient_draw: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
