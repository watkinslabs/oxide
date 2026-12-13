/* Check the DIB snapshots used by metafile brush serialization. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("brush_info.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)
typedef BOOL (WINAPI *query_fn)(HDC,HBRUSH,BITMAPINFO *,void *,ULONG *,UINT *,BOOL *,UINT);

static void exercise(query_fn query)
{
    struct { BITMAPINFOHEADER h; DWORD colors[256]; } info;
    struct { BITMAPINFOHEADER h; DWORD colors[2], rows[2]; } rgb = {
        {40, 8, -2, 1, 1, BI_RGB, 8, 100, 200, 2, 1}, {0x112233, 0x445566}, {0x81, 0x42}};
    struct { BITMAPINFOHEADER h; WORD indices[2]; DWORD rows[2]; } pal = {
        {40, 8, 2, 1, 1, BI_RGB, 8}, {7, 5}, {0x42, 0x81}};
    WORD mono[] = {0x81, 0x42};
    HBITMAP bitmap = CreateBitmap(8, 2, 1, 1, mono);
    HBRUSH brushes[] = {CreatePatternBrush(bitmap), CreateDIBPatternBrushPt(&rgb, DIB_RGB_COLORS),
                        CreateDIBPatternBrushPt(&pal, DIB_PAL_COLORS)};
    unsigned i;
    CHECK(DeleteObject(bitmap));
    memset(&rgb, 0, sizeof(rgb));
    memset(&pal, 0, sizeof(pal));
    CHECK(!query(NULL, GetStockObject(BLACK_BRUSH), NULL, NULL, NULL, NULL, NULL, 0));
    for (i = 0; i < 3; ++i) {
        ULONG size = 0;
        UINT usage = ~0u;
        DWORD bits[3] = {0,0,0xdeadbeef};
        HBRUSH brush = brushes[i];
        memset(&info, 0xcc, sizeof(info));
        CHECK(brush != NULL);
        CHECK(!query(NULL, brush, NULL, NULL, NULL, NULL, NULL, 1));
        CHECK(query(NULL, brush, NULL, NULL, &size, &usage, NULL, 0));
        CHECK(size == 8);
        CHECK(usage == (i == 2 ? DIB_PAL_COLORS : DIB_RGB_COLORS));
        CHECK(query(NULL, brush, (BITMAPINFO *)&info, NULL, NULL, NULL, NULL, 0));
        CHECK(info.h.biSize == 40 && info.h.biWidth == 8 && info.h.biHeight == 2);
        CHECK(info.h.biPlanes == 1 && info.h.biBitCount == 1 && info.h.biCompression == BI_RGB);
        CHECK(info.h.biSizeImage == size);
        CHECK(query(NULL, brush, NULL, bits, NULL, NULL, NULL, 0));
        CHECK(info.h.biClrUsed == 2);
        CHECK(info.h.biClrImportant == (i == 1 ? 1 : 0));
        CHECK(info.h.biXPelsPerMeter == (i == 1 ? 100 : 0));
        CHECK(info.h.biYPelsPerMeter == (i == 1 ? 200 : 0));
        CHECK(info.colors[0] == (i == 0 ? 0 : i == 1 ? 0x112233 : 0x50007));
        CHECK(info.colors[1] == (i == 0 ? 0xffffff : i == 1 ? 0x445566 : 0xcccccccc));
        CHECK(info.colors[2] == 0xcccccccc);
        CHECK((bits[0] & 255) == 0x42 && (bits[1] & 255) == 0x81);
        CHECK(bits[2] == 0xdeadbeef);
        CHECK(DeleteObject(brush));
        CHECK(!query(NULL, brush, NULL, NULL, &size, NULL, NULL, 0));
    }
}

int main(void)
{
    query_fn query = (query_fn)GetProcAddress(LoadLibraryA("win32u.dll"), "NtGdiIcmBrushInfo");
    CHECK(query != NULL);
    if (query) exercise(query);
    printf("%04lx:brush_info: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
