/* Pattern conversion and tagged colors, checked in destination storage. */
#include <windows.h>
#include <stdio.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("brush_convert.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void paint(HDC dc, HBRUSH brush, int x, int width)
{
    HGDIOBJ old = SelectObject(dc,brush);
    CHECK(old && brush);
    CHECK(PatBlt(dc,x,0,width,1,PATCOPY));
    CHECK(GdiFlush());
    CHECK(SelectObject(dc,old) == brush);
    CHECK(DeleteObject(brush));
}

int main(void)
{
    struct { BITMAPINFOHEADER head; DWORD bits[2]; } tile = {
        {sizeof(BITMAPINFOHEADER),2,-1,1,16,BI_RGB}, {0x8000ffff,0}
    };
    struct { BITMAPINFOHEADER head; RGBQUAD colors[256]; } info = {
        {sizeof(BITMAPINFOHEADER),4,-1,1,8,BI_RGB,0,0,0,256}, {{0}}
    };
    HDC dc = CreateCompatibleDC(NULL);
    BYTE *bits = NULL;
    HBITMAP dst = CreateDIBSection(dc,(BITMAPINFO *)&tile,0,(void **)&bits,NULL,0);
    HGDIOBJ old = SelectObject(dc,dst);
    int i;
    const COLORREF colors[] = {RGB(0,255,0),PALETTERGB(0,255,0),PALETTERGB(0,1,255),PALETTERGB(255,0,0)};
    CHECK(dc && dst && bits && old);
    if (failures) return 1;
    paint(dc,CreateDIBPatternBrushPt(&tile,DIB_RGB_COLORS),0,2);
    printf("555 %08lx\n",*(DWORD*)bits);
    CHECK(*(DWORD*)bits == tile.bits[0]);
    SelectObject(dc,old);
    DeleteObject(dst);
    for (i = 0; i < 256; ++i)
        info.colors[i].rgbRed = info.colors[i].rgbGreen = info.colors[i].rgbBlue = i;
    dst = CreateDIBSection(dc,(BITMAPINFO *)&info,0,(void **)&bits,NULL,0);
    CHECK(dst && bits && SelectObject(dc,dst));
    if (!dst || !bits) return 1;
    tile.head.biBitCount = 32;
    tile.bits[0] = 0;
    tile.bits[1] = 0x00ffffff;
    paint(dc,CreateDIBPatternBrushPt(&tile,DIB_RGB_COLORS),0,4);
    printf("gray %08lx\n",*(DWORD*)bits);
    CHECK(*(DWORD*)bits == 0xfc04fc04);
    SelectObject(dc,old);
    DeleteObject(dst);
    info.head.biBitCount = 1;
    info.head.biClrUsed = 2;
    info.colors[0] = (RGBQUAD){255,1,0,0};
    info.colors[1] = (RGBQUAD){0,0,255,0};
    dst = CreateDIBSection(dc,(BITMAPINFO *)&info,0,(void **)&bits,NULL,0);
    CHECK(dst && bits && SelectObject(dc,dst));
    if (!dst || !bits) return 1;
    CHECK(SetBkColor(dc,RGB(0,255,0)) != CLR_INVALID);
    for (i = 0; i < 4; ++i) paint(dc,CreateSolidBrush(colors[i]),i,1);
    printf("mono %02x\n",bits[0]);
    CHECK((bits[0] & 0xf0) == 0x50);
    SelectObject(dc,old);
    DeleteObject(dst);
    DeleteDC(dc);
    printf("%04lx:brush_convert: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(),checks,failures);
    return failures;
}
