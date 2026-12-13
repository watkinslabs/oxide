/* Check header boundaries and sparse RLE writes through public Windows APIs. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("dib_transfer.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void query(HDC dc)
{
    struct { BITMAPINFOHEADER head; RGBQUAD table[2]; } info = {
        {40, 8, 2, 1, 1, BI_RGB}, {{0,0,255,0},{255,0,0,0}}
    };
    struct { BITMAPCOREHEADER head; RGBTRIPLE table[2]; BYTE guard[32]; } core;
    BITMAPINFO request = {{40,2,2,1,0,BI_RGB}};
    BYTE *pixels = NULL, bits[8] = {0};
    HBITMAP bitmap = CreateDIBSection(dc,(BITMAPINFO *)&info,0,(void **)&pixels,NULL,0);
    CHECK(bitmap && pixels);
    if (!bitmap) return;
    memset(&core,0xa5,sizeof(core));
    memset(&core.head,0,sizeof(core.head));
    core.head.bcSize = sizeof(core.head);
    int ret = GetDIBits(dc,bitmap,0,2,NULL,(BITMAPINFO *)&core,0);
    printf("core ret %d size %lu\n",ret,core.head.bcSize);
    CHECK(ret == 2 && core.head.bcSize == sizeof(core.head));
    CHECK(core.head.bcWidth == 8 && core.head.bcHeight == 2);
    CHECK(core.head.bcPlanes == 1 && core.head.bcBitCount == 1);
    CHECK(core.table[0].rgbtBlue == 0xa5 && core.guard[0] == 0xa5);
    if (core.head.bcSize == sizeof(core.head) && core.head.bcBitCount == 1)
    {
        CHECK(GetDIBits(dc,bitmap,0,2,bits,(BITMAPINFO *)&core,0) == 2);
        CHECK(core.table[0].rgbtRed == 255 && core.table[1].rgbtBlue == 255);
        CHECK(core.guard[0] == 0xa5);
    }
    for (DWORD type = BI_JPEG; type <= BI_PNG; ++type)
    {
        request.bmiHeader.biBitCount = 0;
        request.bmiHeader.biCompression = type;
        CHECK(!GetDIBits(dc,bitmap,0,0,bits,&request,0));
        CHECK(GetDIBits(dc,bitmap,0,0,NULL,&request,0) == 2);
        CHECK(request.bmiHeader.biClrUsed == 0);
    }
    DeleteObject(bitmap);
}

static void transfer(HDC dc, WORD depth)
{
    const BYTE stream[] = {2,1,0,0, 0,2,1,0, 2,2,0,1};
    BYTE data[sizeof(stream)];
    struct { BITMAPINFOHEADER head; RGBQUAD table[256]; } src = {
        {40,4,2,1,depth,depth == 4 ? BI_RLE4 : BI_RLE8,sizeof(stream)},
        {{0},{0,0,255,0},{255,0,0,0}}
    };
    BITMAPINFO info = {{40,4,-2,1,32,BI_RGB}};
    DWORD *p = NULL;
    HBITMAP dst = CreateDIBSection(dc,&info,0,(void **)&p,NULL,0);
    HGDIOBJ old = SelectObject(dc,dst);
    CHECK(dst && old && p);
    if (!dst || !p) return;
    memcpy(data,stream,sizeof(data));
    if (depth == 4) { data[1] = 0x11; data[9] = 0x22; }
    for (int i=0; i<2; ++i)
    {
        for (int j=0; j<8; ++j) p[j] = 0x334455;
        int ret = i ? SetDIBitsToDevice(dc,0,0,4,2,0,0,1,1,data,(BITMAPINFO *)&src,0)
                    : SetDIBits(dc,dst,1,1,data,(BITMAPINFO *)&src,0);
        CHECK(GdiFlush());
        printf("depth %u device %d rows %d",depth,i,ret);
        for (int j=0; j<8; ++j) printf(" %08lx",p[j]);
        puts("");
        CHECK(ret == 2);
        CHECK(p[0] == 0x334455 && p[1] == 0xff && p[2] == 0xff && p[3] == 0x334455);
        CHECK(p[4] == 0xff0000 && p[5] == 0xff0000 && p[6] == 0x334455 && p[7] == 0x334455);
    }
    CHECK(!SetDIBits(dc,dst,0,0,data,(BITMAPINFO *)&src,0));
    CHECK(!SetDIBitsToDevice(dc,0,0,4,2,0,0,0,0,data,(BITMAPINFO *)&src,0));
    SelectObject(dc,old);
    DeleteObject(dst);
}

int main(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL);
    query(dc);
    transfer(dc,4);
    transfer(dc,8);
    DeleteDC(dc);
    printf("%04lx:dib_transfer: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(),checks,failures);
    return failures;
}
