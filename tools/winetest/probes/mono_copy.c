/* Verify monochrome transfer keys and raw palette indices through public GDI. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("mono_copy.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)
#define INDEX(i) (0x10ff0000u | (i))

static void check_mask(HBITMAP bitmap, BYTE expected)
{
    BYTE pair[2] = {0};
    CHECK(GdiFlush());
    CHECK(GetBitmapBits(bitmap, sizeof(pair), pair) == sizeof(pair));
    printf("mask %02x expected %02x\n", pair[0], expected);
    CHECK(pair[0] == expected);
}

int main(void)
{
    HDC maskdc = CreateCompatibleDC(NULL), color = CreateCompatibleDC(NULL);
    struct { BITMAPINFOHEADER header; RGBQUAD table[16]; } palette = {
        {sizeof(BITMAPINFOHEADER),8,-1,1,4,BI_RGB,0,0,0,16}, {{0}}
    };
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER),8,1,1,32,BI_RGB}};
    const DWORD data[] = {0x00ffffff,0xffffffff,0x00fefefe,0,0x00ffffff,0,0xf0f0f0,0xff000000};
    DWORD *pixels = NULL;
    BYTE *indices = NULL;
    HBITMAP mask = CreateBitmap(8,1,1,1,NULL);
    HBITMAP rgb = CreateDIBSection(color,&info,0,(void **)&pixels,NULL,0);
    HBITMAP pal = CreateDIBSection(color,(BITMAPINFO *)&palette,0,(void **)&indices,NULL,0);
    HGDIOBJ previous = SelectObject(maskdc,mask), old = SelectObject(color,rgb);
    CHECK(maskdc && color && mask && rgb && pal && previous && old && pixels && indices);
    if (failures) return 1;
    memcpy(pixels,data,sizeof(data));
    CHECK(SetBkColor(maskdc,0) != CLR_INVALID);
    CHECK(SetBkColor(color,0) != CLR_INVALID);
    CHECK(BitBlt(maskdc,0,0,8,1,color,0,0,SRCCOPY));
    check_mask(mask,0x14);
    CHECK(StretchDIBits(maskdc,0,0,8,1,0,0,8,1,data,&info,0,SRCCOPY) == 1);
    check_mask(mask,0x88);
    CHECK(SetStretchBltMode(maskdc,COLORONCOLOR));
    CHECK(StretchDIBits(maskdc,0,0,8,1,1,0,4,1,data,&info,0,SRCCOPY) == 1);
    check_mask(mask,0x03);
    CHECK(SelectObject(color,pal) == rgb);
    CHECK(SetTextColor(color,INDEX(3)) != CLR_INVALID);
    CHECK(SetBkColor(color,INDEX(7)) != CLR_INVALID);
    CHECK(BitBlt(color,0,0,8,1,maskdc,0,0,SRCCOPY));
    CHECK(GdiFlush());
    printf("indices %02x %02x %02x %02x\n",indices[0],indices[1],indices[2],indices[3]);
    CHECK(indices[0] == 0x33 && indices[1] == 0x33 && indices[2] == 0x33 && indices[3] == 0x77);
    CHECK(SetBkColor(color,INDEX(3)) != CLR_INVALID);
    CHECK(BitBlt(maskdc,0,0,8,1,color,0,0,SRCCOPY));
    check_mask(mask,0xfc);
    SelectObject(color,old);
    SelectObject(maskdc,previous);
    DeleteObject(mask);
    DeleteObject(pal);
    DeleteObject(rgb);
    DeleteDC(maskdc);
    DeleteDC(color);
    printf("%04lx:mono_copy: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(),checks,failures);
    return failures;
}
