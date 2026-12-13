/* Live caller memory, nonpacked rows, palette and DC lifetime via gdi32. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

struct create_desc {
    void *pixels;
    UINT format, width, height, pitch;
    HDC device;
    PALETTEENTRY *palette;
    HDC dc;
    HBITMAP bitmap;
};
struct destroy_desc { HDC dc; HBITMAP bitmap; };
typedef LONG (WINAPI *create_fn)(struct create_desc *);
typedef LONG (WINAPI *destroy_fn)(const struct destroy_desc *);
static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("memory_dc.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

int main(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    create_fn create = (create_fn)GetProcAddress(gdi,"D3DKMTCreateDCFromMemory");
    destroy_fn destroy = (destroy_fn)GetProcAddress(gdi,"D3DKMTDestroyDCFromMemory");
    HDC device = CreateCompatibleDC(NULL);
    BYTE *base = VirtualAlloc(NULL, 20480, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    PALETTEENTRY palette[256] = {{0}};
    CHECK(create && destroy && device && base);
    if (!create || !destroy || !device || !base) goto done;
    /* Touch pages out of order. Row zero straddles a page boundary. */
    base[8192] = 1;
    base[0] = 2;
    base[4096] = 3;
    BYTE *data = base + 4092;
    struct create_desc request = {data, 21, 3, 3, 4100, device, NULL, NULL, NULL};
    memset(data,0xaa,3 * request.pitch);
    CHECK(create(&request) == 0);
    if (request.dc) {
        struct destroy_desc release = {request.dc,request.bitmap};
        DIBSECTION section;
        CHECK(GetObjectA(request.bitmap,sizeof(section),&section) == sizeof(section));
        CHECK(section.dsBm.bmBits == data);
        CHECK(section.dsBm.bmWidthBytes == 12);
        CHECK(GetCurrentObject(request.dc,OBJ_BITMAP) == request.bitmap);
        for (UINT y = 0; y < 3; ++y) {
            BYTE *row = data + y * request.pitch;
            row[4] = 3; row[5] = 2; row[6] = 1;
            CHECK(GetPixel(request.dc,1,y) == RGB(1,2,3));
            CHECK(SetPixel(request.dc,2,y,RGB(4,5,6)) == RGB(4,5,6));
            CHECK(row[8] == 6 && row[9] == 5 && row[10] == 4);
            CHECK(row[12] == 0xaa && row[request.pitch-1] == 0xaa);
        }
        CHECK(destroy(&release) == 0);
        CHECK(destroy(&release) != 0);
        CHECK(data[8] == 6 && data[4108] == 6 && data[8208] == 6);
    }
    palette[7] = (PALETTEENTRY){0x22,0x33,0x44,0};
    data[0] = 7;
    request = (struct create_desc){data,41,3,2,8,device,palette,NULL,NULL};
    CHECK(create(&request) == 0);
    if (request.dc) {
        struct destroy_desc release = {request.dc,request.bitmap};
        CHECK(GetPixel(request.dc,0,0) == RGB(0x22,0x33,0x44));
        CHECK(destroy(&release) == 0);
    }
done:
    if (base) CHECK(VirtualFree(base,0,MEM_RELEASE));
    if (device) CHECK(DeleteDC(device));
    printf("%04lx:memory_dc: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(),checks,failures);
    return failures;
}
