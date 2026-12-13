/* Exercise real GDI32 consumers of the PE shared table across slot reuse. */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("gdi_lifetime.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

struct entry {
    uint64_t object;
    DWORD owner;
    WORD unique;
    BYTE type, flags;
    uint64_t user;
};
_Static_assert(sizeof(struct entry) == 24, "x64 GDI_HANDLE_ENTRY");

int main(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BYTE *peb = (BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock;
    volatile struct entry *table = *(struct entry **)(peb + 0xf8);
    CHECK(dc && table);
    if (dc && table) {
        volatile struct entry *entry = &table[LOWORD(dc)];
        CHECK(entry->type == 1 && entry->unique == HIWORD(dc));
        CHECK(entry->object && entry->user);
        CHECK(DeleteDC(dc));
        CHECK(!entry->type);
        CHECK(!GetObjectType(dc));
        HRGN previous = NULL;
        for (int i = 0; i < 32; ++i) {
            HRGN region = CreateRectRgn(i,2,i+10,12);
            RECT rect;
            CHECK(region != NULL);
            if (!region) break;
            entry = &table[LOWORD(region)];
            CHECK(entry->type == 4 && entry->unique == HIWORD(region) && entry->object);
            CHECK(UnrealizeObject(region));
            CHECK(UnrealizeObject((HGDIOBJ)(UINT_PTR)LOWORD(region)));
            if (previous) {
                CHECK(previous != region);
                CHECK(!DeleteObject(previous));
                CHECK(!GetObjectType(previous));
                CHECK(!UnrealizeObject(previous));
            }
            CHECK(GetRgnBox(region,&rect) == SIMPLEREGION && rect.left == i && rect.right == i+10);
            CHECK(DeleteObject(region));
            CHECK(!entry->type);
            CHECK(!GetObjectType(region));
            CHECK(!UnrealizeObject(region));
            previous = region;
        }
        SetLastError(ERROR_SUCCESS);
        BOOL result = UnrealizeObject(NULL);
        CHECK(!result && GetLastError() == ERROR_SUCCESS);
    }
    printf("%04lx:gdi_lifetime: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(),checks,failures);
    return failures;
}
