/* Exercise the same nested SaveDC stack on memory and recording DCs. */
#include <windows.h>
#include <stdio.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("dc_restore.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

static void exercise(HDC dc)
{
    POINT pt;
    CHECK(dc != NULL);
    if (!dc) return;
    CHECK(SetBkColor(dc, 0) != CLR_INVALID);
    CHECK(SetPolyFillMode(dc, ALTERNATE));
    CHECK(SetBkMode(dc, TRANSPARENT));
    CHECK(SetTextColor(dc, RGB(1,2,3)) != CLR_INVALID);
    CHECK(SetTextAlign(dc, TA_RIGHT) != GDI_ERROR);
    CHECK(SetStretchBltMode(dc, COLORONCOLOR));
    CHECK(SetTextCharacterExtra(dc, 2) != (int)0x80000000);
    CHECK(MoveToEx(dc, 4, 8, NULL));
    CHECK(SaveDC(dc) == 1);
    CHECK(SetBkColor(dc, RGB(7,8,9)) == 0);
    CHECK(SetPolyFillMode(dc, WINDING) == ALTERNATE);
    CHECK(SetBkMode(dc, OPAQUE) == TRANSPARENT);
    CHECK(SetTextColor(dc, 0) == RGB(1,2,3));
    CHECK(SetTextAlign(dc, TA_LEFT) == TA_RIGHT);
    CHECK(SetStretchBltMode(dc, BLACKONWHITE) == COLORONCOLOR);
    CHECK(SetTextCharacterExtra(dc, 5) == 2);
    CHECK(MoveToEx(dc, 12, 18, NULL));
    CHECK(SaveDC(dc) == 2);
    CHECK(SetBkColor(dc, 0) == RGB(7,8,9));
    CHECK(SetPolyFillMode(dc, ALTERNATE) == WINDING);
    CHECK(RestoreDC(dc, -1));
    CHECK(GetBkColor(dc) == RGB(7,8,9));
    CHECK(GetPolyFillMode(dc) == WINDING);
    CHECK(RestoreDC(dc, 1));
    CHECK(GetBkColor(dc) == 0);
    CHECK(GetPolyFillMode(dc) == ALTERNATE);
    CHECK(GetBkMode(dc) == TRANSPARENT);
    CHECK(GetTextColor(dc) == RGB(1,2,3));
    CHECK(GetTextAlign(dc) == TA_RIGHT);
    CHECK(GetStretchBltMode(dc) == COLORONCOLOR);
    CHECK(GetTextCharacterExtra(dc) == 2);
    CHECK(GetCurrentPositionEx(dc, &pt) && pt.x == 4 && pt.y == 8);
    CHECK(!RestoreDC(dc, -1));
}

static void recording_bounds(void)
{
    HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HENHMETAFILE file;
    ENHMETAHEADER header = {0};
    POINT pt;
    CHECK(dc != NULL);
    if (!dc) return;
    CHECK(MoveToEx(dc, 10, 20, NULL));
    CHECK(SaveDC(dc) == 1);
    CHECK(LineTo(dc, 55, 25));
    CHECK(GetCurrentPositionEx(dc, &pt) && pt.x == 55 && pt.y == 25);
    CHECK(RestoreDC(dc, -1));
    CHECK(GetCurrentPositionEx(dc, &pt) && pt.x == 10 && pt.y == 20);
    CHECK(Rectangle(dc, 7, 15, 13, 41));
    CHECK(SetPixel(dc, 3, 30, RGB(1,2,3)) == CLR_INVALID);
    CHECK(GetPixel(dc, 3, 30) == CLR_INVALID);
    file = CloseEnhMetaFile(dc);
    CHECK(file != NULL);
    CHECK(GetEnhMetaFileHeader(file, sizeof(header), &header) != 0);
    CHECK(header.rclBounds.left == 3);
    CHECK(header.rclBounds.top == 15);
    CHECK(header.rclBounds.right == 55);
    CHECK(header.rclBounds.bottom == 40);
    CHECK(DeleteEnhMetaFile(file));
}

int main(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    exercise(dc);
    CHECK(DeleteDC(dc));
    dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    exercise(dc);
    CHECK(DeleteEnhMetaFile(CloseEnhMetaFile(dc)));
    recording_bounds();
    printf("%04lx:dc_restore: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
