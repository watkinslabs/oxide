/* Raw and mirrored clip queries, memory DC selection and transformed RGNDATA. */
#include <windows.h>
#include <stdio.h>

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("clip_map.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

int main(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bitmap = CreateBitmap(100, 50, 1, 1, NULL);
    HRGN region = CreateRectRgn(10, 10, 20, 20);
    HGDIOBJ stock;
    RECT box;
    XFORM skew = {1, 0, 1, 1, 0, 0};
    struct { RGNDATAHEADER header; RECT rect; } data = {
        {sizeof(RGNDATAHEADER), RDH_RECTANGLES, 1, sizeof(RECT), {0,0,4,4}}, {0,0,4,4}};
    HRGN mapped;

    CHECK(dc && bitmap && region);
    if (failures) return 1;
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.right == 1 && box.bottom == 1);
    stock = SelectObject(dc, bitmap);
    CHECK(stock != NULL);
    CHECK(SetLayout(dc, LAYOUT_RTL) != GDI_ERROR);
    CHECK(SelectClipRgn(dc, region) == SIMPLEREGION);
    CHECK(GetRandomRgn(dc, region, 1) == 1);
    CHECK(GetRgnBox(region, &box) == SIMPLEREGION && box.left == 80 && box.right == 90);
    CHECK(GetClipRgn(dc, region) == 1);
    CHECK(GetRgnBox(region, &box) == SIMPLEREGION && box.left == 10 && box.right == 20);
    CHECK(OffsetClipRgn(dc, 5, 5) == SIMPLEREGION);
    CHECK(SetLayout(dc, 0) != GDI_ERROR);
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.left == 75 && box.right == 85 && box.top == 15);
    CHECK(SelectClipRgn(dc, NULL) == SIMPLEREGION);
    CHECK(SelectObject(dc, stock) == bitmap);
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.right == 1 && box.bottom == 1);
    mapped = ExtCreateRegion(&skew, sizeof(data), (RGNDATA *)&data);
    CHECK(mapped != NULL);
    CHECK(PtInRegion(mapped, 5, 3));
    CHECK(!PtInRegion(mapped, 0, 3));
    DeleteObject(mapped);
    DeleteObject(region);
    DeleteObject(bitmap);
    DeleteDC(dc);
    printf("%04lx:clip_map: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
