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
    /* PlayEnhMetaFileRecord passes a transform and a zero byte count.
       Compare coverage, including the hole between two disjoint bands. */
    {
        struct { RGNDATAHEADER header; RECT rects[2]; } pair = {
            {sizeof(RGNDATAHEADER), RDH_RECTANGLES, 2, 2 * sizeof(RECT), {1,2,12,10}},
            {{1,2,4,6}, {8,7,12,10}}};
        XFORM mirror = {-2, 0, 0, 3, 30, -2};
        HRGN implicit = ExtCreateRegion(&mirror, 0, (RGNDATA *)&pair);
        HRGN explicit_size = ExtCreateRegion(&mirror, sizeof(pair), (RGNDATA *)&pair);
        HRGN implicit_skew = ExtCreateRegion(&skew, 0, (RGNDATA *)&data);
        CHECK(implicit && explicit_size && implicit_skew);
        CHECK(EqualRgn(implicit, explicit_size));
        CHECK(EqualRgn(mapped, implicit_skew));
        CHECK(GetRgnBox(implicit, &box) == COMPLEXREGION);
        CHECK(box.left == 6 && box.top == 4 && box.right == 28 && box.bottom == 28);
        CHECK(PtInRegion(implicit, 23, 5));
        CHECK(PtInRegion(implicit, 7, 20));
        CHECK(!PtInRegion(implicit, 16, 12));
        CHECK(DeleteObject(implicit));
        CHECK(DeleteObject(explicit_size));
        CHECK(DeleteObject(implicit_skew));
    }
    DeleteObject(mapped);
    DeleteObject(region);
    DeleteObject(bitmap);
    DeleteDC(dc);
    printf("%04lx:clip_map: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
