/* Focused userspace probe (x86_64 PE): the font metric numbers the hosted
 * windows-gdi/windows-runtime tests pin. Run on the host reference and on
 * Oxide with the same font files; every line is one realization or query.
 *
 *   x86_64-w64-mingw32-gcc -O2 -o font_metrics.exe font_metrics.c -lgdi32
 *   font_metrics.exe            prints `tm`, `otm`, `abc`, `gm`, `wi` and
 *                               `xf` (transformed DC) lines; exit 0
 */
#include <windows.h>
#include <stdio.h>

typedef BOOL (WINAPI *width_info_fn)(HDC, void *);
struct width_info { INT lsb, rsb, unk; };

static const char *const faces[] = { "Tahoma", "Liberation Sans", "Liberation Serif", "Liberation Mono" };
static const int heights[] = { 12, -12, 13, -13, 16, -16, 20, -20, 24, -24, 0, 32, -32, 48, -48 };
static const WCHAR chars[] = L"aiWf";
static const MAT2 identity = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
static width_info_fn width_info;

static HFONT make(const char *face, int height, int weight, BOOL italic)
{
    LOGFONTA lf = { 0 };
    lf.lfHeight = height; lf.lfWeight = weight; lf.lfItalic = italic;
    lstrcpyA(lf.lfFaceName, face);
    return CreateFontIndirectA(&lf);
}

static void realization(HDC hdc, const char *face, int height, int weight, BOOL italic)
{
    HFONT font = make(face, height, weight, italic), old = SelectObject(hdc, font);
    TEXTMETRICW tm;
    OUTLINETEXTMETRICW otm;
    struct width_info info;
    char name[LF_FACESIZE];
    unsigned i;

    if (GetTextFaceA(hdc, sizeof(name), name)) printf("face %s|%d|%d|%d %s\n", face, height, weight, italic, name);
    if (GetTextMetricsW(hdc, &tm))
        printf("tm %s|%d|%d|%d h=%ld a=%ld d=%ld il=%ld el=%ld ave=%ld max=%ld w=%ld oh=%ld first=%04x last=%04x def=%04x brk=%04x it=%u pf=%02x cs=%u\n",
               face, height, weight, italic, tm.tmHeight, tm.tmAscent, tm.tmDescent, tm.tmInternalLeading,
               tm.tmExternalLeading, tm.tmAveCharWidth, tm.tmMaxCharWidth, tm.tmWeight, tm.tmOverhang,
               tm.tmFirstChar, tm.tmLastChar, tm.tmDefaultChar, tm.tmBreakChar, tm.tmItalic,
               tm.tmPitchAndFamily, tm.tmCharSet);
    otm.otmSize = sizeof(otm);
    if (GetOutlineTextMetricsW(hdc, sizeof(otm), &otm))
        printf("otm %s|%d|%d|%d sel=%04x em=%u asc=%d desc=%d gap=%u\n", face, height, weight, italic,
               otm.otmfsSelection, otm.otmEMSquare, otm.otmAscent, otm.otmDescent, otm.otmLineGap);
    for (i = 0; chars[i]; i++)
    {
        ABC abc;
        GLYPHMETRICS gm;
        if (GetCharABCWidthsW(hdc, chars[i], chars[i], &abc))
            printf("abc %s|%d|%d|%d %c %d %u %d\n", face, height, weight, italic, chars[i], abc.abcA, abc.abcB, abc.abcC);
        if (GetGlyphOutlineW(hdc, chars[i], GGO_METRICS, &gm, 0, NULL, &identity) != GDI_ERROR)
            printf("gm %s|%d|%d|%d %c bb=%u,%u org=%ld,%ld inc=%d,%d\n", face, height, weight, italic, chars[i],
                   gm.gmBlackBoxX, gm.gmBlackBoxY, gm.gmptGlyphOrigin.x, gm.gmptGlyphOrigin.y, gm.gmCellIncX, gm.gmCellIncY);
    }
    if (width_info && width_info(hdc, &info))
        printf("wi %s|%d|%d|%d lsb=%d rsb=%d\n", face, height, weight, italic, info.lsb, info.rsb);
    DeleteObject(SelectObject(hdc, old));
}

/* Queries on a mirrored and on a scaled page transform: the answers are in
 * logical units, magnitudes only. */
static void transformed(void)
{
    HDC hdc = GetDC(NULL);
    HFONT font = make("Tahoma", 20, 0, FALSE), old;
    struct width_info info;
    ABC abc;
    INT width;
    int mode;

    old = SelectObject(hdc, font);
    for (mode = GM_COMPATIBLE; mode <= GM_ADVANCED; mode++)
    {
        SetGraphicsMode(hdc, mode);
        SetMapMode(hdc, MM_ANISOTROPIC);
        SetWindowExtEx(hdc, -1, -1, NULL);
        SetViewportExtEx(hdc, 1, 1, NULL);
        if (GetCharABCWidthsW(hdc, 'i', 'i', &abc) && GetCharWidth32W(hdc, 'a', 'a', &width))
            printf("xf mirror gm=%d abc_i=%d,%u,%d w_a=%d\n", mode, abc.abcA, abc.abcB, abc.abcC, width);
        SetMapMode(hdc, MM_ISOTROPIC);
        SetWindowExtEx(hdc, 2, 2, NULL);
        SetViewportExtEx(hdc, 1, 1, NULL);
        if (GetCharABCWidthsW(hdc, 'i', 'i', &abc) && GetCharWidth32W(hdc, 'a', 'a', &width))
            printf("xf half gm=%d abc_i=%d,%u,%d w_a=%d\n", mode, abc.abcA, abc.abcB, abc.abcC, width);
        if (width_info && width_info(hdc, &info)) printf("xf half gm=%d wi=%d,%d\n", mode, info.lsb, info.rsb);
        SetMapMode(hdc, MM_TEXT);
    }
    SetGraphicsMode(hdc, GM_COMPATIBLE);
    DeleteObject(SelectObject(hdc, old));
    ReleaseDC(NULL, hdc);
}

/* A logical width: the realization's average width and a run's extent. */
static void widths(HDC hdc, const char *face, int height, int width, int weight, const WCHAR *text)
{
    LOGFONTA lf = { 0 };
    HFONT font, old;
    TEXTMETRICW tm;
    SIZE size;

    lf.lfHeight = height; lf.lfWidth = width; lf.lfWeight = weight;
    lstrcpyA(lf.lfFaceName, face);
    font = CreateFontIndirectA(&lf);
    old = SelectObject(hdc, font);
    if (GetTextMetricsW(hdc, &tm) && GetTextExtentPoint32W(hdc, text, lstrlenW(text), &size))
        printf("ext %s|%d|%d|%d ave=%ld max=%ld cx=%ld cy=%ld\n", face, height, width, weight, tm.tmAveCharWidth,
               tm.tmMaxCharWidth, size.cx, size.cy);
    DeleteObject(SelectObject(hdc, old));
}

/* GGO_METRICS with no buffer on a screen and a memory DC, with and without
 * a logical width: the answer and the error. */
static void glyph_metrics(void)
{
    static const int widths[] = { 0, 7 };
    HDC dcs[2] = { GetDC(NULL), CreateCompatibleDC(0) };
    unsigned d, w;

    for (d = 0; d < 2; d++)
        for (w = 0; w < ARRAYSIZE(widths); w++)
        {
            LOGFONTA lf = { 0 };
            HFONT font, old;
            GLYPHMETRICS gm = { 0 };
            DWORD ret;

            lf.lfHeight = 20; lf.lfWidth = widths[w];
            lstrcpyA(lf.lfFaceName, "Tahoma");
            font = CreateFontIndirectA(&lf);
            old = SelectObject(dcs[d], font);
            SetLastError(0xdeadbeef);
            ret = GetGlyphOutlineA(dcs[d], 'x', GGO_METRICS, &gm, 0, NULL, &identity);
            printf("ggo %s|%d ret=%ld err=%lu bb=%u,%u inc=%d\n", d ? "memory" : "screen", widths[w], (long)ret,
                   GetLastError(), gm.gmBlackBoxX, gm.gmBlackBoxY, gm.gmCellIncX);
            DeleteObject(SelectObject(dcs[d], old));
        }
    ReleaseDC(NULL, dcs[0]);
    DeleteDC(dcs[1]);
}

int main(void)
{
    HDC hdc = GetDC(NULL);
    unsigned f, h;

    width_info = (width_info_fn)GetProcAddress(GetModuleHandleA("gdi32.dll"), "GetCharWidthInfo");
    for (f = 0; f < ARRAYSIZE(faces); f++)
        for (h = 0; h < ARRAYSIZE(heights); h++)
            realization(hdc, faces[f], heights[h], FW_NORMAL, FALSE);
    /* Synthesized italic (no Tahoma italic face) and a real bold face. */
    realization(hdc, "Tahoma", -13, FW_NORMAL, TRUE);
    realization(hdc, "Tahoma", 20, FW_BOLD, FALSE);
    realization(hdc, "Liberation Sans", 20, FW_BOLD, TRUE);
    widths(hdc, "Liberation Mono", 16, 0, FW_BOLD, L"Stock System");
    widths(hdc, "Liberation Mono", 16, 7, FW_BOLD, L"Stock System");
    widths(hdc, "Liberation Mono", 16, 20, FW_BOLD, L"M");
    widths(hdc, "Tahoma", 20, 30, FW_NORMAL, L"Stock System");
    ReleaseDC(NULL, hdc);
    transformed();
    glyph_metrics();
    return 0;
}
