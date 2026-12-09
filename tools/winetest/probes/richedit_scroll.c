/* Focused userspace probe (x86_64 PE): standard scrollbar state a rich edit
 * control depends on. Prints every observed value so host and Oxide runs
 * diff line by line; the exit status counts the checks that differ from the
 * documented Win32 contract.
 *
 *   richedit_scroll.exe [unit]
 */
#include <windows.h>
#include <richedit.h>
#include <stdio.h>

static int failures;

static void step(const char *what, BOOL ok)
{
    printf("richedit_scroll: %s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

static void show_info(const char *tag, HWND hwnd, int bar)
{
    SCROLLINFO si = { sizeof(si), SIF_ALL };
    RECT rc;
    BOOL ret = GetScrollInfo(hwnd, bar, &si);
    GetClientRect(hwnd, &rc);
    printf("richedit_scroll: %s ret=%d min=%d max=%d page=%u pos=%d style=%08lx client=%ldx%ld\n", tag, ret, si.nMin,
           si.nMax, si.nPage, si.nPos, GetWindowLongA(hwnd, GWL_STYLE), rc.right, rc.bottom);
}

static LRESULT CALLBACK trace_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    RECT rc;
    switch (msg)
    {
    case WM_NCCREATE:
        GetClientRect(hwnd, &rc);
        printf("richedit_scroll: nccreate style=%08lx client=%ldx%ld\n", GetWindowLongA(hwnd, GWL_STYLE), rc.right, rc.bottom);
        break;
    case WM_WINDOWPOSCHANGED:
        GetClientRect(hwnd, &rc);
        printf("richedit_scroll: poschanged flags=%04x client=%ldx%ld\n", ((WINDOWPOS *)lp)->flags, rc.right, rc.bottom);
        break;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static HWND plain(DWORD style)
{
    return CreateWindowA("probe_scroll", NULL, style | WS_POPUP | WS_VISIBLE, 0, 0, 200, 60, NULL, NULL, NULL, NULL);
}

static void plain_window(void)
{
    SCROLLINFO si = { sizeof(si), SIF_PAGE | SIF_RANGE, 0, 100, 10 };
    HWND hwnd = plain(WS_VSCROLL | WS_HSCROLL);
    show_info("plain created", hwnd, SB_VERT);
    ShowScrollBar(hwnd, SB_BOTH, FALSE);
    show_info("plain hidden", hwnd, SB_VERT);
    SetScrollInfo(hwnd, SB_VERT, &si, TRUE);
    show_info("plain set 0..100/10", hwnd, SB_VERT);
    step("set range shows the bar", (GetWindowLongA(hwnd, GWL_STYLE) & WS_VSCROLL) != 0);
    ShowScrollBar(hwnd, SB_VERT, FALSE);
    show_info("plain hidden after set", hwnd, SB_VERT);
    memset(&si, 0, sizeof(si)); si.cbSize = sizeof(si); si.fMask = SIF_PAGE | SIF_RANGE;
    step("hidden bar keeps a readable range", GetScrollInfo(hwnd, SB_VERT, &si) && si.nMax == 100 && si.nPage == 10);
    DestroyWindow(hwnd);

    hwnd = plain(0);
    show_info("bare created", hwnd, SB_VERT);
    ShowScrollBar(hwnd, SB_VERT, TRUE);
    /* Whether the bar's state exists yet depends on when it was drawn or hit
       tested; EnableScrollBar creates it. */
    show_info("bare shown", hwnd, SB_VERT);
    EnableScrollBar(hwnd, SB_VERT, ESB_ENABLE_BOTH);
    memset(&si, 0, sizeof(si)); si.cbSize = sizeof(si); si.fMask = SIF_PAGE | SIF_RANGE;
    step("default range is 0..100", GetScrollInfo(hwnd, SB_VERT, &si) && si.nMin == 0 && si.nMax == 100 && si.nPage == 0);
    DestroyWindow(hwnd);
}

static void line_heights(HWND edit, const char *tag)
{
    LRESULT p0 = SendMessageA(edit, EM_POSFROMCHAR, 0, 0), p1 = SendMessageA(edit, EM_POSFROMCHAR, 2, 0);
    printf("richedit_scroll: %s lines=%ld y0=%d y1=%d first=%ld\n", tag, (long)SendMessageA(edit, EM_GETLINECOUNT, 0, 0),
           HIWORD(p0), HIWORD(p1), (long)SendMessageA(edit, EM_GETFIRSTVISIBLELINE, 0, 0));
}

static void font_metrics(HWND edit)
{
    CHARFORMAT2A cf = { sizeof(cf) };
    LOGFONTA lf;
    TEXTMETRICA tm;
    HDC dc = GetDC(edit);
    HFONT font;
    SIZE ext;
    GetObjectA(GetStockObject(SYSTEM_FONT), sizeof(lf), &lf);
    printf("richedit_scroll: system font h=%ld w=%ld weight=%ld face='%s' dpi=%d\n", lf.lfHeight, lf.lfWidth, lf.lfWeight,
           lf.lfFaceName, GetDeviceCaps(dc, LOGPIXELSY));
    SelectObject(dc, GetStockObject(SYSTEM_FONT));
    GetTextMetricsA(dc, &tm);
    printf("richedit_scroll: system font tm h=%ld asc=%ld desc=%ld il=%ld el=%ld ave=%ld\n", tm.tmHeight, tm.tmAscent,
           tm.tmDescent, tm.tmInternalLeading, tm.tmExternalLeading, tm.tmAveCharWidth);
    SendMessageA(edit, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf);
    printf("richedit_scroll: default cf yHeight=%ld face='%s'\n", cf.yHeight, cf.szFaceName);
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -MulDiv(cf.yHeight, GetDeviceCaps(dc, LOGPIXELSY), 1440);
    lf.lfWeight = FW_NORMAL;
    lstrcpyA(lf.lfFaceName, cf.szFaceName);
    font = CreateFontIndirectA(&lf);
    SelectObject(dc, font);
    GetTextMetricsA(dc, &tm);
    GetTextExtentPoint32A(dc, "Lorem ipsum dolor sit amet", 26, &ext);
    printf("richedit_scroll: cf font lfh=%ld tm h=%ld asc=%ld desc=%ld il=%ld el=%ld ave=%ld ext=%ldx%ld\n", lf.lfHeight,
           tm.tmHeight, tm.tmAscent, tm.tmDescent, tm.tmInternalLeading, tm.tmExternalLeading, tm.tmAveCharWidth,
           ext.cx, ext.cy);
    SelectObject(dc, GetStockObject(SYSTEM_FONT));
    DeleteObject(font);
    ReleaseDC(edit, dc);
}

static void rich_edit(void)
{
    static const char twenty[] = "a\na\na\na\na\na\na\na\na\na\na\na\na\na\na\na\na\na\na\na\n";
    HWND edit = CreateWindowA("RichEdit20A", NULL, ES_MULTILINE | WS_POPUP | WS_HSCROLL | WS_VSCROLL | WS_VISIBLE,
                              0, 0, 200, 60, NULL, NULL, NULL, NULL);
    LRESULT r;
    step("rich edit created", edit != NULL);
    if (!edit) return;
    show_info("rich created", edit, SB_VERT);
    font_metrics(edit);
    SendMessageA(edit, WM_SETTEXT, 0, (LPARAM)"a\nb\nc\nd\ne");
    line_heights(edit, "five lines");
    show_info("rich five", edit, SB_VERT);
    r = SendMessageA(edit, EM_SCROLL, SB_PAGEDOWN, 0);
    printf("richedit_scroll: five pagedown r=%08lx\n", (long)r);
    line_heights(edit, "five after pagedown");
    SendMessageA(edit, WM_SETTEXT, 0, (LPARAM)twenty);
    line_heights(edit, "twenty lines");
    show_info("rich twenty", edit, SB_VERT);
    SendMessageA(edit, WM_SETTEXT, 0, 0);
    show_info("rich cleared", edit, SB_VERT);
    DestroyWindow(edit);
}

int main(void)
{
    WNDCLASSA cls = { 0 };
    cls.lpfnWndProc = trace_proc;
    cls.lpszClassName = "probe_scroll";
    cls.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    RegisterClassA(&cls);
    if (!LoadLibraryA("riched20.dll")) { step("load riched20", FALSE); return failures; }
    plain_window();
    rich_edit();
    printf("richedit_scroll: %d failed\n", failures);
    return failures;
}
