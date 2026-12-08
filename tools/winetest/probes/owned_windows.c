/* Focused userspace probe (x86_64 PE): DestroyWindow takes the windows its
 * target owns with it, and comctl32 control windows created and destroyed
 * the way comctl32:misc's version-5 phase does leave no window behind whose
 * procedure lives in the module that phase unloads.
 *
 *   owned_windows.exe [unit]     exit status: number of failed steps
 */
#include <windows.h>
#include <stdio.h>

#define CCM_SETVERSION 0x2007

static int failures;
static HMODULE comctl32;

static void step(const char *what, BOOL ok)
{
    printf("owned_windows: %s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

/* The comctl32 image range, read from its own PE header. */
static ULONG_PTR image_lo, image_hi;
static void image_range(HMODULE module)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)module;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const char *)module + dos->e_lfanew);
    image_lo = (ULONG_PTR)module;
    image_hi = image_lo + nt->OptionalHeader.SizeOfImage;
}

static int leftovers;
static BOOL CALLBACK report(HWND hwnd, LPARAM lparam)
{
    char cls[64] = "";
    ULONG_PTR proc = GetWindowLongPtrA(hwnd, GWLP_WNDPROC);
    BOOL in_image = proc >= image_lo && proc < image_hi;
    GetClassNameA(hwnd, cls, sizeof(cls));
    printf("owned_windows: %s window %p class '%s' style %08lx owner %p proc %p%s\n", (const char *)lparam, hwnd, cls,
           GetWindowLongA(hwnd, GWL_STYLE), GetWindow(hwnd, GW_OWNER), (void *)proc, in_image ? " (comctl32)" : "");
    if (in_image) leftovers++;
    return TRUE;
}

static HWND popup(const char *cls, DWORD style, HWND owner)
{
    return CreateWindowA(cls, "test", style, 0, 0, 50, 50, owner, 0, 0, 0);
}

static void destroy(HWND hwnd, const char *cls)
{
    char what[96];
    snprintf(what, sizeof(what), "DestroyWindow(%s)", cls);
    if (hwnd) step(what, DestroyWindow(hwnd) && !IsWindow(hwnd));
}

int main(void)
{
    static const char *const versioned[] = { "SysListView32", "ReBarWindow32", "ToolbarWindow32" };
    static const char *const controls[] = { "SysAnimate32", "Button", "ComboBox", "ComboBoxEx32", "SysDateTimePick32",
        "Edit", "SysHeader32", "msctls_hotkey32", "SysIPAddress32", "ListBox", "SysListView32", "SysMonthCal32",
        "NativeFontCtl", "SysPager", "msctls_progress32", "ReBarWindow32", "Static", "msctls_statusbar32",
        "SysTabControl32", "ToolbarWindow32", "tooltips_class32", "msctls_trackbar32", "SysTreeView32",
        "msctls_updown32", "ScrollBar" };
    HWND owner, owned, parent, hwnd;
    unsigned i, j;
    char what[96];

    setvbuf(stdout, NULL, _IONBF, 0);

    /* The rule itself, on classes no module owns. */
    owner = CreateWindowA("Static", "owner", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, 0, 0, 0);
    owned = CreateWindowA("Static", "owned", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, owner, 0, 0, 0);
    step("owned popup names its owner", GetWindow(owned, GW_OWNER) == owner);
    DestroyWindow(owner);
    step("DestroyWindow(owner) destroys the owned popup", !IsWindow(owned));
    if (IsWindow(owned)) DestroyWindow(owned);

    /* comctl32:misc's version-5 phase. */
    comctl32 = LoadLibraryA("comctl32.dll");
    step("LoadLibrary(comctl32)", comctl32 != NULL);
    if (!comctl32) return failures;
    image_range(comctl32);
    for (i = 0; i < ARRAYSIZE(versioned); i++)
    {
        hwnd = popup(versioned[i], WS_POPUP | WS_VISIBLE, NULL);
        for (j = 0; hwnd && j <= 7; j++) SendMessageA(hwnd, CCM_SETVERSION, j, 0);
        destroy(hwnd, versioned[i]);
    }
    parent = popup("Static", WS_POPUP | WS_VISIBLE, NULL);
    for (i = 0; i < ARRAYSIZE(controls); i++)
    {
        hwnd = CreateWindowA(controls[i], "test", WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, parent, 0, 0, 0);
        destroy(hwnd, controls[i]);
        hwnd = popup(controls[i], WS_POPUP | WS_VISIBLE, parent);
        SendMessageA(hwnd, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
        destroy(hwnd, controls[i]);
    }
    destroy(parent, "parent");
    EnumThreadWindows(GetCurrentThreadId(), report, (LPARAM)"left");
    snprintf(what, sizeof(what), "no window left with a comctl32 procedure (%d)", leftovers);
    step(what, leftovers == 0);
    FreeLibrary(comctl32);
    return failures;
}
