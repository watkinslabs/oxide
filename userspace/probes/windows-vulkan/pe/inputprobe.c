/* Game input probe. Opens a window (argv[2] "full": a screen-sized popup, as
 * an SDL fullscreen-desktop window is), registers raw mouse input and clips
 * the cursor the way SDL's relative mouse mode does, then for <seconds>
 * (argv[1], default 60) logs, one line each with the tick count:
 *   msg     key, mouse-button, focus and activation messages as they arrive,
 *           and every WM_INPUT record (GetRawInputData);
 *   async   GetAsyncKeyState/GetKeyState of the movement keys, the
 *           foreground, focus and active window, on every change;
 *   xinput  XInputGetState of each user index, on every packet change, the
 *           capabilities of a connected pad, and the time XInputSetState
 *           takes to start and stop rumble when the right trigger goes down;
 *   sum     message and raw-motion totals at the end.
 * The log is written beside the executable (inputprobe.log), flushed per line. */
#include <windows.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>

static FILE *log_file;
static HWND main_hwnd;
static unsigned keydowns, keyups, repeats, raw_count, mousemoves, buttons;
static long raw_dx, raw_dy;

static void say(const char *fmt, ...)
{
    va_list ap;
    fprintf(log_file, "%lu ", GetTickCount());
    va_start(ap, fmt);
    vfprintf(log_file, fmt, ap);
    va_end(ap);
    fflush(log_file);
}

static FILE *open_log(void)
{
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH - 20);
    char *slash = n ? strrchr(path, '\\') : NULL;
    FILE *f = NULL;
    if (slash) { lstrcpyA(slash + 1, "inputprobe.log"); f = fopen(path, "w"); }
    return f ? f : stdout;
}

static const char *focus_name(UINT msg)
{
    switch (msg) {
    case WM_ACTIVATE: return "WM_ACTIVATE";
    case WM_ACTIVATEAPP: return "WM_ACTIVATEAPP";
    case WM_NCACTIVATE: return "WM_NCACTIVATE";
    case WM_SETFOCUS: return "WM_SETFOCUS";
    case WM_KILLFOCUS: return "WM_KILLFOCUS";
    case WM_ENTERIDLE: return "WM_ENTERIDLE";
    case WM_CAPTURECHANGED: return "WM_CAPTURECHANGED";
    default: return NULL;
    }
}

static void raw_input(WPARAM wp, LPARAM lp)
{
    RAWINPUT inp;
    UINT size = sizeof(inp);
    UINT got = GetRawInputData((HRAWINPUT)lp, RID_INPUT, &inp, &size, sizeof(RAWINPUTHEADER));
    raw_count++;
    if (got == (UINT)-1) { say("msg WM_INPUT wp=%llu getrawinputdata failed err=%lu\n", (unsigned long long)wp, GetLastError()); return; }
    if (inp.header.dwType == RIM_TYPEMOUSE) {
        RAWMOUSE *m = &inp.data.mouse;
        raw_dx += m->lLastX; raw_dy += m->lLastY;
        if (raw_count <= 40 || m->usButtonFlags)
            say("msg WM_INPUT wp=%llu mouse flags=%#x dx=%ld dy=%ld buttons=%#x\n", (unsigned long long)wp, m->usFlags, m->lLastX, m->lLastY, m->usButtonFlags);
    } else {
        say("msg WM_INPUT wp=%llu type=%lu\n", (unsigned long long)wp, inp.header.dwType);
    }
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    const char *name = focus_name(msg);
    if (name) say("msg %s wp=%#llx lp=%#llx\n", name, (unsigned long long)wp, (unsigned long long)lp);
    switch (msg) {
    case WM_INPUT: raw_input(wp, lp); break;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (lp & (1 << 30)) repeats++; else keydowns++;
        if (!(lp & (1 << 30)) || repeats <= 3)
            say("msg %s vk=%#llx lp=%#llx\n", msg == WM_KEYDOWN ? "WM_KEYDOWN" : "WM_SYSKEYDOWN", (unsigned long long)wp, (unsigned long long)lp);
        break;
    case WM_KEYUP: case WM_SYSKEYUP:
        keyups++;
        say("msg %s vk=%#llx lp=%#llx\n", msg == WM_KEYUP ? "WM_KEYUP" : "WM_SYSKEYUP", (unsigned long long)wp, (unsigned long long)lp);
        break;
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_RBUTTONDOWN: case WM_RBUTTONUP:
        buttons++;
        say("msg button %#x pos=%d,%d\n", msg, (short)LOWORD(lp), (short)HIWORD(lp));
        break;
    case WM_MOUSEMOVE:
        if (mousemoves++ % 20 == 0) say("msg WM_MOUSEMOVE #%u pos=%d,%d\n", mousemoves, (short)LOWORD(lp), (short)HIWORD(lp));
        break;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* Start and stop rumble on pad `i`, logging how long each call takes: a
 * game calls this on every shot. */
static void rumble(DWORD i)
{
    XINPUT_VIBRATION on = { 40000, 40000 }, off = { 0, 0 };
    DWORD t0 = GetTickCount();
    say("rumble %lu start\n", i);
    DWORD r = XInputSetState(i, &on);
    say("rumble %lu on r=%lu took=%lums\n", i, r, GetTickCount() - t0);
    t0 = GetTickCount();
    r = XInputSetState(i, &off);
    say("rumble %lu off r=%lu took=%lums\n", i, r, GetTickCount() - t0);
}

struct snapshot { int keys[6]; int up_state; int fg, focus, active; POINT cursor; };

static void poll_state(struct snapshot *last, XINPUT_STATE *pads, BOOL *connected)
{
    static const int vks[6] = { VK_UP, VK_LEFT, VK_CONTROL, VK_LBUTTON, VK_RETURN, VK_SPACE };
    struct snapshot now;
    for (int i = 0; i < 6; i++) now.keys[i] = (GetAsyncKeyState(vks[i]) & 0x8000) != 0;
    now.up_state = (GetKeyState(VK_UP) & 0x8000) != 0;
    now.fg = GetForegroundWindow() == main_hwnd;
    now.focus = GetFocus() == main_hwnd;
    now.active = GetActiveWindow() == main_hwnd;
    GetCursorPos(&now.cursor);
    if (memcmp(now.keys, last->keys, sizeof(now.keys)) || now.up_state != last->up_state
        || now.fg != last->fg || now.focus != last->focus || now.active != last->active)
        say("async up=%d left=%d ctrl=%d lbutton=%d return=%d space=%d keystate_up=%d fg=%d focus=%d active=%d cursor=%ld,%ld\n",
            now.keys[0], now.keys[1], now.keys[2], now.keys[3], now.keys[4], now.keys[5], now.up_state, now.fg, now.focus, now.active,
            now.cursor.x, now.cursor.y);
    *last = now;
    for (DWORD i = 0; i < XUSER_MAX_COUNT; i++) {
        XINPUT_STATE st;
        DWORD r = XInputGetState(i, &st);
        BOOL on = r == ERROR_SUCCESS;
        if (on != connected[i]) {
            say("xinput %lu connected=%d r=%lu\n", i, on, r);
            XINPUT_CAPABILITIES caps;
            if (on && XInputGetCapabilities(i, 0, &caps) == ERROR_SUCCESS)
                say("xinput %lu caps type=%u subtype=%u flags=%#x vibration=%u,%u\n", i, caps.Type, caps.SubType, caps.Flags,
                    caps.Vibration.wLeftMotorSpeed, caps.Vibration.wRightMotorSpeed);
        }
        connected[i] = on;
        if (on && st.dwPacketNumber != pads[i].dwPacketNumber) {
            XINPUT_GAMEPAD *g = &st.Gamepad;
            say("xinput %lu packet=%lu buttons=%#x lx=%d ly=%d rx=%d ry=%d lt=%u rt=%u\n", i, st.dwPacketNumber, g->wButtons,
                g->sThumbLX, g->sThumbLY, g->sThumbRX, g->sThumbRY, g->bLeftTrigger, g->bRightTrigger);
            if (g->bRightTrigger > 200 && pads[i].Gamepad.bRightTrigger <= 200) rumble(i);
            pads[i] = st;
        }
    }
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    int argc;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    DWORD seconds = argc > 1 ? (DWORD)_wtoi(argv[1]) : 60;
    BOOL full = argc > 2 && !lstrcmpiW(argv[2], L"full");
    log_file = open_log();
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = wndproc; wc.hInstance = inst; wc.lpszClassName = L"InputProbe";
    wc.hbrBackground = CreateSolidBrush(RGB(0x20, 0x60, 0x40)); wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    main_hwnd = full ? CreateWindowExW(0, L"InputProbe", L"input probe", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, 0, 0, inst, 0)
                     : CreateWindowExW(0, L"InputProbe", L"input probe", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 640, 480, 0, 0, inst, 0);
    say("start hwnd=%p full=%d screen=%dx%d seconds=%lu\n", main_hwnd, full, sw, sh, seconds);
    SetForegroundWindow(main_hwnd);
    RAWINPUTDEVICE mouse = { 0x01, 0x02, 0, NULL };
    BOOL reg = RegisterRawInputDevices(&mouse, 1, sizeof(mouse));
    say("rawinput register=%d err=%lu\n", reg, reg ? 0 : GetLastError());
    RECT client, clip;
    GetClientRect(main_hwnd, &client);
    MapWindowPoints(main_hwnd, NULL, (POINT *)&client, 2);
    BOOL got = GetClipCursor(&clip);
    say("clip before=%d %ld,%ld,%ld,%ld client=%ld,%ld,%ld,%ld\n", got, clip.left, clip.top, clip.right, clip.bottom, client.left, client.top, client.right, client.bottom);
    if (memcmp(&clip, &client, sizeof(clip))) say("clip set=%d\n", ClipCursor(&client));
    struct snapshot last = {0};
    XINPUT_STATE pads[XUSER_MAX_COUNT] = {0};
    BOOL connected[XUSER_MAX_COUNT] = {0};
    for (int i = 0; i < XUSER_MAX_COUNT; i++) pads[i].dwPacketNumber = (DWORD)-1;
    DWORD end = GetTickCount() + seconds * 1000;
    MSG m;
    while (GetTickCount() < end) {
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) { if (m.message == WM_QUIT) goto done; TranslateMessage(&m); DispatchMessageW(&m); }
        poll_state(&last, pads, connected);
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
done:
    say("sum keydown=%u repeat=%u keyup=%u wm_input=%u raw_dx=%ld raw_dy=%ld mousemove=%u buttons=%u\n",
        keydowns, repeats, keyups, raw_count, raw_dx, raw_dy, mousemoves, buttons);
    ClipCursor(NULL);
    return 0;
}
