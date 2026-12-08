/* Focused userspace probe (x86_64 PE): every Win32 call made by a static
 * control's image cycle must return with the caller's nonvolatile registers
 * (rbx, rbp, rsi, rdi, r12-r15) intact. Each call goes through `checked`,
 * which loads sentinels, calls, and records what came back; the first call
 * that returns a changed register is reported with the register and value.
 * The cycle repeats for ten seconds with the queue pumped between rounds, so
 * work the kernel delivers asynchronously lands inside the checked calls.
 *
 *   nonvolatile.exe [unit]       exit status: number of failing calls
 */
#define OEMRESOURCE
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>

typedef ULONG_PTR (*any_fn)(void);
/* checked(fn, args, nargs, out[8]): call fn(args[0..nargs)) with sentinel
 * nonvolatile registers; out receives rbx, rbp, rsi, rdi, r12..r15 after. */
ULONG_PTR checked(any_fn fn, const ULONG_PTR *args, ULONG_PTR nargs, ULONG_PTR *out);
__asm__(
    ".intel_syntax noprefix\n"
    ".globl checked\n"
    "checked:\n"
    "  push rbx\n push rbp\n push rsi\n push rdi\n push r12\n push r13\n push r14\n push r15\n"
    "  sub rsp, 0xa8\n"                 /* 8 pushes + 0xa8 keeps rsp 16-aligned */
    "  mov [rsp+0x90], rcx\n"           /* fn */
    "  mov [rsp+0x98], r9\n"            /* out */
    "  mov r10, rdx\n"                  /* args */
    "  xor eax, eax\n"
    "1: cmp rax, r8\n jae 2f\n"
    "  mov r11, [r10+rax*8]\n mov [rsp+rax*8], r11\n inc rax\n cmp rax, 16\n jb 1b\n"
    "2: mov rcx, [rsp]\n mov rdx, [rsp+8]\n mov r8, [rsp+16]\n mov r9, [rsp+24]\n"
    "  mov rbx, 0x1111111111111111\n mov rbp, 0x2222222222222222\n"
    "  mov rsi, 0x3333333333333333\n mov rdi, 0x4444444444444444\n"
    "  mov r12, 0x5555555555555555\n mov r13, 0x6666666666666666\n"
    "  mov r14, 0x7777777777777777\n mov r15, 0x7878787878787878\n"
    "  call qword ptr [rsp+0x90]\n"
    "  mov r10, [rsp+0x98]\n"
    "  mov [r10], rbx\n mov [r10+8], rbp\n mov [r10+16], rsi\n mov [r10+24], rdi\n"
    "  mov [r10+32], r12\n mov [r10+40], r13\n mov [r10+48], r14\n mov [r10+56], r15\n"
    "  add rsp, 0xa8\n"
    "  pop r15\n pop r14\n pop r13\n pop r12\n pop rdi\n pop rsi\n pop rbp\n pop rbx\n"
    "  ret\n"
    ".att_syntax\n");

/* Positive control: a callee that breaks the convention on purpose. */
ULONG_PTR clobbers_rbx(void);
__asm__(".intel_syntax noprefix\n.globl clobbers_rbx\nclobbers_rbx:\n  mov rbx, 0x42\n  xor eax, eax\n  ret\n.att_syntax\n");

static const ULONG_PTR sentinel[8] = { 0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444,
    0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x7878787878787878 };
static const char *const names[8] = { "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15" };
static int failures, calls;
static unsigned ctlcolor;

static ULONG_PTR call(const char *what, DWORD type, void *fn, int n, ...)
{
    ULONG_PTR args[16] = {0}, out[8], ret;
    va_list ap;
    int i;
    va_start(ap, n);
    for (i = 0; i < n; i++) args[i] = va_arg(ap, ULONG_PTR);
    va_end(ap);
    ret = checked((any_fn)fn, args, n, out);
    calls++;
    for (i = 0; i < 8; i++)
        if (out[i] != sentinel[i])
        {
            printf("nonvolatile: FAIL type %lu %s: %s returned 0x%016llx\n", type, what, names[i], (unsigned long long)out[i]);
            failures++;
        }
    return ret;
}

static LRESULT CALLBACK parent_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)
{
    if (msg == WM_CTLCOLORSTATIC)
    {
        HRGN rgn = CreateRectRgn(0, 0, 1, 1);
        GetClipRgn((HDC)wparam, rgn);
        DeleteObject(rgn);
        ctlcolor++;
        return (LRESULT)GetStockObject(BLACK_BRUSH);
    }
    return DefWindowProcA(hwnd, msg, wparam, lparam);
}

static const char manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
    "<assemblyIdentity type=\"win32\" name=\"Oxide.Nonvolatile.Probe\" version=\"1.0.0.0\" processorArchitecture=\"amd64\"/>\n"
    "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"microsoft.windows.common-controls\""
    " version=\"6.0.0.0\" processorArchitecture=\"amd64\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
    "</dependentAssembly></dependency></assembly>\n";

int main(void)
{
    WNDCLASSA wc = {0};
    HWND main_wnd, hwnd;
    HICON icon;
    HBITMAP bmp;
    HENHMETAFILE emf;
    HDC dc;
    DWORD type, written, start, rounds = 0;
    MSG msg;
    ACTCTXA ctx = { sizeof(ctx) };
    HANDLE file, actctx;
    ULONG_PTR cookie = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    call("self-check", 0, clobbers_rbx, 0);
    if (failures != 1) { printf("nonvolatile: self-check did not detect a clobbered rbx\n"); return 255; }
    failures = calls = 0;
    file = CreateFileA("nonvolatile.manifest", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file != INVALID_HANDLE_VALUE) { WriteFile(file, manifest, sizeof(manifest) - 1, &written, NULL); CloseHandle(file); }
    else printf("nonvolatile: manifest CreateFile error %lu\n", GetLastError());
    ctx.lpSource = "nonvolatile.manifest";
    actctx = CreateActCtxA(&ctx);
    if (actctx == INVALID_HANDLE_VALUE || !ActivateActCtx(actctx, &cookie)) printf("nonvolatile: v6 context error %lu\n", GetLastError());
    printf("nonvolatile: comctl32=%p\n", (void *)LoadLibraryA("comctl32.dll"));

    wc.lpfnWndProc = parent_proc;
    wc.hIcon = LoadIconA(NULL, (LPCSTR)IDI_APPLICATION);
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = "nonvolatile_parent";
    RegisterClassA(&wc);
    main_wnd = CreateWindowA("nonvolatile_parent", "probe", WS_OVERLAPPEDWINDOW, 0, 0, 500, 500, NULL, NULL, wc.hInstance, NULL);
    ShowWindow(main_wnd, SW_SHOW);

    icon = LoadIconW(0, (LPCWSTR)IDI_APPLICATION);
    bmp = LoadBitmapW(0, (LPCWSTR)OBM_CLOSE);
    dc = CreateEnhMetaFileW(0, NULL, NULL, NULL);
    LineTo(dc, 1, 1);
    emf = CloseEnhMetaFile(dc);

    start = GetTickCount();
    do
    for (rounds++, type = SS_LEFT; type < SS_ETCHEDFRAME; type++)
    {
        while (PeekMessageA(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        hwnd = (HWND)call("CreateWindowA", type, CreateWindowExA, 12, 0, "Static", "Test", WS_VISIBLE | WS_CHILD | type,
                          5, 5, 100, 100, main_wnd, 0, 0, 0);
        call("STM_SETIMAGE icon", type, SendMessageW, 4, hwnd, STM_SETIMAGE, IMAGE_ICON, icon);
        call("STM_SETIMAGE icon again", type, SendMessageW, 4, hwnd, STM_SETIMAGE, IMAGE_ICON, icon);
        call("STM_SETICON", type, SendMessageW, 4, hwnd, STM_SETICON, icon, 0);
        call("STM_SETIMAGE bitmap", type, SendMessageW, 4, hwnd, STM_SETIMAGE, IMAGE_BITMAP, bmp);
        call("STM_SETIMAGE bitmap again", type, SendMessageW, 4, hwnd, STM_SETIMAGE, IMAGE_BITMAP, bmp);
        call("STM_SETIMAGE emf", type, SendMessageW, 4, hwnd, STM_SETIMAGE, IMAGE_ENHMETAFILE, emf);
        call("STM_SETIMAGE emf again", type, SendMessageW, 4, hwnd, STM_SETIMAGE, IMAGE_ENHMETAFILE, emf);
        call("UpdateWindow", type, UpdateWindow, 1, hwnd);
        call("DestroyWindow", type, DestroyWindow, 1, hwnd);
    }
    while (!failures && GetTickCount() - start < 10000);
    DestroyWindow(main_wnd);
    printf("nonvolatile: %lu rounds, %d calls, %d failures, %u WM_CTLCOLORSTATIC\n", rounds, calls, failures, ctlcolor);
    if (cookie) DeactivateActCtx(0, cookie);
    DeleteFileA("nonvolatile.manifest");
    return failures;
}
