/* Gamepad probe: report every XInput state change and the winmm joystick
 * view, one line each, to %TEMP%\xinputprobe.log (standard output when that
 * cannot be created), for <seconds> (argv[1], default 60). */
#include <windows.h>
#include <xinput.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 60;
    char path[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH - 20, path);
    FILE *log;
    lstrcpyA(path + n, "xinputprobe.log");
    log = fopen(path, "w");
    if (!log) log = stdout;
    XINPUT_STATE last[XUSER_MAX_COUNT] = {0};
    DWORD present[XUSER_MAX_COUNT];
    DWORD start = GetTickCount();
    UINT joys = joyGetNumDevs();
    fprintf(log, "log %s\n", log == stdout ? "stdout" : path);
    fprintf(log, "start joyGetNumDevs=%u\n", joys);
    for (DWORD i = 0; i < XUSER_MAX_COUNT; i++) present[i] = ERROR_DEVICE_NOT_CONNECTED + 1;
    for (UINT j = 0; j < joys && j < 4; j++) {
        JOYCAPSW caps;
        MMRESULT r = joyGetDevCapsW(j, &caps, sizeof(caps));
        if (r == JOYERR_NOERROR) fprintf(log, "joy %u caps axes=%u buttons=%u mid=%04x pid=%04x\n", j, caps.wNumAxes, caps.wNumButtons, caps.wMid, caps.wPid);
    }
    fflush(log);
    while ((int)(GetTickCount() - start) < seconds * 1000) {
        for (DWORD i = 0; i < XUSER_MAX_COUNT; i++) {
            XINPUT_STATE s;
            DWORD r = XInputGetState(i, &s);
            if (r != present[i]) { fprintf(log, "xinput %lu %s\n", i, r == ERROR_SUCCESS ? "connected" : "absent"); present[i] = r; }
            if (r != ERROR_SUCCESS || s.dwPacketNumber == last[i].dwPacketNumber) continue;
            fprintf(log, "xinput %lu packet=%lu buttons=%04x lt=%u rt=%u lx=%d ly=%d rx=%d ry=%d\n", i, s.dwPacketNumber,
                s.Gamepad.wButtons, s.Gamepad.bLeftTrigger, s.Gamepad.bRightTrigger,
                s.Gamepad.sThumbLX, s.Gamepad.sThumbLY, s.Gamepad.sThumbRX, s.Gamepad.sThumbRY);
            last[i] = s;
        }
        for (UINT j = 0; j < joys && j < 4; j++) {
            static JOYINFOEX prev[4];
            JOYINFOEX info = { sizeof(info), JOY_RETURNALL };
            if (joyGetPosEx(j, &info) != JOYERR_NOERROR) continue;
            if (info.dwButtons == prev[j].dwButtons && info.dwXpos == prev[j].dwXpos && info.dwYpos == prev[j].dwYpos) continue;
            fprintf(log, "joy %u buttons=%08lx x=%lu y=%lu z=%lu r=%lu\n", j, info.dwButtons, info.dwXpos, info.dwYpos, info.dwZpos, info.dwRpos);
            prev[j] = info;
        }
        fflush(log);
        Sleep(16);
    }
    fprintf(log, "done\n");
    if (log != stdout) fclose(log);
    return 0;
}
