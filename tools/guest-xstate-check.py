#!/usr/bin/env python3
"""x86 CPU-model guest check: user xstate preservation probe, then Firefox JIT + video.

Boots `make qemu-x86` headless with `OXIDE_QEMU_CPU=<model>`, a 9p share holding
`tools/conformance/xstate-preserve` (built here with the host compiler, so the
same binary runs on host Linux for comparison) and a local page that runs hot
JavaScript loops and loops AV1 + VP9 video. Drives PID 1's serial debug shell;
the screen is read only through QMP screendump + OCR (no window).

Firefox runs with its crash reporter disabled so a crashing process takes the
default action and the kernel's unhandled-signal report names the signal, the
faulting IP and the mapping it sits in.

Usage: tools/guest-xstate-check.py --cpu host --share DIR --out DIR [--smp 4] [--watch 120] [--launches N] [--url URL] [--probe "prog args"]
Exit: 0 probe PASS and Firefox alive with no fatal-signal report; 1 otherwise.
"""
import argparse, hashlib, json, os, re, select, shutil, signal, socket, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# `[secs] comm[pid]: segfault at ...`; comm may hold spaces (`Isolated Web Co`).
FATAL = re.compile(r"^(?:\[[0-9.]+\] )?[^\n\[]+\[\d+\]: (?:segfault|general protection|trap|invalid opcode|bus error)[^\n]*", re.M)
KFAULT = re.compile(r"\[BUG\]|#DF|Kernel panic|\[BADSTACK\]")
FIREFOX_ENV = ("HOME=/home/oxide XDG_RUNTIME_DIR=/run/user/1000 "
               "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
               "WAYLAND_DISPLAY=wayland-0 MOZ_ENABLE_WAYLAND=1 MOZ_CRASHREPORTER_DISABLE=1")
CRASH_TEXT = ("crash reporter", "tab just crashed", "gah.", "has crashed", "crashed")


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--cpu", required=True)
    p.add_argument("--smp", type=int, default=4)
    p.add_argument("--mem", default="8G")
    p.add_argument("--probe-secs", type=int, default=15)
    p.add_argument("--watch", type=int, default=120, help="seconds per Firefox launch")
    p.add_argument("--launches", type=int, default=1, help="sequential Firefox launches (fresh profile each)")
    p.add_argument("--boot-timeout", type=int, default=600)
    p.add_argument("--url", action="append", default=[], help="Firefox tab opened before the local page; the first is selected (repeatable)")
    p.add_argument("--probe", action="append", default=[], help="extra share program run as the user after the xstate probe; exit 0 = PASS (repeatable)")
    p.add_argument("--share", required=True, help="host dir holding xstate-preserve, index.html, videos")
    p.add_argument("--out", required=True, help="host dir for logs and screenshots")
    return p.parse_args()


class Guest:
    def __init__(self, a):
        self.a, self.buf = a, bytearray()
        os.makedirs(a.out, exist_ok=True)
        tag = f"{a.cpu.replace(',', '_').replace('=', '-')}-smp{a.smp}-{os.getpid()}"
        self.tag = tag
        self.uart_path, self.qmp_path = f"/tmp/oxs-uart-{os.getpid()}.sock", f"/tmp/oxs-qmp-{os.getpid()}.sock"
        self.uart_log = open(os.path.join(a.out, f"{tag}.uart.log"), "wb", buffering=0)
        self.qemu_log = open(os.path.join(a.out, f"{tag}.qemu.log"), "wb")
        env = dict(os.environ, OXIDE_QEMU_CPU=a.cpu, OXIDE_QEMU_MEMORY=a.mem,
                   OXIDE_QEMU_UART_SOCK=self.uart_path, OXIDE_QEMU_QMP_SOCK=self.qmp_path,
                   OXIDE_QEMU_HEADLESS="1", OXIDE_SERIAL_SHELL="1",
                   OXIDE_QEMU_9P_SHARE=a.share, OXIDE_QEMU_9P_TAG="xstate")
        env.pop("CARGO_TARGET_DIR", None)
        self.qemu = subprocess.Popen(["make", "-C", ROOT, "qemu-x86", f"SMP={a.smp}", "WINDOWS_NOTEPAD=0"], env=env,
                                     stdout=self.qemu_log, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
        self.uart = self.qmp = None

    def connect(self, path, deadline, name):
        while time.time() < deadline:
            if os.path.exists(path):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.connect(path); return s
                except OSError:
                    s.close()
            if self.qemu.poll() is not None:
                raise RuntimeError(f"build/boot exited before the {name} appeared")
            time.sleep(1)
        raise RuntimeError(f"{name} never appeared")

    def pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([self.uart], [], [], max(0.0, min(0.5, end - time.time())))
            if r:
                c = self.uart.recv(65536)
                if not c: return False
                self.buf.extend(c); self.uart_log.write(c)
        return True

    def run(self, cmd, settle=35):
        start = len(self.buf)
        self.uart.sendall(("\n" + cmd + "; printf 'OXIDE-RC-%d\\n' $?\n").encode())
        end = time.time() + settle
        while time.time() < end:
            out = ANSI.sub("", self.buf[start:].decode("utf-8", "replace"))
            m = re.search(r"OXIDE-RC-([0-9]+)\r?\n", out)
            if m: return out, int(m.group(1))
            if not self.pump(min(1, end - time.time())): break
        return ANSI.sub("", self.buf[start:].decode("utf-8", "replace")), None

    def qmp_cmd(self, execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None: req["arguments"] = arguments
        self.qmp.sendall((json.dumps(req) + "\n").encode())
        return self.qmp_read()

    def qmp_read(self):
        self.qmp.settimeout(15)
        pend = bytearray()
        while True:
            c = self.qmp.recv(8192)
            if not c: raise RuntimeError("QMP closed")
            pend.extend(c)
            while b"\n" in pend:
                i = pend.index(b"\n"); line = bytes(pend[:i]); del pend[:i + 1]
                if line.strip():
                    obj = json.loads(line)
                    if "event" not in obj: return obj

    def shot(self, label):
        path = os.path.join(self.a.out, f"{self.tag}-{label}.ppm")
        if os.path.exists(path): os.unlink(path)
        self.qmp_cmd("screendump", {"filename": path})
        end = time.time() + 5
        while time.time() < end and not (os.path.exists(path) and os.path.getsize(path) > 16): time.sleep(0.05)
        try:
            text = subprocess.run(["tesseract", path, "stdout"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, timeout=20).stdout
        except (OSError, subprocess.TimeoutExpired):
            text = ""
        with open(path, "rb") as f: digest = hashlib.sha256(f.read()).hexdigest()[:16]
        return path, digest, text

    def close(self):
        for s in (self.uart, self.qmp):
            if s: s.close()
        try:
            os.killpg(os.getpgid(self.qemu.pid), signal.SIGTERM); self.qemu.wait(timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            try: os.killpg(os.getpgid(self.qemu.pid), signal.SIGKILL)
            except OSError: pass
        self.uart_log.close(); self.qemu_log.close()


def say(msg):
    print(f"guest-xstate-check: {msg}", flush=True)


def main():
    a = parse_args()
    for need in ("xstate-preserve", "index.html"):
        if not os.path.exists(os.path.join(a.share, need)):
            say(f"FAIL — {need} missing from {a.share}"); return 2
    g = Guest(a)
    ok, result = True, {"cpu": a.cpu, "smp": a.smp}
    try:
        deadline = time.time() + a.boot_timeout
        g.uart = g.connect(g.uart_path, deadline, "UART socket")
        g.qmp = g.connect(g.qmp_path, deadline, "QMP socket")
        g.qmp_read(); g.qmp_cmd("qmp_capabilities")
        while time.time() < deadline:
            if g.run("true", settle=2)[1] == 0: break
        else:
            raise RuntimeError("serial debug shell did not answer")
        say(f"cpu={a.cpu} smp={a.smp} shell ready")
        out, rc = g.run("mkdir -p /mnt/xs && mount -t 9p -o trans=virtio,version=9P2000.L,msize=131096 xstate /mnt/xs "
                        "&& rm -rf /tmp/xs && cp -r /mnt/xs /tmp/xs && chmod -R a+rX /tmp/xs && umount /mnt/xs")
        if rc != 0: raise RuntimeError("9p share copy failed:\n" + out[-2000:])
        out, rc = g.run("grep -m1 'model name' /proc/cpuinfo; grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\\n' "
                        "| grep -cE 'avx512|pku'; nproc; cat /proc/sys/debug/exception-trace", settle=15)
        say("guest cpu:\n" + out.strip()[-600:])
        out, rc = g.run(f"runuser -u oxide -- /tmp/xs/xstate-preserve {a.probe_secs}", settle=a.probe_secs + 60)
        probe = [l for l in out.splitlines() if l.startswith("xstate-preserve:")]
        say("probe:\n" + "\n".join(probe))
        result["probe"] = probe
        if rc != 0: ok = False
        for extra in a.probe:
            out, rc = g.run(f"runuser -u oxide -- /tmp/xs/{extra}", settle=120)
            lines = [l for l in out.splitlines() if l.startswith(extra.split()[0] + ":")]
            say(f"probe {extra} rc={rc}:\n" + "\n".join(lines))
            result.setdefault("extra", {})[extra] = {"rc": rc, "lines": lines}
            if rc != 0: ok = False
        while time.time() < deadline:
            out, rc = g.run("systemctl is-active graphical.target; pidof gnome-shell; "
                            "test -S /run/user/1000/wayland-0", settle=5)
            if rc == 0 and re.search(r"\r?\n[0-9]+[ 0-9]*\r?\n", out): break
            time.sleep(3)
        else:
            raise RuntimeError("GNOME Wayland session did not become ready")
        say("GNOME ready; settling 20 s"); g.pump(20)
        urls = a.url + ["file:///tmp/xs/index.html"]  # first tab is the selected one
        out, _ = g.run("cat /proc/sys/kernel/core_pattern; command -v coredumpctl; (ulimit -c unlimited; runuser -u oxide -- sh -c 'ulimit -c')", settle=10)
        say("core handling:\n" + out.strip()[-400:])
        launches, crashed_screen, seen_text = [], False, ""
        for k in range(a.launches):
            out, rc = g.run(f"rm -rf /tmp/oxs-profile; runuser -u oxide -- mkdir -p /tmp/oxs-profile; "
                            f"(ulimit -c unlimited; runuser -u oxide -- env {FIREFOX_ENV} firefox --new-instance --profile /tmp/oxs-profile "
                            f"{' '.join(urls)}; echo OXS-FFEXIT=$?) >/tmp/oxs-firefox-{k}.log 2>&1 & true")
            if rc != 0: raise RuntimeError("Firefox launch failed")
            start, n = time.time(), 0
            while time.time() - start < a.watch:
                g.pump(10); n += 1
                if n == 3 and a.url:
                    # Autoplay with sound is blocked; `k` is the player's play/pause key.
                    g.qmp_cmd("send-key", {"keys": [{"type": "qcode", "data": "k"}]})
                path, digest, text = g.shot(f"l{k}-ff{n:02d}")
                low = text.lower()
                if "oxide xstate page" in low or "jit iter" in low: seen_text = "page"
                if any(t in low for t in CRASH_TEXT): crashed_screen = True
                out, _ = g.run(f"ps -u oxide -o pid=,comm= | grep -ciE 'firefox|web co|rdd|gpu|socket|utility'; "
                               f"grep -h OXS-FFEXIT /tmp/oxs-firefox-{k}.log", settle=10)
                procs = re.findall(r"^\s*([0-9]+)\s*$", out, re.M)
                exited = re.search(r"OXS-FFEXIT=([0-9]+)", out)
                say(f"launch={k} t={int(time.time() - start)}s screen={digest} page={seen_text or '-'} "
                    f"ff_procs={procs[-1] if procs else '?'} crash_text={crashed_screen}"
                    f"{' exit=' + exited.group(1) if exited else ''}")
                if exited: break
            out, _ = g.run(f"tail -n 25 /tmp/oxs-firefox-{k}.log", settle=15)
            code = re.search(r"OXS-FFEXIT=([0-9]+)", out)
            launches.append(int(code.group(1)) if code else None)
            say(f"launch={k} log tail:\n" + out[-3000:])
            g.run("pkill -u oxide firefox; sleep 3; pkill -9 -u oxide firefox; true", settle=20)
        out, _ = g.run("coredumpctl --no-pager list 2>&1 | tail -n 10; "
                       "journalctl -b --no-pager -o cat -t systemd-coredump 2>&1 | grep -vE '^ +#([4-9]|[1-9][0-9]) ' | head -n 400; "
                       "journalctl -b --no-pager | grep -iE 'firefox|segfault|crash|dumped core' | tail -n 30", settle=90)
        say("core + journal:\n" + out[-40000:])
        log = ANSI.sub("", g.buf.decode("utf-8", "replace"))
        fatal = FATAL.findall(log)
        # 128+SIGSEGV etc.: a launch that ended on a signal while being watched.
        died = [c for c in launches if c is not None and c >= 128]
        result.update(fatal=fatal, crash_screen=crashed_screen, page=seen_text, launches=launches)
        say(f"launch exits={launches}")
        if fatal or crashed_screen or died: ok = False
        for f in fatal: say(f"FATAL {f}")
        if KFAULT.search(log): ok = False; say(f"kernel fault: {KFAULT.search(log).group(0)}")
    except (OSError, RuntimeError, socket.timeout, json.JSONDecodeError) as exc:
        ok = False; result["error"] = str(exc); say(f"FAIL — {exc}")
    finally:
        g.close()
    with open(os.path.join(a.out, f"{g.tag}.result.json"), "w") as f: json.dump(result, f, indent=1)
    say(f"{'PASS' if ok else 'FAIL'} (logs {a.out}/{g.tag}.*)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
