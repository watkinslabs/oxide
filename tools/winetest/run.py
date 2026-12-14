#!/usr/bin/env python3
"""`make winetest-x86`: Wine conformance-test matrix, oxide vs stock Wine.

1. Build the Wine tree (64-bit, tests on) once into $WINETEST_BUILD; reused
   while its outputs exist. The same tree is the baseline runtime.
2. Inventory units (`xtask winetest-units`).
3. Baseline: every unit under the stock build on this host, headless (Xvfb),
   one prefix per module, $WINETEST_PARALLEL modules at a time.
4. Oxide: ONE headless boot of the gnome image with the Windows layout
   staged; the executables, manifest and guest scripts reach the guest over a
   9p host share and results are written back to it. The executables start
   as native PE processes from the debug shell (no loader, no binfmt rule).
5. Report (`xtask winetest-report`).

Each phase can be skipped when its result directory already holds a complete
run (WINETEST_REUSE_BASELINE=1, WINETEST_REUSE_OXIDE=1).
"""
import concurrent.futures as cf
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OXIDE = ROOT.parent
ENV = os.environ
ACCEPTANCE = ENV.get("WINETEST_ACCEPTANCE") == "1"
SRC = Path(ENV.get("WINETEST_SRC", OXIDE / "windows_reference/wine-source"))
BUILD = Path(ENV.get("WINETEST_BUILD", OXIDE / "lane-scratch/winetest/wine-build"))
OUT = Path(ENV.get("WINETEST_OUT", OXIDE / "lane-scratch/winetest" / ("acceptance" if ACCEPTANCE else "run")))
MODULES = ENV.get("WINETEST_MODULES", "ntdll,kernel32,kernelbase,advapi32,user32,gdi32,ole32,oleaut32,shell32,comctl32,comdlg32,rpcrt4,shlwapi,msvcrt,ucrtbase,version")
UNIT_TIMEOUT = int(ENV.get("WINETEST_UNIT_TIMEOUT", "120"))
# Per-unit deadline = clamp(DEADLINE_SCALE * stock-Wine seconds + DEADLINE_SLACK,
# DEADLINE_FLOOR, UNIT_TIMEOUT): a hung unit costs ~30 s, not the full ceiling.
DEADLINE_FLOOR = int(ENV.get("WINETEST_DEADLINE_FLOOR", "30"))
DEADLINE_SCALE, DEADLINE_SLACK = 3, 20
BASELINE_TIMES = ROOT / "tools/winetest/baseline-times.tsv"
PARALLEL = int(ENV.get("WINETEST_PARALLEL", "4"))
JOBS = ENV.get("WINETEST_JOBS", str(os.cpu_count() or 8))
REPORT = Path(ENV.get("WINETEST_REPORT", OUT / "report.md" if ACCEPTANCE else ROOT / "scratch/winetest-matrix.md"))
BUILD_ID = ENV.get("WINETEST_BUILD_ID", "winetest")
# Optional `module:unit,...` subset of the inventory; empty runs every unit.
UNITS = ENV.get("WINETEST_UNITS", "")
# Focused userspace probes (`tools/winetest/probes/<name>.c`, comma list of
# names): each is built once and runs as unit `probe:<name>` on both sides.
PROBES = [p for p in ENV.get("WINETEST_PROBES", "").split(",") if p]
PROBE = "probe"
# `module:unit,...` whose passing checks also print, locating a crash between
# two checks; the units' own deadlines still apply.
REPORT_SUCCESS = ENV.get("WINETEST_REPORT_SUCCESS", "")
# Debug-channel specification every guest unit runs with (stock runs stay quiet).
WINEDEBUG = ENV.get("WINETEST_WINEDEBUG", "-all")
# Stock-Wine prefix overrides. The default disables the .NET and HTML add-ons
# so a host without them never opens an install dialog; set it empty to
# baseline mscoree/mshtml units against a host that has the add-ons.
BASELINE_OVERRIDES = ENV.get("WINETEST_BASELINE_DLLOVERRIDES", "mscoree,mshtml=")
SMP = ENV.get("WINETEST_SMP", "4")
MEM = ENV.get("WINETEST_MEM", "6G")
SESSION_WAIT = int(ENV.get("WINETEST_SESSION_WAIT", "300"))
BOOT_TIMEOUT = int(ENV.get("WINETEST_BOOT_TIMEOUT", "900"))
SHUTDOWN_TIMEOUT = 60
# Debug-shell command run after the units and before system_powerdown, its
# output kept in uart.log: guest state the shutdown depends on.
PRE_POWERDOWN = ENV.get("WINETEST_PRE_POWERDOWN", "")
PRE_POWERDOWN_TIMEOUT = 60.0
PRE_POWERDOWN_DONE = b"PRE-POWERDOWN-DONE"
MINGW_CC = ENV.get("WINETEST_MINGW_CC", "x86_64-w64-mingw32-gcc")
TAG = "winetest"
PROMPT = b"sh-5.2#"
FAULT = (b"[PANIC] halted", b"[FAULT]", b"[BADSTACK]", b"[BUG]")


def log(msg):
    print(f"winetest: {msg}", flush=True)


def die(msg):
    log(f"FAIL — {msg}")
    sys.exit(1)


def xtask(*args, env=None):
    r = subprocess.run(["cargo", "run", "--quiet", "-p", "xtask", "--", *args], cwd=ROOT, env=env)
    if r.returncode:
        die(f"xtask {args[0]} exited {r.returncode}")


def built_modules(build):
    """Wine generates a testlist for each DLL and program. xtask checks its PE exists."""
    dlls = sorted(p.parents[1].name for p in (build / "dlls").glob("*/tests/testlist.c"))
    programs = sorted(p.parents[1].name + ".exe" for p in (build / "programs").glob("*/tests/testlist.c"))
    if not dlls or not programs:
        die("full acceptance needs both DLL and program test lists")
    return dlls + programs


def modules():
    return [m for m in MODULES.split(",") if m] + ([PROBE] if PROBES else [])


def test_exe(m, exe):
    """Host path of one unit's executable."""
    if m == PROBE:
        return OUT / "probes" / exe
    folder = BUILD / "programs" / m[:-4] if m.endswith(".exe") and m != "ntoskrnl.exe" else BUILD / "dlls" / m
    return folder / "tests" / "x86_64-windows" / exe


def build_probes():
    """Compile every requested probe; answer its unit rows."""
    (OUT / "probes").mkdir(parents=True, exist_ok=True)
    rows = []
    for name in PROBES:
        src = ROOT / "tools/winetest/probes" / f"{name}.c"
        if subprocess.run([MINGW_CC, "-O2", "-o", str(OUT / "probes" / f"{name}.exe"), str(src),
                           "-lcomctl32", "-lgdi32", "-luser32", "-ladvapi32", "-lole32", "-lwindowscodecs"]).returncode:
            die(f"cannot build probe {src}")
        rows.append(f"{PROBE}\t{name}.exe\t{name}\n")
    return "".join(rows)


def build_wine():
    BUILD.mkdir(parents=True, exist_ok=True)
    if not (BUILD / "Makefile").is_file():
        log(f"configure {BUILD}")
        with open(BUILD / "configure.log", "wb") as f:
            if subprocess.run([str(SRC / "configure"), "--enable-win64", "--with-mingw=clang", "--disable-win16"],
                              cwd=BUILD, stdout=f, stderr=subprocess.STDOUT).returncode:
                die(f"configure failed; see {BUILD}/configure.log")
    # The whole tree: the baseline runs these binaries, and the incremental
    # build is a no-op once done.
    log(f"build {BUILD} (-j{JOBS})")
    with open(BUILD / "build.log", "ab") as f:
        if subprocess.run(["make", f"-j{JOBS}"], cwd=BUILD, stdout=f, stderr=subprocess.STDOUT).returncode:
            die(f"Wine build failed; see {BUILD}/build.log")


def unit_deadlines(times_text, floor=None, ceiling=None):
    """`module\tunit\tseconds` rows -> {(module, unit): deadline seconds}."""
    floor = DEADLINE_FLOOR if floor is None else floor
    ceiling = UNIT_TIMEOUT if ceiling is None else ceiling
    out = {}
    for line in times_text.splitlines():
        f = line.split("\t")
        if len(f) < 3 or not f[2].strip().isdigit(): continue
        out[(f[0], f[1])] = max(floor, min(ceiling, DEADLINE_SCALE * int(f[2]) + DEADLINE_SLACK))
    return out


def deadlines_text():
    """Deadlines from the freshest complete baseline timing (this run's, else the checked-in table)."""
    b = OUT / "baseline"
    if results_complete(b):
        times = "".join(f"{r[0]}\t{r[1]}\t{r[3]}\n" for r in (l.split("\t") for l in (b / "results.tsv").read_text().splitlines()) if len(r) >= 4)
    else:
        times = BASELINE_TIMES.read_text() if BASELINE_TIMES.is_file() else ""
    return "".join(f"{m}\t{u}\t{d}\n" for (m, u), d in sorted(unit_deadlines(times).items()))


def results_complete(d):
    units = (d / "units.tsv").read_text().splitlines() if (d / "units.tsv").is_file() else []
    rows = (d / "results.tsv").read_text().splitlines() if (d / "results.tsv").is_file() else []
    if any(line.count("\t") != 2 for line in units):
        return False
    expected = {(m, u) for m, _, u in (line.split("\t") for line in units) if m and u}
    observed = {(r[0], r[1]) for r in (l.split("\t") for l in rows)
                if len(r) == 4 and r[2].lstrip("-").isdigit() and r[3].isdigit()}
    return bool(expected) and len(units) == len(expected) == len(rows) and observed == expected


def baseline(units_tsv):
    out = OUT / "baseline"
    if ENV.get("WINETEST_REUSE_BASELINE") == "1" and results_complete(out):
        log(f"baseline reused from {out}")
        return
    shutil.rmtree(out, ignore_errors=True)
    (out / "logs").mkdir(parents=True)
    shutil.copy(units_tsv, out / "units.tsv")
    rows = [l.split("\t") for l in units_tsv.read_text().splitlines()]
    disp = f":{90 + os.getpid() % 100}"
    xvfb = subprocess.Popen(["Xvfb", disp, "-screen", "0", "1280x1024x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wine = str(BUILD / "wine")

    def run_module(m):
        selected = [r for r in rows if r[0] == m]
        if not selected:
            return m, ""
        if Path(m).name != m or m in (".", ".."):
            die(f"invalid module name {m!r}")
        prefix = out / "prefixes" / m
        prefix.mkdir(parents=True)
        env = dict(ENV, WINEPREFIX=str(prefix), DISPLAY=disp, WINEDEBUG="-all", WINETEST_INTERACTIVE="0",
                   WINEDLLOVERRIDES=BASELINE_OVERRIDES)
        subprocess.run([wine, "wineboot", "-i"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
        subprocess.run([str(BUILD / "server/wineserver"), "-w"], env=env, timeout=300)
        (out / "logs" / m).mkdir(parents=True, exist_ok=True)
        res = []
        for mod, exe, unit in selected:
            t0 = time.monotonic()
            with open(out / "logs" / m / f"{unit}.log", "wb") as f:
                rc = subprocess.run(["timeout", "--verbose", "-k", "5", str(UNIT_TIMEOUT), wine, str(test_exe(m, exe)), unit],
                                    env=env, cwd=prefix, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).returncode
            res.append(f"{m}\t{unit}\t{rc}\t{int(time.monotonic() - t0)}\n")
        subprocess.run([str(BUILD / "server/wineserver"), "-k"], env=env)
        # Reuse needs only logs and results. Wait for this module's server
        # before releasing its private drive, including on focused runs.
        subprocess.run([str(BUILD / "server/wineserver"), "-w"], env=env, check=True, timeout=300)
        shutil.rmtree(prefix)
        # Preserve completed modules if the host interrupts a long run.
        if ACCEPTANCE:
            (out / f"results-{m}.tsv").write_text("".join(res))
        log(f"baseline {m}: {len(res)} units")
        return m, "".join(res)

    try:
        with cf.ThreadPoolExecutor(PARALLEL) as pool:
            done = dict(pool.map(run_module, modules()))
    finally:
        xvfb.terminate()
    (out / "results.tsv").write_text("".join(done[m] for m in modules()))


def qmp(path, cmd):
    """Run one QMP command; raise unless QEMU answers it with `return`.
    Asynchronous event lines (system_powerdown emits POWERDOWN) may arrive
    before the reply and are skipped."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(str(path))
    f = s.makefile("rb")
    f.readline()
    try:
        for c in ({"execute": "qmp_capabilities"}, {"execute": cmd}):
            s.sendall(json.dumps(c).encode() + b"\n")
            while True:
                line = f.readline()
                if not line:
                    raise RuntimeError(f"QMP {cmd}: connection closed")
                msg = json.loads(line)
                if "event" in msg:
                    continue
                if "return" not in msg:
                    raise RuntimeError(f"QMP {c['execute']} rejected: {line!r}")
                break
    finally:
        f.close()
        s.close()


def image_env(environ):
    """Environment for `xtask image`. The root disk is always staged through
    xtask's finalized-rootfs cache, keyed on the content of every input it
    packs (`tools/rootfs-cache-key.py`): unchanged inputs reuse the finalized
    image, changed ones rebuild it. An existing namespace image is never
    reused on its own: it may predate the guest userspace the kernel expects."""
    env = dict(environ, OXIDE_WINDOWS_NOTEPAD_SMOKE="1", OXIDE_QUICKBOOT_PROFILE="gnome", OXIDE_SERIAL_SHELL="1",
               OXIDE_WINE_PROFILE=environ.get("OXIDE_WINE_PROFILE", "release"))
    env.pop("OXIDE_SKIP_ROOTFS", None)
    return env


def oxide(units_tsv):
    out_dir = OUT / "oxide"
    if ENV.get("WINETEST_REUSE_OXIDE") == "1" and results_complete(out_dir):
        log(f"oxide reused from {out_dir}")
        return True
    share = OUT / "share"
    shutil.rmtree(share, ignore_errors=True)
    (share / "bin").mkdir(parents=True)
    (share / "out").mkdir()
    for m in modules():
        if m == PROBE:
            for name in PROBES: shutil.copy(test_exe(m, f"{name}.exe"), share / "bin")
        else:
            shutil.copy(test_exe(m, f"{m}_test.exe"), share / "bin")
    # The unit runner: hands each unit its log as standard output/error (a
    # shell-started PE has no standard handles bound to Unix descriptors).
    if subprocess.run([MINGW_CC, "-O2", "-o", str(share / "bin/wtrun.exe"), str(ROOT / "tools/winetest/wtrun.c")]).returncode:
        die("cannot build wtrun.exe")
    shutil.copy(units_tsv, share / "units.tsv")
    for s in ("guest-run.sh", "guest-module.sh"):
        shutil.copy(ROOT / "tools/winetest" / s, share / s)
    (share / "guest-config.sh").write_text(f"T={UNIT_TIMEOUT}\nP={PARALLEL}\nSESSION_WAIT={SESSION_WAIT}\nR={REPORT_SUCCESS}\nD='{WINEDEBUG}'\n")
    (share / "deadlines.tsv").write_text(deadlines_text())
    os.chmod(share, 0o777)
    os.chmod(share / "out", 0o777)

    env = image_env(ENV)
    log("prepare image")
    features = ENV.get("WINETEST_KERNEL_FEATURES", "")
    xtask("image", "--arch", "x86_64", "--id", BUILD_ID, *(["--features", features] if features else []), env=env)

    run = OUT / "boot"
    run.mkdir(parents=True, exist_ok=True)
    uart_p, qmp_p, uart_log = run / "uart.sock", run / "qmp.sock", run / "uart.log"
    for p in (uart_p, qmp_p):
        p.unlink(missing_ok=True)
    qenv = dict(env, OXIDE_QEMU_HEADLESS="1", OXIDE_QEMU_UART_SOCK=str(uart_p), OXIDE_QEMU_QMP_SOCK=str(qmp_p),
                OXIDE_QEMU_9P_SHARE=str(share), OXIDE_QEMU_9P_TAG=TAG, OXIDE_QEMU_MEMORY=MEM)
    qlog = open(run / "qemu.log", "wb")
    qemu = subprocess.Popen(["cargo", "run", "--quiet", "-p", "xtask", "--", "grub", "--arch", "x86_64", "--smp", SMP,
                             "--id", BUILD_ID, "--run-existing"], cwd=ROOT, env=qenv, stdin=subprocess.DEVNULL,
                            stdout=qlog, stderr=subprocess.STDOUT, start_new_session=True)
    log(f"boot launcher pid={qemu.pid} (process group); uart log {uart_log}")
    read = None
    interrupted = False
    try:
        read = drive(qemu, uart_p, uart_log, share)
    except (SystemExit, OSError) as error:
        log(f"guest interrupted ({error}), preserving partial results")
        interrupted = True
    finally:
        try:
            if qemu.poll() is None:
                qmp(qmp_p, "system_powerdown")
                t0 = time.monotonic()
                # Keep recording the serial console: the shutdown is part of the run.
                while qemu.poll() is None and time.monotonic() - t0 < SHUTDOWN_TIMEOUT:
                    read() if read else time.sleep(0.5)
                if qemu.poll() is None:
                    log(f"powerdown failed: guest still running {SHUTDOWN_TIMEOUT}s after system_powerdown")
                else:
                    log(f"shutdown=powered-off after {time.monotonic() - t0:.1f}s")
        except Exception as e:  # noqa: BLE001 — any failure ends in the kill below
            log(f"powerdown failed: {e}")
        if qemu.poll() is None:
            os.killpg(qemu.pid, 9)
            qemu.wait()
            log("shutdown=killed")
    shutil.rmtree(out_dir, ignore_errors=True)
    shutil.copytree(share / "out", out_dir)
    shutil.copy(units_tsv, out_dir / "units.tsv")
    (out_dir / "results.tsv").write_text("".join((out_dir / f"results-{m}.tsv").read_text()
                                                 for m in modules() if (out_dir / f"results-{m}.tsv").is_file()))
    return not interrupted and (out_dir / "DONE").is_file()


# After a fault token, the rest of the dump (vector label, rip, registers,
# stack name) is still being written: keep reading until the serial line has
# been quiet this long, at most FAULT_DRAIN_CAP seconds in all.
FAULT_DRAIN_QUIET = 3.0
FAULT_DRAIN_CAP = 30.0


def drain_after_fault(read, now=time.monotonic, quiet=FAULT_DRAIN_QUIET, cap=FAULT_DRAIN_CAP):
    """Call read() (bytes, b"" when nothing arrived within its own timeout)
    until `quiet` seconds pass with no data or `cap` seconds in all."""
    start = last = now()
    while True:
        t = now()
        if t - last >= quiet or t - start >= cap:
            return
        if read():
            last = now()


def pre_powerdown(read, send, buf, cmd, now=time.monotonic, timeout=PRE_POWERDOWN_TIMEOUT):
    """Run `cmd` in the debug shell and read until its end marker or the
    timeout. The marker is split in the sent line so the echo never matches."""
    if not cmd:
        return False
    start = len(buf)
    half = len(PRE_POWERDOWN_DONE) // 2
    send(cmd.encode() + b"; echo " + PRE_POWERDOWN_DONE[:half] + b"''" + PRE_POWERDOWN_DONE[half:])
    t0 = now()
    while PRE_POWERDOWN_DONE not in buf[start:]:
        if now() - t0 > timeout:
            return False
        read()
    return True


def drive(qemu, uart_p, uart_log, share):
    """Boot to the debug shell, run the guest runner, and return the serial
    reader so the caller keeps logging through shutdown."""
    deadline = time.monotonic() + BOOT_TIMEOUT
    while not uart_p.exists():
        if qemu.poll() is not None or time.monotonic() > deadline:
            die("QEMU never opened its UART socket")
        time.sleep(0.5)
    uart = socket.socket(socket.AF_UNIX)
    for _ in range(40):
        try:
            uart.connect(str(uart_p))
            break
        except OSError:
            time.sleep(0.5)
    uart.settimeout(0.5)
    buf = bytearray()
    lf = open(uart_log, "wb", buffering=0)

    def read():
        try:
            d = uart.recv(65536)
        except socket.timeout:
            return b""
        if d:
            buf.extend(d)
            lf.write(d)
        return d

    def pump():
        read()
        if any(f in buf for f in FAULT):
            drain_after_fault(read)
            die(f"kernel fault on the serial log; see {uart_log}")

    def send(line):
        for i in range(0, len(line), 16):
            uart.sendall(line[i:i + 16])
            time.sleep(0.05)
        uart.sendall(b"\n")

    while PROMPT not in buf:
        if qemu.poll() is not None or time.monotonic() > deadline:
            die(f"no debug-shell prompt; see {uart_log}")
        pump()
    log("debug shell up")
    time.sleep(2)
    send(b"mkdir -p /mnt/wt && mount -t 9p -o trans=virtio,version=9P2000.L,msize=131096 " + TAG.encode() +
         b" /mnt/wt && { setsid sh /mnt/wt/guest-run.sh > /mnt/wt/out/guest-run.log 2>&1 < /dev/null & } && echo WT-STAR''TED")
    t_mount = time.monotonic() + 60
    while b"WT-STARTED" not in buf:
        if time.monotonic() > t_mount:
            die(f"guest runner did not start; see {uart_log}")
        pump()
    units = len((share / "units.tsv").read_text().splitlines())
    n_mod = len(modules())
    # Worst case every unit times out, modules run $PARALLEL at a time.
    budget = SESSION_WAIT + 120 + (units * (UNIT_TIMEOUT + 10)) // max(1, min(PARALLEL, n_mod))
    end = time.monotonic() + budget
    log(f"runner started: {units} units, budget {budget}s")
    last = -1
    while not (share / "out/DONE").exists():
        error = share / "out/ERROR"
        if error.exists():
            die(f"guest runner failed: {error.read_text().strip()}. See {share / 'out/guest-run.log'}")
        if qemu.poll() is not None:
            log("guest exited before the runner finished")
            return read
        if time.monotonic() > end:
            log("run budget exhausted; collecting partial results")
            return read
        pump()
        n = sum(len(p.read_text().splitlines()) for p in (share / "out").glob("results-*.tsv"))
        if n != last and n % 10 == 0:
            log(f"progress {n}/{units}")
        last = n
    log("runner done")
    if PRE_POWERDOWN:
        log(f"pre-powerdown: {'done' if pre_powerdown(read, send, buf, PRE_POWERDOWN) else 'timed out'}")
    return read


def main():
    global MODULES
    if ACCEPTANCE and (UNITS or PROBES or ENV.get("WINETEST_MODULES") or
                       any(ENV.get("WINETEST_REUSE_" + side) == "1" for side in ("OXIDE", "BASELINE"))):
        die("acceptance requires a fresh full run. Use winetest-x86 for selected units or reuse")
    OUT.mkdir(parents=True, exist_ok=True)
    build_wine()
    if ACCEPTANCE:
        MODULES = ",".join(built_modules(BUILD))
    units_tsv = OUT / "units.tsv"
    xtask("winetest-units", "--build", str(BUILD), "--modules", MODULES, "--out", str(units_tsv))
    if UNITS:
        want = set(UNITS.split(","))
        rows = [r for r in units_tsv.read_text().splitlines() if f"{r.split(chr(9))[0]}:{r.split(chr(9))[-1]}" in want]
        units_tsv.write_text("".join(r + "\n" for r in rows))
    if PROBES:
        units_tsv.write_text(units_tsv.read_text() + build_probes())
    if ACCEPTANCE:
        # A full graphics baseline can compete with the VM for host memory.
        # Finish the VM first so a baseline failure leaves the guest data intact.
        # The report and deadlines must never use a previous run's results.
        (OUT / "baseline/results.tsv").unlink(missing_ok=True)
        finished = oxide(units_tsv)
        if finished:
            baseline(units_tsv)
        else:
            log("interrupted guest, skipping the host comparison")
    else:
        with cf.ThreadPoolExecutor(2) as pool:
            b = pool.submit(baseline, units_tsv)
            o = pool.submit(oxide, units_tsv)
            finished = o.result()
            b.result()
    complete = finished and all(results_complete(OUT / side) for side in ("oxide", "baseline"))
    ver = (SRC / "VERSION").read_text().strip() if (SRC / "VERSION").is_file() else "Wine"
    status = (f"{'MEASURED' if complete else 'PARTIAL'} {time.strftime('%Y-%m-%d')}. Suite: Wine conformance tests ({ver}), x86_64 PE, per-unit timeout {UNIT_TIMEOUT}s, "
              f"{PARALLEL} modules in parallel. oxide = one headless gnome boot, native PE start; baseline = same build on host Linux (Xvfb). "
              f"Raw logs: {OUT}.")
    if ACCEPTANCE:
        session = OUT / "oxide/session.txt"
        desktop = session.is_file() and "display=active " in session.read_text()
        status += f" Desktop active = {desktop}."
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    xtask("winetest-report", "--oxide", str(OUT / "oxide"), "--baseline", str(OUT / "baseline"), "--out", str(REPORT), "--status", status,
          *(["--require-pass"] if ACCEPTANCE else []))
    if not finished or (ACCEPTANCE and (not complete or not desktop)):
        die("guest interrupted or acceptance evidence incomplete")


if __name__ == "__main__":
    main()
