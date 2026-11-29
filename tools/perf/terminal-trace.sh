#!/bin/sh
# Usage: terminal-trace.sh [--replay] {gnome|pty} DIRECTORY
# Each run uses a fresh session bus (GNOME) or a controlling PTY (bash only).
exec python3 - "$@" <<'PY'
import collections
import csv
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import termios
import time
import uuid

args = sys.argv[1:]
replay = args[:1] == ["--replay"]
if replay:
    args = args[1:]
if len(args) != 2 or args[0] not in ("gnome", "pty"):
    sys.exit("usage: terminal-trace.sh [--replay] {gnome|pty} DIRECTORY")
mode, directory = args
out = Path(directory).absolute()
os.umask(0o077)
raw = out / "strace.log"
rc = out / "bashrc"
if replay:
    match = re.search(r"^PS1=(OXIDE_READY_[0-9a-f]{32})$", rc.read_text(), re.MULTILINE)
    if not match:
        sys.exit("captured bashrc has no benchmark prompt")
    marker = match[1]
else:
    out.mkdir(parents=True, exist_ok=False)
    marker = "OXIDE_READY_" + uuid.uuid4().hex
    rc.write_text('[[ -r ~/.bashrc ]] && source ~/.bashrc\nPS1=' + marker + '\n')
shell = ["bash", "--noprofile", "--rcfile", str(rc), "-i"]
start_exe = "gnome-terminal" if mode == "gnome" else "bash"
cmd = ["dbus-run-session", "--", "gnome-terminal", "--wait", "--", *shell] if mode == "gnome" else shell
line_pat = re.compile(r"^(\d+)(?:<([^>]*)>)?\s+(\d+\.\d+) (.*)$")
call_pat = re.compile(r"^(\w+)\(")
resume_pat = re.compile(r"^<\.\.\. (\w+) resumed>")
exec_pat = re.compile(r'^execve\("([^"]+)"')
thread_parent = {}
foreground = set()
pending = {}
counts = collections.Counter()
executed = collections.defaultdict(set)
first = None

def take(line):
    global first
    match = line_pat.fullmatch(line)
    if not match:
        raise ValueError("unparsed trace line: " + line[:150])
    tid, comm, timestamp, body = match.groups()
    if body.startswith(("--- ", "+++ ")):
        return
    if body.startswith("<... "):
        resumed = resume_pat.match(body)
        if not resumed:
            raise ValueError("unrecognized syscall continuation: " + body[:150])
        name, prefix, started = pending.pop(tid)
        if name != resumed[1]:
            raise ValueError("mismatched syscall resumption")
        body = prefix + body[resumed.end():]
    else:
        call = call_pat.match(body)
        if not call:
            raise ValueError("unrecognized syscall: " + body[:150])
        name, started = call[1], timestamp
        if body.endswith("<unfinished ...>"):
            pending[tid] = (name, body.removesuffix(" <unfinished ...>"), started)
            return
    _, delimiter, result = body.rpartition(" = ")
    if not delimiter:
        raise ValueError("missing syscall result: " + body[:150])
    if name in ("clone", "clone3") and "CLONE_THREAD" in body and result[0].isdigit():
        thread_parent[int(re.match(r"\d+", result)[0])] = int(tid)
    if name == "ioctl" and "TIOCGPGRP" in body and result == "0":
        foreground.add(tid)
    if name == "execve" and result == "0":
        exe = Path(exec_pat.match(body)[1]).name
        executed[exe].add(tid)
        comm = exe
        if first is None and exe == start_exe:
            first = started
    if first is None:
        return
    if result.startswith("-1 "):
        outcome = result.split()[1]
    elif result.startswith("?"):
        outcome = result
    else:
        outcome = "ok"
    counts[(int(tid), comm or "(unknown)", name, outcome)] += 1
    if tid in executed["bash"] and tid in foreground and name == "write" and marker in body:
        prompt = re.fullmatch(r'write\(2, "[^"]*' + marker + r'[^"]*", (\d+)\)\s+= (\d+)', body)
        if prompt and prompt[1] == prompt[2]:
            return timestamp

def controlling_pty():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)

def drain_launcher(master, log):
    while True:
        try:
            chunk = os.read(master, 65536)
        except BlockingIOError:
            return
        if not chunk:
            return
        log.write(chunk)

def measure():
    env = dict(os.environ, LC_ALL="C.UTF-8")
    if mode == "gnome":
        if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
            raise ValueError("GNOME needs an active display")
        for key in ("GNOME_TERMINAL_SERVICE", "GNOME_TERMINAL_SCREEN", "DBUS_STARTER_ADDRESS", "DBUS_STARTER_BUS_TYPE"):
            env.pop(key, None)
    for prog in ["strace", *([cmd[0], "gnome-terminal"] if mode == "gnome" else []), "bash"]:
        if not shutil.which(prog):
            raise ValueError("missing executable: " + prog)
    limit = float(os.environ.get("TERMINAL_TRACE_TIMEOUT", "120"))
    deadline = time.monotonic() + limit
    master, slave = os.openpty()
    os.set_blocking(master, False)
    try:
        with (out / "launcher.log").open("wb") as log, raw.open("w+") as trace:
            proc = subprocess.Popen(["strace", "-f", "-Y", "-ttt", "-s", "160", "--kill-on-exit",
                                     "-o", str(raw), *cmd], stdin=slave, stdout=slave, stderr=slave,
                                    env=env, preexec_fn=controlling_pty)
            try:
                fragment = ""
                while time.monotonic() < deadline:
                    if raw.stat().st_size > 256 * 1024 * 1024:
                        raise ValueError("raw trace exceeded 256 MiB")
                    drain_launcher(master, log)
                    line = trace.readline()
                    if line:
                        fragment += line
                        if fragment.endswith("\n"):
                            stop = take(fragment.rstrip("\n"))
                            fragment = ""
                            if stop:
                                return stop
                    elif proc.poll() is not None:
                        raise ValueError("tracer exited before prompt, status " + str(proc.returncode))
                    else:
                        time.sleep(0.01)
                raise ValueError("timed out before traced bash prompt")
            finally:
                proc.kill()
                proc.wait()
                drain_launcher(master, log)
    finally:
        os.close(slave)
        os.close(master)

def replay_capture():
    with raw.open() as trace:
        for line in trace:
            stop = take(line.rstrip("\n"))
            if stop:
                return stop
    raise ValueError("trace ended before verified bash prompt")

prefix = "replayed-" if replay else ""
try:
    stop = replay_capture() if replay else measure()
    if mode == "gnome" and not executed["gnome-terminal-server"]:
        raise ValueError("missing successful traced GNOME server exec")
    with (out / "launcher.log").open("rb") as diagnostics:
        for line in diagnostics:
            if b"strace: " in line:
                raise ValueError("tracer diagnostic: " + line.strip().decode(errors="replace")[:240])
    with (out / (prefix + "syscalls.tsv")).open("w") as file:
        table = csv.writer(file, delimiter="\t", lineterminator="\n")
        table.writerow(("pid", "tid", "comm", "syscall", "result", "count"))
        for key, value in sorted(counts.items()):
            pid = key[0]
            while pid in thread_parent:
                pid = thread_parent[pid]
            table.writerow((pid, *key, value))
    summary = dict(status="ok", mode=mode, start_exec=first, prompt_write=stop, calls=sum(counts.values()),
                   execs={k: sorted(v) for k, v in executed.items() if v}, raw=str(raw))
except (OSError, ValueError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
    summary = dict(status="failed", mode=mode, error=str(exc), raw=str(raw))
(out / (prefix + "summary.json")).write_text(json.dumps(summary, sort_keys=True) + "\n")
print(json.dumps(summary, sort_keys=True), flush=True)
sys.exit(summary["status"] != "ok")
PY
