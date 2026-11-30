#!/usr/bin/env python3
"""Check user dispositions and, when requested, permanent kernel-worker signals."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

results = []


def check(case, actual, expected):
    results.append(dict(case=case, actual=actual, expected=expected,
                        passed=actual == expected))


check('user-default-term', subprocess.run(
    ['/bin/sh', '-c', 'kill -TERM $$; exit 42']).returncode, -signal.SIGTERM)
old = signal.signal(signal.SIGUSR1, signal.SIG_IGN)
try:
    check('exec-preserves-user-ignore', subprocess.run(
        ['/bin/sh', '-c', 'kill -USR1 $$; exit 42']).returncode, 42)
finally:
    signal.signal(signal.SIGUSR1, old)

if '--workers' in sys.argv:
    workers = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            comm = (proc / 'comm').read_text().strip()
            if comm not in ('ksoftirqd', 'khelper'):
                continue
            status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines()
                          if ':' in line)
            if status.get('Kthread', '').strip() != '1':
                continue
            stat = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
            # After comm, index 0 is field 3 (state); field 9 is task flags.
            check(comm + '/' + proc.name + '/identity', int(stat[6]) & 0x00200000,
                  0x00200000)
            workers.append(proc)
        except FileNotFoundError:
            continue
    check('permanent-workers-present', bool(workers), True)
    for proc in workers:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            os.kill(int(proc.name), sig)
        status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines()
                      if ':' in line)
        pending = int(status['SigPnd'].strip(), 16) | int(status['ShdPnd'].strip(), 16)
        check(proc.name + '/ignored-term-kill', pending &
              ((1 << (signal.SIGTERM - 1)) | (1 << (signal.SIGKILL - 1))), 0)

print(json.dumps(results, sort_keys=True))
sys.exit(any(not row['passed'] for row in results))
