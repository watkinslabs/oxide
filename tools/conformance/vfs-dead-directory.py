#!/usr/bin/env python3
"""Run unchanged on Linux and Oxide; exercise real directory descriptors."""
import ctypes
import errno
import json
import os
import sys
import tempfile

libc = ctypes.CDLL(None, use_errno=True)
libc.getdents64.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
libc.getdents64.restype = ctypes.c_ssize_t
libc.renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                           ctypes.c_char_p, ctypes.c_uint)
libc.renameat2.restype = ctypes.c_int
AT_FDCWD = -100
RENAME_EXCHANGE = 2
results = []


def check(label, actual, expected):
    results.append(dict(case=label, actual=actual, expected=expected,
                        passed=actual == expected))


def enumerate_fd(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    buf = ctypes.create_string_buffer(4096)
    ctypes.set_errno(0)
    n = libc.getdents64(fd, buf, len(buf))
    return -ctypes.get_errno() if n < 0 else int(n > 0)


def removed(label, fd):
    check(label + '/getdents64', enumerate_fd(fd), -errno.ENOENT)
    check(label + '/nlink', os.fstat(fd).st_nlink, 0)
    try:
        child = os.open('new', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
                        dir_fd=fd)
    except OSError as exc:
        observed = exc.errno
    else:
        os.close(child)
        os.unlink('new', dir_fd=fd)
        observed = 0
    check(label + '/createat', observed, errno.ENOENT)


def probe(base):
    with tempfile.TemporaryDirectory(prefix='oxide-dir-contract-', dir=base) as root:
        a, b = root + '/a', root + '/b'
        os.mkdir(a)
        fd = os.open(a, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.mkdir(a + '/child')
            try:
                os.rmdir(a)
            except OSError as exc:
                check(base + '/failed-rmdir', exc.errno, errno.ENOTEMPTY)
            else:
                check(base + '/failed-rmdir', 0, errno.ENOTEMPTY)
            check(base + '/failed-rmdir/live', enumerate_fd(fd), 1)
            os.rmdir(a + '/child')
            os.rmdir(a)
            removed(base + '/rmdir', fd)
        finally:
            os.close(fd)
        os.mkdir(a)
        os.mkdir(b)
        fd = os.open(b, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.rename(a, b)
            removed(base + '/rename-victim', fd)
        finally:
            os.close(fd)
        os.mkdir(a)
        fds = [os.open(p, os.O_RDONLY | os.O_DIRECTORY) for p in (a, b)]
        try:
            rc = libc.renameat2(AT_FDCWD, os.fsencode(a), AT_FDCWD,
                                os.fsencode(b), RENAME_EXCHANGE)
            check(base + '/exchange', rc, 0)
            for i, fd in enumerate(fds):
                check(base + '/exchange/live-' + str(i), enumerate_fd(fd), 1)
        finally:
            for fd in fds:
                os.close(fd)


for base in sys.argv[1:] or ['/tmp']:
    probe(base)
print(json.dumps(results, sort_keys=True))
sys.exit(any(not row['passed'] for row in results))
