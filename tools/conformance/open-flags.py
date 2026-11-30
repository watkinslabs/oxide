#!/usr/bin/env python3
"""Architecture-native open and fcntl contract; run unchanged in either OS."""
import errno
import fcntl
import json
import os
import platform
import sys
import tempfile

arch = platform.machine()
largefile = {'aarch64': 0o400000, 'x86_64': 0o100000}[arch]
results = []


def check(case, actual, expected):
    results.append(dict(case=case, actual=actual, expected=expected,
                        passed=actual == expected))


def open_errno(path, flags):
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        return exc.errno
    os.close(fd)
    return 0


for base in sys.argv[1:] or ['/tmp']:
    with tempfile.TemporaryDirectory(prefix='oxide-open-contract-', dir=base) as root:
        regular = root + '/file'
        with open(regular, 'wb') as stream:
            stream.write(b'open-flag-control')
        os.symlink('file', root + '/link')
        check(base + '/directory-type', open_errno(regular, os.O_RDONLY | os.O_DIRECTORY),
              errno.ENOTDIR)
        check(base + '/nofollow', open_errno(root + '/link', os.O_RDONLY | os.O_NOFOLLOW),
              errno.ELOOP)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            check(base + '/directory-not-direct', flags & os.O_DIRECT, 0)
            check(base + '/directory-largefile', flags & largefile, largefile)
        finally:
            os.close(fd)
        check(base + '/tmpfile', open_errno(root, os.O_TMPFILE | os.O_RDWR), 0)
        # tmpfs can ignore direct I/O; exercise the storage path explicitly.
        if base != '/tmp':
            check(base + '/direct-open', open_errno(regular, os.O_RDWR | os.O_DIRECT), 0)
            fd = os.open(regular, os.O_RDWR)
            try:
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                check(base + '/regular-largefile', flags & largefile, largefile)
                fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_DIRECT)
                check(base + '/set-direct', fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_DIRECT,
                      os.O_DIRECT)
                fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_DIRECT)
                check(base + '/clear-direct', fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_DIRECT, 0)
            finally:
                os.close(fd)

print(json.dumps(dict(arch=arch, results=results), sort_keys=True))
sys.exit(any(not row['passed'] for row in results))
