#!/usr/bin/env python3
"""Guest-only check. Pass a disposable ext4 device formatted with tune2fs -o bsdgroups."""
import ctypes
import os
import stat
import sys
import tempfile

libc = ctypes.CDLL(None, use_errno=True)
MS_REMOUNT = 32
PARENT_GID = 313


def checked(result):
    if result < 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))


def create_children(directory, inherited):
    expected = PARENT_GID if inherited else os.getegid()
    os.mkdir(directory)
    os.chown(directory, 0, PARENT_GID)
    regular = os.path.join(directory, 'file')
    with open(regular, 'xb') as file:
        assert os.fstat(file.fileno()).st_gid == expected
    fd = os.open(directory, os.O_TMPFILE | os.O_RDWR, 0o600)
    try:
        assert os.fstat(fd).st_gid == expected
    finally:
        os.close(fd)
    os.mkfifo(os.path.join(directory, 'fifo'))
    os.mkdir(os.path.join(directory, 'child'))
    os.symlink('file', os.path.join(directory, 'link'))
    for name in ('child', 'link', 'fifo'):
        assert os.lstat(os.path.join(directory, name)).st_gid == expected
    # A whiteout is a new inode in the source directory.
    a, b = (os.fsencode(os.path.join(directory, n)) for n in ('file', 'renamed'))
    checked(libc.renameat2(-100, a, -100, b, 4))
    assert stat.S_ISCHR(os.lstat(a).st_mode) and os.lstat(a).st_gid == expected
    os.chmod(directory, 0o2775)
    child = os.path.join(directory, 'sgid-child')
    os.mkdir(child)
    info = os.stat(child)
    assert info.st_gid == PARENT_GID
    assert bool(info.st_mode & stat.S_ISGID) == (not inherited)


def check(device):
    with tempfile.TemporaryDirectory() as mountpoint:
        dev, path = os.fsencode(device), os.fsencode(mountpoint)
        checked(libc.mount(dev, path, b'ext4', 0, b''))
        try:
            for name, options, inherited in [
                ('default', None, True), ('sysv', b'sysvgroups', False),
                ('bsd', b'bsdgroups', True), ('no', b'nogrpid', False), ('yes', b'grpid', True),
            ]:
                if options is not None:
                    checked(libc.mount(dev, path, b'ext4', MS_REMOUNT, options))
                create_children(os.path.join(mountpoint, name), inherited)
        finally:
            checked(libc.umount(path))
        checked(libc.mount(dev, path, b'ext4', 0, b'nogrpid'))
        try:
            for directory, gid in [('default', PARENT_GID), ('sysv', os.getegid()), ('yes', PARENT_GID)]:
                assert os.stat(os.path.join(mountpoint, directory, 'renamed')).st_gid == gid
        finally:
            checked(libc.umount(path))


if __name__ == '__main__':
    check(sys.argv[1])
    print('GROUP-INHERITANCE-OK', flush=True)
