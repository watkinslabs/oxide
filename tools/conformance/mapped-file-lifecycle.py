#!/usr/bin/env python3
"""Focused userspace checks for anonymous dentries and mapped mount lifetime."""
import ctypes
import errno
import json
import mmap
import os
import stat
import tempfile

MS_RDONLY = 1
MS_REMOUNT = 32
MNT_DETACH = 2
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong]
libc.mmap.restype = ctypes.c_void_p
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]


def checked(result, operation):
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, operation + ": " + os.strerror(error))


def run():
    directory = tempfile.mkdtemp(prefix="oxide-vma-")
    target = os.fsencode(directory)
    mounted = False
    mapping = None
    page = mmap.PAGESIZE
    size = 2 * page
    passed = []
    try:
        checked(libc.mount(b"none", target, b"tmpfs", 0, b"size=4m,mode=0700"), "mount tmpfs")
        mounted = True
        fd = os.open(directory, os.O_TMPFILE | os.O_RDWR, 0o600)
        try:
            info = os.fstat(fd)
            assert stat.S_ISREG(info.st_mode) and info.st_nlink == 0
            assert os.readlink("/proc/self/fd/" + str(fd)).rstrip("/") != directory
            assert os.write(fd, b"anonymous") == 9
            assert os.pread(fd, 9, 0) == b"anonymous"
            passed.append("tmpfile_dentry_and_io")
        finally:
            os.close(fd)
        path = directory + "/payload"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        data = b"a" * page + b"b" * page
        try:
            assert os.write(fd, data) == size
            mapping = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_PRIVATE, fd, 0)
            if mapping == ctypes.c_void_p(-1).value:
                raise OSError(ctypes.get_errno(), "mmap")
            os.unlink(path)
        finally:
            os.close(fd)
        ctypes.set_errno(0)
        result = libc.mount(None, target, None, MS_REMOUNT | MS_RDONLY, None)
        assert result == -1 and ctypes.get_errno() == errno.EBUSY, (result, ctypes.get_errno())
        passed.append("mapped_file_retains_mount_writer_after_fd_close")
        checked(libc.umount2(target, MNT_DETACH), "lazy detach")
        mounted = False
        checked(libc.munmap(mapping, page), "partial munmap")
        mapping += page
        size = page
        assert ctypes.string_at(mapping, page) == b"b" * page
        passed.append("untouched_page_fault_after_unlink_close_detach_partial_unmap")
        checked(libc.munmap(mapping, size), "final munmap")
        mapping = None
        return {"passed": passed, "count": len(passed)}
    finally:
        if mapping is not None:
            libc.munmap(mapping, size)
        if mounted:
            libc.umount2(target, MNT_DETACH)
        os.rmdir(directory)


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True), flush=True)
