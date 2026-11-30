#!/usr/bin/env python3
"""A waited child must have released its last writable mapped file."""
import ctypes
import errno
import json
import mmap
import os
import signal
import tempfile

MS_RDONLY = 1
MS_REMOUNT = 32
MNT_DETACH = 2
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong]
libc.mmap.restype = ctypes.c_void_p


def checked(result):
    if result != 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))


def run():
    directory = tempfile.mkdtemp(prefix="oxide-exit-mm-")
    target = os.fsencode(directory)
    child = None
    mounted = False
    pipes = []
    try:
        checked(libc.mount(b"none", target, b"tmpfs", 0, b"size=4m,mode=0700"))
        mounted = True
        ready_r, ready_w = os.pipe()
        exit_r, exit_w = os.pipe()
        pipes = [ready_r, ready_w, exit_r, exit_w]
        child = os.fork()
        if child == 0:
            try:
                os.close(ready_r)
                os.close(exit_w)
                path = directory + "/payload"
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                os.ftruncate(fd, mmap.PAGESIZE)
                address = libc.mmap(None, mmap.PAGESIZE, mmap.PROT_READ, mmap.MAP_PRIVATE, fd, 0)
                assert address != ctypes.c_void_p(-1).value
                os.unlink(path)
                os.close(fd)
                os.write(ready_w, b"R")
                assert os.read(exit_r, 1) == b"X"
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(ready_w)
        os.close(exit_r)
        pipes = [ready_r, exit_w]
        assert os.read(ready_r, 1) == b"R", "child setup failed"
        ctypes.set_errno(0)
        result = libc.mount(None, target, None, MS_REMOUNT | MS_RDONLY, None)
        assert result == -1 and ctypes.get_errno() == errno.EBUSY, "live child lost mapped writer"
        os.write(exit_w, b"X")
        _, status = os.waitpid(child, 0)
        child = None
        assert status == 0, status
        checked(libc.mount(None, target, None, MS_REMOUNT | MS_RDONLY, None))
        return {"passed": ["wait_completion_follows_mapped_writer_release"], "count": 1}
    finally:
        if child is not None and child > 0:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
        for fd in pipes:
            os.close(fd)
        if mounted:
            libc.umount2(target, MNT_DETACH)
        os.rmdir(directory)


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True), flush=True)
