#!/usr/bin/env python3
"""Exercise retained cwd/dirfd ownership and policy through real syscalls."""
import ctypes
import errno
import json
import os
import select
import signal
import tempfile

CLONE_NEWNS = 0x00020000
MS_RDONLY = 1
MS_REMOUNT = 32
MS_REC = 16384
MS_PRIVATE = 1 << 18
MNT_DETACH = 2
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.unshare.argtypes = [ctypes.c_int]


def checked(result):
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def expect_errno(code, action):
    try:
        action()
    except OSError as error:
        assert error.errno == code, (error.errno, code)
    else:
        raise AssertionError("operation unexpectedly succeeded")


def read_at(fd):
    file = os.open("saved", os.O_RDONLY, dir_fd=fd)
    try:
        assert os.read(file, 64) == b"retained path\n"
    finally:
        os.close(file)


def forked_cwd(fd, outside):
    command_r, command_w = os.pipe()
    result_r, result_w = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            os.close(command_w)
            os.close(result_r)
            os.close(fd)
            assert os.read(command_r, 1) == b"x"
            with open("saved", "rb") as file:
                assert file.read() == b"retained path\n"
            os.write(result_w, b"ok")
            os._exit(0)
        except BaseException:
            os._exit(1)
    os.close(command_r)
    os.close(result_w)
    waited = False
    try:
        os.close(fd)
        os.fchdir(outside)
        os.write(command_w, b"x")
        assert select.select([result_r], [], [], 10)[0], "child cwd lookup stalled"
        assert os.read(result_r, 16) == b"ok", "child lost its retained cwd"
        assert os.waitpid(child, 0)[1] == 0
        waited = True
    finally:
        if not waited:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)
        os.close(command_w)
        os.close(result_r)


def case(readonly, outside):
    fd = None
    attached = False
    with tempfile.TemporaryDirectory(prefix="oxide-owned-path-") as directory:
        point = os.fsencode(directory)
        checked(libc.mount(b"owned-path", point, b"tmpfs", 0, b"mode=0700"))
        attached = True
        try:
            with open(directory + "/saved", "wb") as file:
                file.write(b"retained path\n")
            if readonly:
                checked(libc.mount(None, point, None, MS_REMOUNT | MS_RDONLY, None))
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            os.chdir(directory)
            expect_errno(errno.EBUSY, lambda: checked(libc.umount2(point, 0)))
            checked(libc.umount2(point, MNT_DETACH))
            attached = False
            expect_errno(errno.ENOENT, lambda: os.stat(directory + "/saved"))
            expect_errno(errno.ENOENT, os.getcwd)
            read_at(fd)
            os.fchdir(outside)
            os.fchdir(fd)
            if readonly:
                expect_errno(errno.EROFS, lambda: os.open("new", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
                expect_errno(errno.EROFS, lambda: os.chmod("saved", 0o600, dir_fd=fd))
                file = os.open("saved", os.O_RDONLY, dir_fd=fd)
                try:
                    expect_errno(errno.EROFS, lambda: os.fchmod(file, 0o600))
                finally:
                    os.close(file)
            else:
                file = os.open("new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
                os.close(file)
                child_fd, fd = fd, None
                forked_cwd(child_fd, outside)
        finally:
            os.fchdir(outside)
            if fd is not None:
                os.close(fd)
            if attached:
                checked(libc.umount2(point, MNT_DETACH))


def run():
    checked(libc.unshare(CLONE_NEWNS))
    checked(libc.mount(None, b"/", None, MS_PRIVATE | MS_REC, None))
    outside = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        case(False, outside)
        case(True, outside)
    finally:
        os.close(outside)
    return {"probe": "owning-path-lifecycle", "status": "PASS", "cases": 3,
            "contracts": ["detached-cwd-dirfd", "forked-cwd", "detached-readonly"]}


if __name__ == "__main__":
    try:
        print(json.dumps(run()))
    except Exception as error:
        print(json.dumps({"probe": "owning-path-lifecycle", "status": "FAIL", "error": str(error)}))
        raise
