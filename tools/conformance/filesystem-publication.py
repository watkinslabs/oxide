#!/usr/bin/env python3
"""Shared syscall observations for filesystem publication and lifetime."""
import argparse
import concurrent.futures
import ctypes
import json
import os
import tempfile
import threading

libc = ctypes.CDLL(None, use_errno=True)
libc.statfs.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]


def durable_file(path, data):
    with open(path, "wb", buffering=0) as stream:
        stream.write(data)
        os.fsync(stream.fileno())


def append_and_replacement(base):
    path = os.path.join(base, "append")
    size = os.statvfs(base).f_bsize
    with open(path, "wb", buffering=0) as stream:
        for index in range(5):
            stream.write(bytes([index + 1]) * size)
            os.fsync(stream.fileno())
    with open(path, "rb") as stream:
        assert stream.read() == b"".join(bytes([index + 1]) * size for index in range(5))
    old = os.path.join(base, "old")
    incoming = os.path.join(base, "incoming")
    durable_file(old, b"old-owner")
    durable_file(incoming, b"new-owner")
    with open(old, "rb") as retained:
        os.replace(incoming, old)
        assert retained.read() == b"old-owner"
        assert os.fstat(retained.fileno()).st_nlink == 0
        with open(old, "rb") as current:
            assert current.read() == b"new-owner"


def concurrent_attributes(base):
    path = os.path.join(base, "attributes")
    durable_file(path, b"xattr-owner")
    for generation in range(8):
        barrier = threading.Barrier(4)

        def update(index):
            barrier.wait()
            os.setxattr(path, f"user.oxide.{index}", bytes([generation, index]) * 64)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(update, range(4)))
        for index in range(4):
            assert os.getxattr(path, f"user.oxide.{index}") == bytes([generation, index]) * 64
    with open(path, "rb") as stream:
        os.fsync(stream.fileno())
    for index in range(4):
        os.removexattr(path, f"user.oxide.{index}")
    assert not any(name.startswith("user.oxide.") for name in os.listxattr(path))


def directory_exchange(base):
    left = os.path.join(base, "left")
    right = os.path.join(base, "right")
    os.mkdir(left)
    os.mkdir(right)
    directory = os.path.join(left, "directory")
    file = os.path.join(right, "file")
    os.mkdir(directory)
    durable_file(os.path.join(directory, "child"), b"directory-owner")
    durable_file(file, b"file-owner")
    before = (os.stat(left).st_nlink, os.stat(right).st_nlink)
    if libc.renameat2(-100, os.fsencode(directory), -100, os.fsencode(file), 2):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    assert not os.path.isdir(directory) and os.path.isdir(file)
    assert os.stat(left).st_nlink == before[0] - 1
    assert os.stat(right).st_nlink == before[1] + 1
    assert os.stat(os.path.join(file, "..")).st_ino == os.stat(right).st_ino
    with open(os.path.join(file, "child"), "rb") as stream:
        assert stream.read() == b"directory-owner"
    with open(directory, "rb") as stream:
        assert stream.read() == b"file-owner"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", default="/var/tmp")
    args = parser.parse_args()
    filesystem = ctypes.create_string_buffer(256)
    if libc.statfs(os.fsencode(args.directory), filesystem):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    magic = ctypes.c_long.from_buffer(filesystem).value & 0xffffffffffffffff
    if magic != 0xef53:
        print(json.dumps({"directory": args.directory, "filesystem_magic": hex(magic),
                          "result": "SKIP", "reason": "matched ext4 media required", "cases": []}, sort_keys=True))
        return 77
    results = []
    with tempfile.TemporaryDirectory(prefix="oxide-publication-", dir=args.directory) as base:
        for case in (append_and_replacement, concurrent_attributes, directory_exchange):
            directory = os.path.join(base, case.__name__)
            os.mkdir(directory)
            case(directory)
            results.append({"case": case.__name__, "result": "PASS"})
        fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(json.dumps({"directory": args.directory, "filesystem_magic": hex(magic), "cases": results}, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
