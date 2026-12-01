#!/usr/bin/env python3
"""Run inside an x86-64 or arm64 guest with /var/tmp on ext4 and a pollable disk."""
import ctypes
import mmap
import os
import struct
import tempfile
from contextlib import ExitStack

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                      ctypes.c_int, ctypes.c_long)
libc.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)


def syscall(number, *args):
    result = libc.syscall(number, *args)
    if result < 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    return result


def map_ring(resources, fd, length, offset):
    # The ring descriptor has no regular-file length. Use the mmap ABI directly.
    address = libc.mmap(None, length, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_SHARED, fd, offset)
    if address == ctypes.c_void_p(-1).value:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    resources.callback(libc.munmap, address, length)
    return (ctypes.c_ubyte * length).from_address(address)


def word(buf, offset):
    return struct.unpack_from('=I', buf, offset)[0]


def put(buf, offset, value):
    struct.pack_into('=I', buf, offset, value)


def check():
    payload = b'W' * 4096
    with tempfile.TemporaryDirectory(dir='/var/tmp') as directory, ExitStack() as resources:
        params = ctypes.create_string_buffer(120)
        put(params, 8, 1)  # IORING_SETUP_IOPOLL
        ring = syscall(425, 4, ctypes.byref(params))
        resources.callback(os.close, ring)
        sq_entries, cq_entries = struct.unpack_from('=II', params)
        _, sq_tail, sq_mask, _, _, _, array = struct.unpack_from('=7I', params, 40)
        cq_head, cq_tail, cq_mask, _, _, cqes = struct.unpack_from('=6I', params, 80)
        sq_bytes, cq_bytes = array + 4 * sq_entries, cqes + 16 * cq_entries
        shared = word(params, 20) & 1  # IORING_FEAT_SINGLE_MMAP
        sq = map_ring(resources, ring, max(sq_bytes, cq_bytes) if shared else sq_bytes, 0)
        cq = sq if shared else map_ring(resources, ring, cq_bytes, 0x08000000)
        entries = map_ring(resources, ring, 64 * sq_entries, 0x10000000)
        page = resources.enter_context(mmap.mmap(-1, len(payload)))
        address = ctypes.addressof(ctypes.c_char.from_buffer(page))
        path = os.path.join(directory, 'dio')
        fd = os.open(path, os.O_DIRECT | os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        resources.callback(os.close, fd)
        os.posix_fallocate(fd, 0, len(payload))

        for opcode in (23, 22):  # IORING_OP_WRITE followed by IORING_OP_READ
            page[:] = payload if opcode == 23 else bytes(len(payload))
            tail = word(sq, sq_tail)
            slot = tail & word(sq, sq_mask)
            entry = 64 * slot
            entries[entry:entry + 64] = bytes(64)
            struct.pack_into('=BBHiQQIIQ', entries, entry, opcode, 0, 0, fd, 0,
                             address, len(payload), 0, opcode)
            put(sq, array + 4 * slot, slot)
            put(sq, sq_tail, tail + 1)
            # Single issuer, no SQPOLL thread. Enter submits and waits for a CQE.
            submitted = syscall(426, ring, 1, 1, 1, 0, 0)
            head = word(cq, cq_head)
            if submitted != 1 or head == word(cq, cq_tail):
                raise RuntimeError(f'missing completion for opcode {opcode}')
            offset = cqes + 16 * (head & word(cq, cq_mask))
            tag, result, _ = struct.unpack_from('=QiI', cq, offset)
            if (tag, result) != (opcode, len(payload)):
                raise RuntimeError(f'opcode {opcode} completed with tag {tag} and result {result}')
            put(cq, cq_head, head + 1)
            if page[:] != payload:
                raise RuntimeError('direct read returned different bytes')

        os.fsync(fd)
        with open(path, 'rb') as file:
            if file.read() != payload:
                raise RuntimeError('buffered reopen returned different bytes')


if __name__ == '__main__':
    check()
    print('B3687-IOPOLL-OK', flush=True)
