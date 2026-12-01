#!/usr/bin/env python3
"""Exercise a retained reader and a shared file mapping during extent conversion."""
import mmap
import os
import sys
import tempfile

PAGE = mmap.PAGESIZE
SIZE = 512 * PAGE
PAYLOAD = b'\x37' * SIZE


def check(directory):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = os.path.join(tmp, 'index')
        with open(path, 'w+b', buffering=0) as writer:
            fd = writer.fileno()
            os.posix_fallocate(fd, 0, SIZE)
            for block in (64, 160, 256, 352):
                assert os.pwrite(fd, b'M' * PAGE, block * PAGE) == PAGE
                os.fsync(fd)
            with open(path, 'rb', buffering=0) as reader, mmap.mmap(
                reader.fileno(), SIZE, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ
            ) as view:
                assert os.pread(reader.fileno(), PAGE, 0) == bytes(PAGE)
                assert view[64 * PAGE] == ord('M')
                assert os.pwrite(fd, PAYLOAD, 0) == SIZE
                os.fsync(fd)
                os.posix_fadvise(fd, 0, SIZE, os.POSIX_FADV_DONTNEED)
                with open(os.path.join(tmp, 'other'), 'w+b', buffering=0) as other:
                    os.posix_fallocate(other.fileno(), 0, SIZE)
                    assert other.write(b'\x65' * SIZE) == SIZE
                    os.fsync(other.fileno())
                    assert view[448 * PAGE:449 * PAGE] == PAYLOAD[:PAGE]
                    assert os.pread(reader.fileno(), SIZE, 0) == PAYLOAD
        with open(path, 'rb') as reopened:
            assert reopened.read() == PAYLOAD


if __name__ == '__main__':
    check(sys.argv[1])
    print('EXTENT-ROOT-OK', flush=True)
