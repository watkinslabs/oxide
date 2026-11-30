#!/usr/bin/env python3
"""Discarded datagram rights release their original file and wake its reader."""

import array
import json
import os
import select
import socket
import sys
import time


def run():
    reader, writer = os.pipe()
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    started = time.monotonic_ns()
    try:
        rights = array.array("i", [writer])
        assert sender.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)]) == 1
        os.close(writer)
        writer = None
        poller = select.poll()
        poller.register(reader, select.POLLIN | select.POLLHUP | select.POLLERR)
        assert poller.poll(0) == [], "queued rights did not retain the pipe writer"
        assert os.read(receiver.fileno(), 1) == b"x", "datagram payload changed"
        events = poller.poll(10000)
        assert any(fd == reader and mask & select.POLLHUP for fd, mask in events), (
            "discarded rights did not complete final release and wake the reader", events)
        assert os.read(reader, 1) == b"", "last writer release did not publish EOF"
        return {"probe": "file-rights-lifecycle", "status": "PASS",
                "cases": 1, "elapsed_ns": time.monotonic_ns() - started}
    finally:
        sender.close()
        receiver.close()
        os.close(reader)
        if writer is not None:
            os.close(writer)


if __name__ == "__main__":
    try:
        result = run()
    except Exception as error:
        print(json.dumps({"probe": "file-rights-lifecycle", "status": "FAIL",
                          "error": str(error)}))
        sys.exit(1)
    print(json.dumps(result))
