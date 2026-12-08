#!/usr/bin/env python3
"""Hosted check that run.py's qmp() fails when QEMU rejects the command:
`python3 tools/winetest/test_qmp.py`."""
import importlib.util
import socket
import tempfile
import threading
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location("run", Path(__file__).with_name("run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)


def serve(path, final):
    """Minimal QMP server: greeting, capabilities ack, then each `final`
    chunk as its own write, as QEMU sends an event and the reply."""
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(1)

    def loop():
        c, _ = srv.accept()
        c.sendall(b'{"QMP": {"version": {}}}\n')
        c.recv(4096)
        c.sendall(b'{"return": {}}\n')
        c.recv(4096)
        for chunk in final:
            c.sendall(chunk)
            time.sleep(0.2)
        c.close()
        srv.close()
    t = threading.Thread(target=loop)
    t.start()
    return t


def outcome(final):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "qmp.sock"
        t = serve(path, final)
        try:
            run.qmp(path, "system_powerdown")
            return "ok"
        except RuntimeError:
            return "rejected"
        finally:
            t.join()


assert outcome([b'{"return": {}}\n']) == "ok"
assert outcome([b'{"timestamp": {}, "event": "POWERDOWN"}\r\n', b'{"return": {}}\r\n']) == "ok", \
    "system_powerdown emits its event before the reply"
assert outcome([b'{"error": {"class": "GenericError", "desc": "no"}}\n']) == "rejected"
print("test_qmp: ok")
