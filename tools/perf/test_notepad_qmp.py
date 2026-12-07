"""Single-client QMP listener and real acceptance UART wait, without a guest."""
import importlib.util
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from notepad_qmp import QmpError, QmpTransactions


class SingleClientServer:
    def __init__(self, path):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        self.listener.listen(4)
        self.listener.settimeout(0.1)
        self.path = path
        self.stopped = threading.Event()
        self.commands = []
        self.errors = []
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(1)
        try:
            conn.connect(str(self.path))
        except BaseException:
            conn.close()
            raise
        return conn

    def run(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with conn, conn.makefile("rb") as stream:
                    conn.settimeout(3)
                    # Fragment greeting; event + reply share one transport write below.
                    conn.sendall(b'{"QMP":')
                    conn.sendall(b'{"version":{},"capabilities":[]}}\r\n')
                    negotiated = False
                    for line in stream:
                        request = json.loads(line)
                        cmd = request["execute"]
                        self.commands.append(request)
                        if not negotiated and cmd != "qmp_capabilities":
                            raise AssertionError("missing per-connection capability negotiation")
                        negotiated = True
                        if cmd == "disconnect":
                            break
                        result = ({"error": {"class": "GenericError", "desc": "injected"}}
                                  if cmd == "fail" else {"return": {}})
                        if cmd == "malformed":
                            conn.sendall(b'not-json\n')
                        else:
                            conn.sendall(b'{"event":"TEST"}\r\n' +
                                         json.dumps(result).encode() + b'\r\n')
            except (BrokenPipeError, ConnectionResetError):
                pass
            except BaseException as error:
                self.errors.append(error)

    def close(self):
        self.stopped.set()
        self.listener.close()
        self.thread.join(4)
        if self.thread.is_alive():
            raise AssertionError("QMP connection leaked")
        if self.errors:
            raise self.errors[0]


class QmpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="notepad-qmp-")
        self.addCleanup(self.tmp.cleanup)
        self.server = SingleClientServer(Path(self.tmp.name) / "q.sock")
        self.addCleanup(self.server.close)
        self.client = QmpTransactions(self.server.connect)

    def test_each_command_releases_listener_and_negotiates(self):
        args = {"keys": [{"type": "qcode", "data": "a"}]}
        self.assertEqual(self.client.execute("send-key", args), {"return": {}})
        QmpTransactions(self.server.connect).execute("query-status")
        self.assertEqual([r["execute"] for r in self.server.commands],
                         ["qmp_capabilities", "send-key", "qmp_capabilities", "query-status"])
        self.assertEqual(self.server.commands[1]["arguments"], args)

    def test_screendump_tracks_native_gpu_across_firmware_handoff(self):
        for devices, selector in [([], {}), ([{"name": "gpu0", "type": "child<virtio-gpu-pci>"}],
                                               {"device": "gpu0"})]:
            with self.subTest(devices=devices):
                client = QmpTransactions(self.server.connect)
                with patch.object(client, "execute", side_effect=[{"return": devices}, {}, {}]) as execute:
                    for filename in ["first.ppm", "second.ppm"]:
                        client.screendump({"filename": filename})
                        execute.assert_called_with("screendump", {"filename": filename, **selector})
                    self.assertEqual(execute.call_count, 3)

    def test_errors_close_connection_without_replaying(self):
        for command, error in [("fail", QmpError), ("disconnect", QmpError),
                               ("malformed", ValueError)]:
            with self.subTest(command=command):
                with self.assertRaises(error):
                    self.client.execute(command)
                QmpTransactions(self.server.connect).execute("query-status")
                self.assertEqual(sum(r["execute"] == command for r in self.server.commands), 1)

    def test_other_client_completes_during_real_serial_wait(self):
        # Import without running main or registering guest cleanup in this test process.
        spec = importlib.util.spec_from_file_location("acceptance_qmp_test", TOOLS / "windows-notepad-acceptance.py")
        runner = importlib.util.module_from_spec(spec)
        with patch("atexit.register"), patch.dict("os.environ", {"OXIDE_NOTEPAD_ACCEPTANCE_DIR": self.tmp.name}):
            spec.loader.exec_module(runner)
        uart, guest = socket.socketpair()
        self.addCleanup(uart.close)
        self.addCleanup(guest.close)
        waiting = threading.Event()
        finished = threading.Event()
        errors = []
        wait_socket = runner.wait_socket

        class SerialWaitComplete(Exception):
            pass

        def connect(path, deadline, label):
            if path == runner.UART:
                return uart
            if path == runner.QMP:
                return self.server.connect()
            return wait_socket(path, deadline, label)

        def launch(serial, reader, transport, deadline, guest=None):
            # main constructs the production transport; no QMP session is opened
            # until this command. Keep the actual parent qmp and UART wait paths.
            self.assertEqual(self.server.commands, [])
            runner.qmp(transport, "query-status")
            waiting.set()
            runner.wait_marker(reader, "desktop-ready", time.monotonic() + 5)
            raise SerialWaitComplete()

        def wait_serial():
            try:
                runner.main()
            except SerialWaitComplete:
                pass
            except BaseException as error:
                errors.append(error)
            finally:
                finished.set()

        with patch.object(runner, "QMP", Path(self.tmp.name) / "runner-qmp.sock"), \
             patch.object(runner, "wait_socket", side_effect=connect), \
             patch.object(runner, "prepare_image"), \
             patch.object(runner.subprocess, "Popen"), \
             patch.object(runner, "launch_on_desktop", side_effect=launch):
            waiter = threading.Thread(target=wait_serial)
            waiter.start()
            try:
                self.assertTrue(waiting.wait(1))
                # A connected backlog socket is insufficient: greeting, negotiation,
                # and response must finish while the acceptance wait is still pending.
                other = QmpTransactions(self.server.connect)
                self.assertEqual(other.execute("query-status"), {"return": {}})
                self.assertFalse(finished.is_set())
            finally:
                guest.sendall(b"desktop-ready\n")
                waiter.join(6)
        self.assertFalse(waiter.is_alive())
        self.assertEqual(errors, [])

    def test_acceptance_image_env_names_no_host_wine_adapter(self):
        spec = importlib.util.spec_from_file_location("acceptance_env_test", TOOLS / "windows-notepad-acceptance.py")
        runner = importlib.util.module_from_spec(spec)
        with patch("atexit.register"), patch.dict("os.environ", {}, clear=True):
            spec.loader.exec_module(runner)
        env = runner.image_build_env({})
        self.assertEqual(env["OXIDE_WINDOWS_NOTEPAD_SMOKE"], "1")
        self.assertEqual(env["OXIDE_WINE_PROFILE"], "release")
        self.assertEqual(runner.image_build_env({"OXIDE_WINE_PROFILE": "debug"})["OXIDE_WINE_PROFILE"], "debug")
        with self.assertRaises(ValueError):
            runner.image_build_env({"OXIDE_WINE_PROFILE": "deubg"})
        for name in ("OXIDE_WINE_NTDLL", "OXIDE_WINE_WIN32U", "OXIDE_WINE_NLS", "OXIDE_WINE_RUNTIME_ROOT"):
            self.assertNotIn(name, env)

    def test_acceptance_never_forces_reuse_of_an_existing_root_image(self):
        # KI-2021: staging always goes through the content-keyed rootfs cache.
        spec = importlib.util.spec_from_file_location("acceptance_reuse_test", TOOLS / "windows-notepad-acceptance.py")
        runner = importlib.util.module_from_spec(spec)
        with patch("atexit.register"), patch.dict("os.environ", {}, clear=True):
            spec.loader.exec_module(runner)
        self.assertNotIn("OXIDE_SKIP_ROOTFS", runner.image_build_env({"OXIDE_SKIP_ROOTFS": "1"}))
        self.assertNotIn("OXIDE_SKIP_ROOTFS", runner.image_build_env({}))
        source = (TOOLS / "windows-notepad-acceptance.py").read_text()
        self.assertNotIn('["OXIDE_SKIP_ROOTFS"] = "1"', source)

if __name__ == "__main__":
    unittest.main()
