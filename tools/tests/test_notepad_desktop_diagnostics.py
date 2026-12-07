"""Execute the capture and prove desktop launch actually wires its trigger."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import notepad_desktop_diagnostics as diagnostics


class DesktopCaptureTests(unittest.TestCase):
    def test_capture_retains_credentials_stacks_and_read_failures(self):
        with tempfile.TemporaryDirectory(prefix="notepad capture ") as tmp:
            root = Path(tmp)
            (root / 'self').mkdir()
            (root / 'self/status').write_text('Uid:\t0\nCapEff:\t0000000000200000\n')
            task = root / '387/task/388'
            task.mkdir(parents=True)
            (root / '387/comm').write_text('gnome-shell\n')
            (root / '387/status').write_text('Name:\tgnome-shell\n')
            (root / '387/maps').write_text('process-mappings\n')
            (task / 'comm').write_text('gnome-worker\n')
            (task / 'syscall').write_text('202 0x1234 0x80 0x2\n')
            (task / 'wchan').write_text('futex_wait\n')
            (task / 'stack').write_text('[<0>] 0xffff00001234\n')
            first = subprocess.run(['sh'], input=diagnostics.command(root), capture_output=True, timeout=15)
            text = first.stdout.decode()
            self.assertIn('CapEff:\t0000000000200000', text)
            self.assertLess(text.index('READER-CREDENTIALS'), text.index('PROCESS=387'))
            self.assertIn('202 0x1234 0x80 0x2', text)
            self.assertIn('[<0>] 0xffff00001234', text)
            self.assertIn('[NOTEPAD-DESKTOP-DIAGNOSTICS] complete', text)
            (task / 'stack').unlink()
            second = subprocess.run(['sh'], input=diagnostics.command(root), capture_output=True, timeout=15)
            self.assertIn('READ-STATUS=1', second.stdout.decode())
            self.assertIn('No such file', second.stdout.decode())

    def test_render_wait_polls_capture_before_timeout(self):
        spec = importlib.util.spec_from_file_location('notepad_capture_wait', TOOLS / 'windows-notepad-acceptance.py')
        acceptance = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(acceptance)
        now = [0.0]
        uart = Mock()
        capture = diagnostics.DesktopDiagnostics(uart, lambda: now[0])
        def sleep(seconds):
            now[0] += seconds
        def screen(conn, command, arguments):
            Path(arguments['filename']).write_bytes(b'P6\n1 1\n255\n' + b'x' * 32)
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(acceptance, 'SCREEN', Path(tmp) / 'screen'), \
             patch.object(acceptance, 'qmp', screen), \
             patch.object(acceptance.time, 'monotonic', lambda: now[0]), \
             patch.object(acceptance.time, 'sleep', sleep), \
             patch.object(acceptance.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, stdout='')):
            with self.assertRaises(SystemExit):
                acceptance.wait_for_rendered_desktop(Mock(), 35, capture)
        uart.sendall.assert_called_once_with(diagnostics.command())

    def test_launch_connects_delayed_once_only_capture_to_desktop_wait(self):
        spec = importlib.util.spec_from_file_location('notepad_capture_acceptance', TOOLS / 'windows-notepad-acceptance.py')
        acceptance = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(acceptance)
        uart = Mock()
        now = [100.0]
        captured = []
        def frame_wait(conn, deadline, capture=None, reader=None):
            self.assertIsNotNone(capture, 'desktop wait must receive the live capture owner')
            capture.poll()
            uart.sendall.assert_not_called()
            now[0] += diagnostics.CAPTURE_AFTER_SECONDS
            capture.poll()
            capture.poll()
            self.assertEqual(uart.sendall.call_count, 1)
            captured.append(uart.sendall.call_args.args[0])
        with patch.object(acceptance, 'wait_marker'), patch.object(acceptance, 'leave_overview'), \
             patch.object(acceptance, 'screenshot'), patch.object(acceptance, 'wait_for_rendered_desktop', frame_wait), \
             patch.object(acceptance, 'DesktopDiagnostics', lambda uart: diagnostics.DesktopDiagnostics(uart, lambda: now[0])):
            acceptance.launch_on_desktop(uart, Mock(), Mock(), 200)
        self.assertEqual(captured, [diagnostics.command()])
        self.assertEqual(uart.sendall.call_args.args[0], acceptance.DESKTOP_LAUNCH)


if __name__ == '__main__':
    unittest.main()


def load_acceptance(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / 'windows-notepad-acceptance.py')
    acceptance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(acceptance)
    return acceptance


def launch_commands(acceptance, environment, console):
    """Commands the launch typed, with `console` as everything the guest printed."""
    uart, reader = Mock(), Mock()
    reader.text.return_value = console
    with patch.object(acceptance, 'wait_marker'), patch.object(acceptance, 'leave_overview'), \
         patch.object(acceptance, 'screenshot'), patch.object(acceptance, 'wait_for_rendered_desktop'), \
         patch.dict(acceptance.os.environ, environment):
        acceptance.launch_on_desktop(uart, reader, Mock(), acceptance.time.monotonic() + 5)
    return [call.args[0] for call in uart.sendall.call_args_list]


def test_compositor_settings_reach_the_desktop_service_not_the_application():
    import notepad_session_service as service
    acceptance = load_acceptance('notepad_service_acceptance')
    commands = launch_commands(acceptance, {'OXIDE_NOTEPAD_READBACK': '1', 'OXIDE_NOTEPAD_COMPOSITOR_TRACE': '1'}, service.READY)
    assert len(commands) == 2, commands
    apply, launch = commands
    assert b'set-environment OXIDE_COMPOSITOR_READBACK=1 OXIDE_COMPOSITOR_TRACE=1 && systemctl --user restart oxide-windows-desktop.service' in apply
    assert apply.index(b'journalctl -b -f -o cat _SYSTEMD_USER_UNIT=oxide-windows-desktop.service &') < apply.index(b'restart')
    assert apply.index(b'--setgid "$gid"') < apply.index(b'systemctl')
    assert b'COMPOSITOR' not in launch and launch == acceptance.DESKTOP_LAUNCH


def test_no_compositor_setting_restarts_nothing():
    acceptance = load_acceptance('notepad_no_service_acceptance')
    commands = launch_commands(acceptance, {'OXIDE_NOTEPAD_READBACK': '0', 'OXIDE_NOTEPAD_COMPOSITOR_TRACE': '0'}, '')
    assert commands == [acceptance.DESKTOP_LAUNCH]


def test_failed_service_apply_stops_before_the_launch():
    import notepad_session_service as service
    acceptance = load_acceptance('notepad_failed_service_acceptance')
    echoed = service.command(service.settings(trace=True)).decode()
    try:
        launch_commands(acceptance, {'OXIDE_NOTEPAD_COMPOSITOR_TRACE': '1'}, echoed + service.MARKER + '5\r\n')
    except SystemExit:
        pass
    else:
        raise AssertionError('a refused restart must not launch the application')
    # The echoed command line alone is no status.
    assert service.status(echoed) is None


def test_gdi_trace_reaches_the_application_launch():
    acceptance = load_acceptance('notepad_measure_acceptance')
    for readback in ('0', '1'):
        import notepad_session_service as service
        commands = launch_commands(acceptance, {'OXIDE_NOTEPAD_READBACK': readback, 'OXIDE_NOTEPAD_GDI_TRACE': '1'}, service.READY)
        command = commands[-1]
        assert b'OXIDE_GDI_TRACE=1 /windows/c/windows/system32/notepad.exe' in command
        assert command.index(b'--setgid "$gid"') < command.index(b'OXIDE_GDI_TRACE=1')
        assert len(commands) == (2 if readback == '1' else 1)


def test_winedebug_is_forwarded_to_the_guest_launch():
    spec = importlib.util.spec_from_file_location('notepad_winedebug_acceptance', TOOLS / 'windows-notepad-acceptance.py')
    acceptance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(acceptance)
    command = acceptance.desktop_launch_command(wine_debug="+file,warn+heap")
    assert b"env WINEDEBUG=+file,warn+heap /windows/c/windows/system32/notepad.exe" in command
