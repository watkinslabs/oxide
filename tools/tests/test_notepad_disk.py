"""The on-disk check reads the shell's reply, never its echoed command."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import notepad_disk


def reply(nonce, size, data):
    return f"[{notepad_disk.TAG}-{nonce}] size={size} data={data} end\r\n"


def test_echo_is_not_a_reply():
    echo = notepad_disk.command("/tmp/notepad-1.txt", "a1").decode()
    assert notepad_disk.parse(echo, "a1") == (False, None)


def test_reply_decodes_bytes():
    text = notepad_disk.command("/tmp/x.txt", "b2").decode() + reply("b2", 5, "b3hpZGU=")
    assert notepad_disk.parse(text, "b2") == (True, b"oxide")


def test_missing_file():
    assert notepad_disk.parse(reply("c3", "missing", ""), "c3") == (True, None)


def test_split_reply_is_not_taken():
    assert notepad_disk.parse(reply("d4", 9, "b3hpZGU="), "d4") == (False, None)


def test_other_nonce_ignored():
    assert notepad_disk.parse(reply("e5", 5, "b3hpZGU="), "e6") == (False, None)


def test_command_rejects_shell_text():
    try:
        notepad_disk.command("/tmp/a;rm", "x")
    except ValueError:
        return
    assert False


def test_read_polls_until_reply():
    sent, log, now = [], [""], [0.0]
    def text():
        now[0] += 1
        if now[0] > 3:
            log[0] = reply("f6", 5, "b3hpZGU=")
        return log[0]
    data = notepad_disk.read(sent.append, text, "/tmp/x.txt", "f6", clock=lambda: now[0], pause=lambda s: None)
    assert data == b"oxide" and len(sent) == 1
