"""A default push button's focus ring must not hide its caption from the
dialog checks (B4043: the Open dialog's Open button read as absent)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_dialogs import control_word

FIXTURE = Path(__file__).parent / 'fixtures/b4043-open-dialog-default-button.png'
# The Open dialog as dialog_rect reports it: its top is the title text's top.
DIALOG = (8, 22, 656, 457)


def test_default_button_caption_found(tmp_path):
    copy = tmp_path / 'open.png'
    copy.write_bytes(FIXTURE.read_bytes())
    point = control_word(copy, DIALOG, 'Open')
    assert point is not None
    x, y = point
    # The Open button, not the title.
    assert 560 <= x <= 640 and 360 <= y <= 385


def test_plain_button_caption_found(tmp_path):
    copy = tmp_path / 'open.png'
    copy.write_bytes(FIXTURE.read_bytes())
    point = control_word(copy, DIALOG, 'Cancel')
    assert point is not None and 560 <= point[0] <= 640 and 390 <= point[1] <= 415


def test_absent_caption_stays_absent(tmp_path):
    copy = tmp_path / 'open.png'
    copy.write_bytes(FIXTURE.read_bytes())
    assert control_word(copy, DIALOG, 'Save') is None
