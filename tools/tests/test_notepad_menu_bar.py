"""Menu-bar captions under correctly placed mnemonic rules (KI-2111, B4064).

Sparse-text OCR reads the ruled F of File as E in the whole frame, and gives
each word its own line key, so the crop fallback must join the bar's captions
by where they are painted, not by OCR line numbering."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_evidence import menu_bar_word  # noqa: E402

FIXTURE = Path(__file__).parent / 'fixtures/b4064-menu-bar-ruled-mnemonics.png'
# Window rectangle inside the fixture crop: frame left/right, title-bar top.
WINDOW = (8, 22, 737, 120)
CAPTIONS = ('File', 'Edit', 'Format', 'View', 'Help')


def test_every_caption_of_a_ruled_bar_is_located(tmp_path):
    frame = tmp_path / 'bar.png'
    frame.write_bytes(FIXTURE.read_bytes())
    found = [menu_bar_word(frame, WINDOW, caption) for caption in CAPTIONS]
    assert all(found), found
    lefts = [item[0] for item in found]
    assert lefts == sorted(lefts), "captions are located left to right"
    tops = {item[1] for item in found}
    assert max(tops) - min(tops) <= 2, "every caption sits on the one bar row"
