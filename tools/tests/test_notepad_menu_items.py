"""menus() reads each popup through menu_words (B4063 run2: Format's Font...
read as "ont..." at screen scale; run1: File's selected New lost)."""
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_dialogs import menu_words, words

FIXTURES = Path(__file__).parent / 'fixtures'
EXPECTED = {'b4063-format-menu-struck-mnemonic.png': ('word', 'wrap', 'font'),
            'b4063-file-menu-first-item-selected.png': ('new', 'open', 'save', 'exit'),
            'b4064-view-menu-ruled-mnemonic.png': ('status', 'bar')}


def ocr_raw(path):
    return subprocess.run(['tesseract', str(path), 'stdout'], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True).stdout.lower()


def test_menus_read_every_item(tmp_path):
    for name, expected in EXPECTED.items():
        crop = tmp_path / name
        crop.write_bytes((FIXTURES / name).read_bytes())
        text = menu_words(ocr_raw, crop)
        assert all(word in text for word in expected), (name, text)


def test_screen_scale_read_misses_font():
    assert 'font' not in words(ocr_raw(FIXTURES / 'b4063-format-menu-struck-mnemonic.png'))
