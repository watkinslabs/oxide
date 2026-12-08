"""A keyboard-opened menu's selected first item reads (B4063 run1: File's New
was lost to its selection bar and failed file-menu-items)."""
import re
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_evidence import selection_text

FIXTURE = Path(__file__).parent / 'fixtures/b4063-file-menu-first-item-selected.png'


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def test_selected_item_reads(tmp_path):
    crop = tmp_path / 'menu.png'
    crop.write_bytes(FIXTURE.read_bytes())
    assert 'new' in words(selection_text(crop))


def test_whole_crop_read_loses_it():
    # The defect the fixture carries.
    out = subprocess.run(['tesseract', str(FIXTURE), 'stdout'], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True).stdout
    assert 'new' not in words(out) and 'open' in words(out)


def test_no_selection_reads_nothing(tmp_path):
    from PIL import Image
    crop = tmp_path / 'plain.png'
    with Image.open(FIXTURE) as image:
        image.crop((0, 30, 320, 200)).save(crop)
    assert selection_text(crop) == ''
