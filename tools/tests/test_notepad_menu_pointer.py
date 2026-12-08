"""A6 reads the clicked File menu with the pointer parked beside the crop
(B4066 r1: the cursor sprite left on File covered New)."""
import importlib.util
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_dialogs import menu_words

FIXTURES = Path(__file__).parent / 'fixtures'
source = Path(__file__).resolve().parents[1] / 'windows-notepad-acceptance.py'
spec = importlib.util.spec_from_file_location('windows_notepad_acceptance', source)
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)


def ocr_raw(path):
    return subprocess.run(['tesseract', str(path), 'stdout'], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True).stdout.lower()


def test_a_pointer_over_the_first_row_hides_it_from_the_read(tmp_path):
    crop = tmp_path / 'crop.png'
    crop.write_bytes((FIXTURES / 'b4066-file-menu-pointer-over-new.png').read_bytes())
    text = menu_words(ocr_raw, crop)
    assert 'new' not in text, text
    assert all(word in text for word in ('open', 'save', 'exit')), text


def inside(point, box):
    return box[0] <= point[0] < box[2] and box[1] <= point[1] < box[3]


def test_the_pointer_parks_outside_the_crop_and_on_screen():
    for box, size in (((231, 108, 571, 428), (1024, 768)), ((700, 108, 1024, 428), (1024, 768)),
                      ((0, 0, 1024, 768), (1024, 768))):
        point = acceptance.park_point(box, *size)
        assert 0 <= point[0] < size[0] and 0 <= point[1] < size[1], (box, point)
        if box != (0, 0, 1024, 768):
            assert not inside(point, box), (box, point)
