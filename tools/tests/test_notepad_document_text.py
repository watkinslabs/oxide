"""Document text reads through the one upscaled reader (B4063): the screen-scale
read misreads a digit of the 8-pixel face and splits a token at the caret."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_evidence import ocr_text, text_in_crop

FIXTURES = Path(__file__).parent / 'fixtures'
# Client-area crops of failed after-open-menu waits, with the token typed in them.
CASES = (('b4046-document-digit-misread.png', 'oxide-1543771'),
         ('b4049-document-caret-in-token.png', 'oxide-1861924'))


def test_document_token_reads(tmp_path):
    for name, token in CASES:
        crop = tmp_path / name
        crop.write_bytes((FIXTURES / name).read_bytes())
        assert text_in_crop(crop, token), name


def test_screen_scale_read_misses_them():
    # The defect the fixtures carry: the unscaled read loses each token.
    for name, token in CASES:
        assert token not in ocr_text(FIXTURES / name), name


def test_other_token_absent(tmp_path):
    crop = tmp_path / 'doc.png'
    crop.write_bytes((FIXTURES / CASES[0][0]).read_bytes())
    assert not text_in_crop(crop, 'oxide-1543772')
