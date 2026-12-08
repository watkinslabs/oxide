"""Notepad-window location and in-window OCR for the acceptance harness.

KI-0435: a bare screenshot-diff + full-frame OCR check passes when the
injected token lands in GNOME's overview search box (or any other focused
text field) instead of Notepad's client area. These functions locate the
guest's Notepad window by OCR'ing its title-bar text and restrict the token
check to a crop derived from that location, so a token typed anywhere else
on screen fails.
"""
import re
import subprocess
import tempfile
from pathlib import Path

TITLE_WORD = re.compile(r"notepad", re.IGNORECASE)
# OCR gives the title TEXT span, not the window frame: the frame's icon and
# minimize/maximize/close controls extend beyond the text on both sides.
# These margins are a heuristic bound on chrome width, not exact geometry.
LEFT_MARGIN = 220
RIGHT_MARGIN = 40
# A desktop-drawn frame is near-white; the wallpaper behind it is not. Every
# channel at or above this level counts as frame chrome.
FRAME_LEVEL = 200
# Rows of the title band to measure, relative to the title text's top: above
# it, through it (those rows hit glyphs and measure short), and below it.
TITLE_BAND = range(-10, 12)


def _tsv_words(path):
    """Yield (text, left, top, width, height, line_key) per OCR'd word."""
    result = subprocess.run(["tesseract", str(path), "stdout", "--psm", "11", "tsv"],
                            check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, timeout=20)
    lines = result.stdout.splitlines()
    if len(lines) < 2:
        return
    header = lines[0].split("\t")
    for row in lines[1:]:
        cells = row.split("\t")
        if len(cells) != len(header):
            continue
        record = dict(zip(header, cells))
        text = record.get("text", "").strip()
        if not text:
            continue
        try:
            left, top, width, height = (int(record[key]) for key in ("left", "top", "width", "height"))
        except (KeyError, ValueError):
            continue
        line_key = (record.get("block_num"), record.get("par_num"), record.get("line_num"))
        yield text, left, top, width, height, line_key


def image_size(path):
    result = subprocess.run(["identify", "-format", "%w %h", str(path)], check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10)
    width, _, height = result.stdout.strip().partition(" ")
    return int(width), int(height)


def frame_extent(image, centre_x, title_top):
    """Measure a window's frame from its chrome, or None when it is absent.

    Returns (left, right, bottom) of the near-white frame containing
    `centre_x` in the title band at `title_top`. The widest run across the
    band is the window's width: rows crossing the title glyphs measure short,
    rows above and below them measure the full frame. The bottom is where the
    frame's own column stops being chrome. A title word painted on the
    wallpaper rather than on a frame yields no run and answers None.
    """
    pixels = image.convert("RGB").load()
    width, height = image.size
    if not 0 <= centre_x < width:
        return None

    def chrome(x, y):
        return 0 <= x < width and 0 <= y < height and min(pixels[x, y]) >= FRAME_LEVEL

    best = None
    for offset in TITLE_BAND:
        y = title_top + offset
        if not chrome(centre_x, y):
            continue
        left = centre_x
        while chrome(left - 1, y): left -= 1
        right = centre_x
        while chrome(right + 1, y): right += 1
        if best is None or right - left > best[1] - best[0]:
            best = (left, right, y)
    if best is None:
        return None
    left, right, row = best
    # The centre column crosses the title glyphs, so measure the depth down
    # the outer frame edges. Inset columns cross the edit control's dark
    # border and would mistake its top for the window bottom.
    bottom = row
    for column in (left, right):
        depth = row
        while depth + 1 < height and chrome(column, depth + 1): depth += 1
        bottom = max(bottom, depth)
    return (left, right + 1, bottom + 1)

def locate_notepad_window(path):
    """Return (left, top, right, bottom) of the Notepad window, or None.

    Finds the OCR word "Notepad" (from a title reading "Untitled - Notepad"
    or similar), widens to the full title-bar text line for a left/right
    span, then projects a window rectangle from the title line's vertical
    position down to the image bottom, widened by a fixed margin to cover
    frame chrome the title text itself does not include. Returns None when
    no window title is found anywhere in the image -- the case that must
    fail the A3 check, since no Notepad window is on screen at all.
    """
    words = list(_tsv_words(path))
    title_words = [word for word in words if TITLE_WORD.search(word[0])]
    if not title_words:
        return None
    _, _, title_top, _, _, title_line = title_words[0]
    line_words = [word for word in words if word[5] == title_line]
    lefts = [word[1] for word in line_words]
    rights = [word[1] + word[3] for word in line_words]
    width, height = image_size(path)
    left = max(0, min(lefts) - LEFT_MARGIN)
    right = min(width, max(rights) + RIGHT_MARGIN)
    top = max(0, title_top)
    bottom = height
    # The title text is centred in its frame, so projecting the window from
    # that text alone answers a rectangle narrower than the window: text the
    # application drew at the left of its client area then falls outside the
    # crop. Measure the frame itself when it can be measured.
    from PIL import Image
    with Image.open(path) as image:
        measured = frame_extent(image, (min(lefts) + max(rights)) // 2, title_top)
    if measured is not None:
        left, right, bottom = measured[0], measured[1], max(measured[2], top + 1)
    if left >= right or top >= bottom:
        return None
    return (left, top, right, bottom)


def crop_image(path, rect, out_path):
    left, top, right, bottom = rect
    subprocess.run(["convert", str(path), "-crop", f"{right - left}x{bottom - top}+{left}+{top}",
                    "+repage", str(out_path)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def ocr_text(path):
    result = subprocess.run(["tesseract", str(path), "stdout"], check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20)
    return re.sub(r"[^a-z0-9-]", "", result.stdout.lower())


def token_in_notepad_window(path, token, crop_path=None):
    """True only if `token` OCRs inside the located Notepad window crop.

    Returns (found, rect). `found` is False whenever no Notepad window
    title is located in `path`, even if `token` appears elsewhere in the
    frame (GNOME overview search, a stray focused field, ...); `rect` is
    None in that case so the caller can report why.
    """
    rect = locate_notepad_window(path)
    if rect is None:
        return False, None
    target = Path(crop_path) if crop_path else Path(f"{path}.notepad-crop.png")
    crop_image(path, rect, target)
    return text_in_crop(target, token), rect


def text_in_crop(crop, text):
    """Whether `text` reads in one crop of the document face. The one reader
    for document text: at screen scale Tesseract misreads its 8-pixel digits
    (5 as 8) and splits a token where the caret stands inside it (B4063)."""
    return ocr_contains(ocr_text(upscaled(crop)), text)


# Tesseract misreads the 8-pixel document face at screen scale (9 read as 0).
OCR_SCALE = 3


def upscaled(path):
    """A copy of `path` scaled by OCR_SCALE, for reading small glyphs."""
    from PIL import Image
    target = Path(f"{path}.x{OCR_SCALE}.png")
    with Image.open(path) as image:
        image.resize((image.width * OCR_SCALE, image.height * OCR_SCALE), Image.LANCZOS).save(target)
    return target


# A menu's selection bar: a saturated, not-light colour across this share of
# a row's pixels.
SELECTION_SATURATION = 80
SELECTION_ROW_SHARE = 8


def _selected(pixel):
    return max(pixel) - min(pixel) > SELECTION_SATURATION and sum(pixel) < 600


def selection_text(path):
    """OCR of the highlighted item of a menu crop, `""` when none is. A menu
    opened from the keyboard selects its first item, light text on the
    selection colour, which a read of the whole crop loses (B4063: File's
    New). The bar is cut out and its light glyphs read as dark on white."""
    from PIL import Image
    with Image.open(path) as image:
        image = image.convert("RGB")
        width, height = image.size
        px = image.load()
        rows = [y for y in range(height) if sum(_selected(px[x, y]) for x in range(width)) > width // SELECTION_ROW_SHARE]
        if not rows:
            return ""
        top, bottom = rows[0], rows[0]
        while bottom + 1 in rows:
            bottom += 1
        xs = [x for x in range(width) if _selected(px[x, (top + bottom) // 2])]
        band = image.crop((xs[0], top, xs[-1] + 1, bottom + 1))
    glyphs = Image.new("L", band.size, 255)
    src, out = band.load(), glyphs.load()
    for y in range(band.height):
        for x in range(band.width):
            r, g, b = src[x, y]
            level = (r * 299 + g * 587 + b * 114) // 1000
            if not _selected(src[x, y]) and level > 60:
                out[x, y] = 255 - level
    target = Path(f"{path}.selection.png")
    glyphs.resize((glyphs.width * OCR_SCALE, glyphs.height * OCR_SCALE), Image.LANCZOS).save(target)
    result = subprocess.run(["tesseract", str(target), "stdout", "--psm", "7"], check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20)
    return result.stdout.lower()


def greyscale(path):
    """A luminance-only copy of `path`. A coloured outline around a word -- the
    focus ring of a default push button -- makes sparse-text OCR drop the word
    inside it; the same glyphs read in luminance alone."""
    from PIL import Image
    target = Path(f"{path}.grey.png")
    with Image.open(path) as image:
        image.convert("L").save(target)
    return target


# Glyph pairs OCR confuses in a monospaced face; folded on both sides so a
# misread digit cannot fail a token that is painted correctly.
OCR_FOLD = str.maketrans({"B": "8", "b": "8", "O": "0", "o": "0", "l": "1", "I": "1", "|": "1", "S": "5", "s": "5"})


def ocr_contains(text, token):
    """Whether `token` occurs in OCR output, modulo OCR_FOLD confusions."""
    return token in text or token.translate(OCR_FOLD) in text.translate(OCR_FOLD)


# A mnemonic rule is a one-row stroke at least this wide; the contrast is the
# luminance step separating it from the rows above and below.
RULE_MIN_WIDTH = 3
RULE_CONTRAST = 60


def without_rules(path):
    """A copy of `path` with every free-standing one-row horizontal stroke
    painted over with the row above it. A menu draws a mnemonic rule one row
    under the baseline with a clear row between, and OCR reads the rule into
    the glyph above (the ruled S of Status reads S$: KI-2116). A glyph's own
    bar joins a stem in the next or previous row, so its run is not
    free-standing and is kept. Menu reads only: a hyphen is such a stroke."""
    from PIL import Image
    target = Path(f"{path}.norule.png")
    with Image.open(path) as source:
        image = source.convert("RGB")
    out = image.copy()
    px, dst = image.load(), out.load()
    width, height = image.size
    lum = [[sum(px[x, y]) // 3 for x in range(width)] for y in range(height)]

    def free(x, y):
        here, above, below = lum[y][x], lum[y - 1][x], lum[y + 1][x]
        return abs(here - above) > RULE_CONTRAST and abs(here - below) > RULE_CONTRAST \
            and abs(above - below) <= RULE_CONTRAST

    for y in range(1, height - 1):
        x = 0
        while x < width:
            start, ink = x, lum[y][x]
            while x < width and abs(lum[y][x] - ink) <= RULE_CONTRAST:
                x += 1
            if RULE_MIN_WIDTH <= x - start < width and all(free(i, y) for i in range(start, x)):
                for i in range(start, x):
                    dst[i, y] = px[i, y - 1]
    out.save(target)
    return target


# A menu bar sits within this many pixels of the top of the window frame.
MENU_BAND_DEPTH = 120


def menu_bar_word(path, rect, word):
    """The (left, top, width, height) of one menu-bar word inside `rect`.

    The bar is the topmost band of the window, so the match closest to the
    frame's top wins: a word of the same spelling in the document below it is
    not the menu item.
    """
    left, top, right, _ = rect
    best = None
    for text, wl, wt, ww, wh, _ in _tsv_words(path):
        if text.strip(".:").lower() != word.lower():
            continue
        if not (left <= wl and wl + ww <= right and top <= wt <= top + MENU_BAND_DEPTH):
            continue
        if best is None or wt < best[1]:
            best = (wl, wt, ww, wh)
    if best is not None:
        return best
    # Sparse full-frame OCR can discard the short, underlined menu glyphs.
    # Segment overlapping rows and enlarge them; require the complete menu
    # sequence on one painted row before accepting coordinates from a crop.
    from PIL import Image
    captions = ("file", "edit", "format", "view", "help")
    scale, band, step = 3, 40, 20
    with Image.open(path) as image, tempfile.TemporaryDirectory(prefix="notepad-menu-") as directory:
        end = min(rect[3], top + MENU_BAND_DEPTH)
        for y in range(top, end, step):
            crop = image.crop((left, y, right, min(y + band, end)))
            target = Path(directory) / "band.png"
            crop.resize((crop.width * scale, crop.height * scale)).save(target)
            for line in painted_rows(list(_tsv_words(target))):
                texts = [row[0].strip(".:").lower() for row in line]
                for start in range(len(texts) - len(captions) + 1):
                    if tuple(texts[start:start + len(captions)]) != captions:
                        continue
                    for text, x, dy, width, height, _ in line[start:start + len(captions)]:
                        if text.strip(".:").lower() == word.lower():
                            return left + x // scale, y + dy // scale, (width + scale - 1) // scale, (height + scale - 1) // scale
    return None


def painted_rows(words):
    """OCR words grouped into rows by where they are painted, left to right.
    Sparse-text OCR numbers each word its own block, so its line keys never
    join a menu bar's five captions; two words share a row when each one's
    vertical centre lies inside the other's box."""
    rows = []
    for word in sorted(words, key=lambda row: (row[2], row[1])):
        centre = word[2] + word[4] / 2
        for row in rows:
            head = row[0]
            if head[2] <= centre <= head[2] + head[4] and word[2] <= head[2] + head[4] / 2 <= word[2] + word[4]:
                row.append(word)
                break
        else:
            rows.append([word])
    return [sorted(row, key=lambda row: row[1]) for row in rows]
