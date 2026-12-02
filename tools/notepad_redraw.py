"""Visible redraw checks for the Notepad acceptance run.

Every pixel of Notepad's client area that no live dialog covers must match the
frame taken before any dialog opened: an area a dialog vacated (moved away,
closed, or uncovered by another dialog closing above it) that still shows the
dialog is an exposed region nobody repainted.
"""
import time
from pathlib import Path
from notepad_dialogs import words, PAINT_SECONDS
from notepad_evidence import _tsv_words
from notepad_evidence import menu_bar_word

# Pixels whose largest channel difference from the baseline exceeds this count
# as changed; below it is antialiasing and cursor blending.
PIXEL_DELTA = 48
# Changed pixels tolerated in a compared area (the blinking caret).
TOLERATED_PIXELS = 160
# Shadow and border margin kept around a live dialog's measured rectangle.
DIALOG_MARGIN = 12
# Title-bar drag: distance and step count of the pointer path.
DRAG_DX, DRAG_DY, DRAG_STEPS = 260, 170, 12


# A dialog's body is the 3D face colour; its title is the OCR line above it.
FACE = (212, 208, 200)
FACE_TOLERANCE = 5
# Distance below the title text where the face begins (GNOME header height).
BODY_PROBE = 16
# Smallest face area accepted as a dialog body.
MIN_BODY = 60 * 30


def title_box(path, title):
    """The OCR line reading exactly `title`: (left, top, right, bottom)."""
    rows = list(_tsv_words(path))
    for key in dict.fromkeys(row[5] for row in rows):
        line = [row for row in rows if row[5] == key]
        if words(" ".join(row[0] for row in line)) == words(title):
            return (min(r[1] for r in line), min(r[2] for r in line),
                    max(r[1] + r[3] for r in line), max(r[2] + r[4] for r in line))
    return None


def dialog_rect(path, title):
    """Title plus the connected face-coloured body below it, or None."""
    from PIL import Image
    box = title_box(path, title)
    if box is None:
        return None
    with Image.open(path) as image:
        image = image.convert("RGB")
        px, (width, height) = image.load(), image.size
        x0, y0 = (box[0] + box[2]) // 2, box[3] + BODY_PROBE
        if y0 >= height:
            return None
        # The face colour is the theme's, read from the dialog itself just
        # below its title; a flood of that colour is the dialog body.
        sample = px[x0, y0]
        face = lambda c: all(abs(c[i] - sample[i]) <= FACE_TOLERANCE for i in range(3))
        start = (x0, y0)
        if start is None:
            return None
        seen, stack = {start}, [start]
        left = right = start[0]; bottom = start[1]
        while stack:
            x, y = stack.pop()
            left, right, bottom = min(left, x), max(right, x), max(bottom, y)
            for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
                if 0 <= nx < width and box[3] < ny < height and (nx, ny) not in seen and face(px[nx, ny]):
                    seen.add((nx, ny)); stack.append((nx, ny))
        if len(seen) < MIN_BODY:
            return None
        return left, box[1] - 14, right + 1, bottom + 1


def face_colour(path, rect):
    """The dialog body's colour, sampled just inside its body."""
    from PIL import Image
    left, top, _, _ = rect
    with Image.open(path) as image:
        return image.convert("RGB").getpixel((left + 4, top + 45))


def face_at(path, rect, face=FACE):
    """`rect` (a dialog found earlier) still shows its face-coloured body."""
    from PIL import Image
    left, top, right, bottom = rect
    FACE_ = face
    with Image.open(path) as image:
        px = image.convert("RGB").load()
        probes = [(x, y) for x in range(left + 8, right - 8, 24) for y in range(top + 40, bottom - 4, 24)]
        hits = sum(all(abs(px[x, y][i] - FACE_[i]) <= FACE_TOLERANCE for i in range(3)) for x, y in probes)
    return hits * 2 >= len(probes)


def client_rect(runner, path):
    """Notepad's client area below its menu bar, or None."""
    rect = runner.locate_notepad_window(path)
    if rect is None:
        return None
    menu = menu_bar_word(path, rect, "File")
    if menu is None:
        return None
    left, _, right, bottom = rect
    return left + 3, menu[1] + menu[3] + 4, right - 3, bottom - 3


def changed_pixels(base, frame, area, holes):
    """Count changed pixels of `area`, skipping pixels inside any hole."""
    from PIL import Image
    with Image.open(base) as a, Image.open(frame) as b:
        a, b = a.convert("RGB"), b.convert("RGB")
        pa, pb = a.load(), b.load()
        left, top, right, bottom = area
        count, first = 0, None
        for y in range(top, bottom):
            for x in range(left, right):
                if any(h[0] <= x < h[2] and h[1] <= y < h[3] for h in holes):
                    continue
                ca, cb = pa[x, y], pb[x, y]
                if max(abs(ca[0] - cb[0]), abs(ca[1] - cb[1]), abs(ca[2] - cb[2])) > PIXEL_DELTA:
                    count += 1
                    first = first or (x, y)
        return count, first


def grown(rect):
    left, top, right, bottom = rect
    return left - DIALOG_MARGIN, top - 30, right + DIALOG_MARGIN, bottom + DIALOG_MARGIN


class RedrawChecks:
    def __init__(self, runner, conn, deadline, guest=None):
        self.runner, self.conn, self.deadline, self.guest = runner, conn, deadline, guest
        self.base = None
        self.area = None

    def key(self, *names):
        self.runner.keys_immediate(self.conn, *names)

    def wait(self, label, predicate):
        end = min(self.deadline, time.monotonic() + PAINT_SECONDS)
        last = None
        while True:
            if self.guest is not None and self.guest.poll() is not None:
                self.runner.die(f"QEMU exited during {label}")
            path, _ = self.runner.screenshot(self.conn, label)
            result = predicate(path)
            if result:
                return path, result
            last = path
            if time.monotonic() >= end:
                self.runner.die(f"redraw: {label} was not visibly verified; retained {last}")
            time.sleep(0.25)

    def dialog(self, label, title):
        """The dialog's rectangle once two consecutive frames agree on it: a
        dialog whose controls are still drawing measures short."""
        seen = [None]

        def settled(path):
            rect = dialog_rect(path, title)
            stable = rect is not None and rect == seen[0]
            seen[0] = rect
            return rect if stable else None
        return self.wait(label, settled)

    def clean(self, label, holes):
        """Wait until the client area outside `holes` matches the baseline."""
        detail = {}

        def matches(path):
            count, first = changed_pixels(self.base, path, self.area, [grown(h) for h in holes])
            detail.update(count=count, first=first)
            return count <= TOLERATED_PIXELS
        end = min(self.deadline, time.monotonic() + PAINT_SECONDS)
        while True:
            path, _ = self.runner.screenshot(self.conn, label)
            if matches(path):
                print(f"redraw: {label} clean ({detail['count']} px changed outside live dialogs)")
                return path
            if time.monotonic() >= end:
                self.runner.die(f"redraw: {label}: {detail['count']} px of Notepad's client area still differ "
                                f"from the baseline outside live dialogs (first at {detail['first']}); "
                                f"exposed region not repainted; retained {path}")
            time.sleep(0.25)

    def drag_title(self, path, rect):
        width, height = self.runner.image_size(path)
        left, top, right, _ = rect
        x, y = (left + right) // 2, top + 6
        self.runner.pointer_to(self.conn, x, y, width, height)
        time.sleep(0.2)
        self.runner.button(self.conn, True)
        for step in range(1, DRAG_STEPS + 1):
            time.sleep(0.08)
            self.runner.pointer_to(self.conn, x + DRAG_DX * step // DRAG_STEPS,
                                   y + DRAG_DY * step // DRAG_STEPS, width, height)
        time.sleep(0.2)
        self.runner.button(self.conn, False)
        self.runner.pointer_to(self.conn, 2, height - 2, width, height)

    def run(self):
        r = self.runner
        # Park the pointer off every window: a pointer over a title hides the
        # word the dialog is found by, and over the client it is a changed pixel.
        probe, _ = r.screenshot(self.conn, "redraw-pointer")
        width, height = r.image_size(probe)
        r.pointer_to(self.conn, 2, height - 2, width, height)
        time.sleep(0.3)
        self.base, _ = r.screenshot(self.conn, "redraw-base")
        self.area = client_rect(r, self.base)
        if self.area is None:
            r.die(f"redraw: no Notepad client area located; retained {self.base}")
        # R1: a dialog opened over the document.
        self.key("ctrl", "f")
        path, find = self.dialog("redraw-find", "Find")
        find_face = face_colour(path, find)
        self.clean("redraw-find-open", [find])
        print(f"windows-notepad-acceptance: R1 PASS (Find opened at {find}, nothing else disturbed)")
        # R2: the dialog dragged away; the area it vacated must be repainted.
        self.drag_title(path, find)

        def moved(frame):
            rect = dialog_rect(frame, "Find")
            return rect if rect is not None and abs(rect[0] - find[0]) + abs(rect[1] - find[1]) > 40 else None
        path, find = self.wait("redraw-find-moved", moved)
        self.clean("redraw-find-vacated", [find])
        print(f"windows-notepad-acceptance: R2 PASS (Find dragged to {find}, vacated area repainted)")
        # R3: a modal dialog over the first one, then closed; both what it
        # covered of the document and of the Find dialog must come back.
        # The menu belongs to Notepad: activate it by clicking its document
        # away from the dialog (an owned dialog stays above its owner).
        width, height = r.image_size(path)
        r.click(self.conn, self.area[0] + 40, self.area[3] - 40, width, height)
        time.sleep(0.3)
        r.pointer_to(self.conn, 2, height - 2, width, height)
        time.sleep(0.3)
        self.key("alt", "h")
        self.wait("redraw-help-menu", lambda frame: "about" in r.ocr_raw(frame).lower())
        self.key("a")
        path, about = self.dialog("redraw-about", "About Notepad")
        self.key("esc")
        self.wait("redraw-about-closed", lambda frame: dialog_rect(frame, "About Notepad") is None)
        # An inactive title is too faint to read; the dialog has not moved, so
        # its body is checked where it was.
        path, _ = self.wait("redraw-find-after-about", lambda frame: face_at(frame, find, find_face))
        find_again = find
        self.clean("redraw-about-vacated", [find_again])
        print("windows-notepad-acceptance: R3 PASS (About over Find closed, both repainted)")
        # R4: the first dialog closed; the document is whole again.
        self.focus_title(path, find_again)
        self.key("esc")
        self.wait("redraw-find-closed", lambda frame: dialog_rect(frame, "Find") is None)
        final = self.clean("redraw-final", [])
        r.crop_image(final, self.area, Path(f"{r.SCREEN}-redraw-final-client.png"))
        print("windows-notepad-acceptance: R4 PASS (all dialogs closed, document matches baseline)")

    def focus_title(self, path, rect):
        """Activate a dialog by clicking its title bar, then park the pointer."""
        width, height = self.runner.image_size(path)
        left, top, right, _ = rect
        self.runner.click(self.conn, (left + right) // 2, top + 6, width, height)
        time.sleep(0.3)
        self.runner.pointer_to(self.conn, 2, height - 2, width, height)
