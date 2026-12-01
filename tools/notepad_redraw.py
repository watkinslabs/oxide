"""Visible redraw checks for the Notepad acceptance run.

Every pixel of Notepad's client area that no live dialog covers must match the
frame taken before any dialog opened: an area a dialog vacated (moved away,
closed, or uncovered by another dialog closing above it) that still shows the
dialog is an exposed region nobody repainted.
"""
import time
from pathlib import Path
from notepad_dialogs import dialog_rect, control_word, PAINT_SECONDS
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

    def dialog(self, label, title, captions):
        def painted(path):
            rect = dialog_rect(path, title)
            if rect is None or not all(control_word(path, rect, c) for c in captions):
                return None
            return rect
        return self.wait(label, painted)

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
        path, find = self.dialog("redraw-find", "Find", ("Cancel",))
        self.clean("redraw-find-open", [find])
        print(f"windows-notepad-acceptance: R1 PASS (Find opened at {find}, nothing else disturbed)")
        # R2: the dialog dragged away; the area it vacated must be repainted.
        self.drag_title(path, find)

        def moved(frame):
            rect = dialog_rect(frame, "Find")
            return rect if rect is not None and rect != find and control_word(frame, rect, "Cancel") else None
        path, find = self.wait("redraw-find-moved", moved)
        self.clean("redraw-find-vacated", [find])
        print(f"windows-notepad-acceptance: R2 PASS (Find dragged to {find}, vacated area repainted)")
        # R3: a modal dialog over the first one, then closed; both what it
        # covered of the document and of the Find dialog must come back.
        self.key("alt", "h")
        self.wait("redraw-help-menu", lambda frame: "about" in r.ocr_raw(frame).lower())
        self.key("a")
        path, about = self.dialog("redraw-about", "About Notepad", ("OK",))
        self.click_caption(path, about, "OK")
        self.wait("redraw-about-closed", lambda frame: dialog_rect(frame, "About Notepad") is None)
        path, find_again = self.dialog("redraw-find-after-about", "Find", ("Cancel",))
        self.clean("redraw-about-vacated", [find_again])
        print("windows-notepad-acceptance: R3 PASS (About over Find closed, both repainted)")
        # R4: the first dialog closed; the document is whole again.
        self.click_caption(path, find_again, "Cancel")
        self.wait("redraw-find-closed", lambda frame: dialog_rect(frame, "Find") is None)
        final = self.clean("redraw-final", [])
        r.crop_image(final, self.area, Path(f"{r.SCREEN}-redraw-final-client.png"))
        print("windows-notepad-acceptance: R4 PASS (all dialogs closed, document matches baseline)")

    def click_caption(self, path, rect, caption):
        point = control_word(path, rect, caption)
        if point is None:
            self.runner.die(f"redraw: {caption} caption absent inside dialog {rect}")
        width, height = self.runner.image_size(path)
        self.runner.click(self.conn, *point, width, height)
        time.sleep(0.2)
        self.runner.pointer_to(self.conn, 2, height - 2, width, height)
