"""Visible dialog and file round-trip checks for the Notepad acceptance run."""
import re
import time
from pathlib import Path
from notepad_evidence import _tsv_words, frame_extent, crop_image, menu_bar_word, OCR_FOLD, upscaled, greyscale, text_in_crop, selection_text, without_rules

PAINT_SECONDS = 30

# Gap after each chord the dialog steps send (s).
KEY_GAP_SECONDS = 0.03


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def menu_words(ocr_raw, crop):
    """Words of one popup crop: the upscaled read holds the 8-pixel face
    (Format's Font... under a mnemonic rule, KI-2111), the selection read the
    highlighted first item a keyboard-opened menu shows (B4063). Each read
    runs on the crop and on its copy without mnemonic rules (KI-2116)."""
    found = []
    for source in (crop, without_rules(crop)):
        found += words(ocr_raw(upscaled(source))) + words(ocr_raw(source)) + words(selection_text(source))
    return found


def dialog_rect(path, title):
    """Locate a titled dialog, requiring measured chrome around its title."""
    from PIL import Image
    rows = list(_tsv_words(path))
    for key in dict.fromkeys(row[5] for row in rows):
        line = [row for row in rows if row[5] == key]
        if words(" ".join(row[0] for row in line)) != words(title):
            continue
        left = min(row[1] for row in line)
        right = max(row[1] + row[3] for row in line)
        top = min(row[2] for row in line)
        with Image.open(path) as image:
            frame = frame_extent(image, (left + right) // 2, top)
        if frame is not None and frame[2] > top + 40:
            return frame[0], top, frame[1], frame[2]
    return None


def control_word(path, rect, caption):
    """Require a caption below the title, wholly inside the dialog. The frame
    is read in colour, then in luminance: a default button's focus ring hides
    its caption from the colour read (`greyscale`)."""
    left, top, right, bottom = rect
    for source in (lambda: path, lambda: greyscale(path)):
        for text, x, y, width, height, _ in _tsv_words(source()):
            if words(text.translate(OCR_FOLD)) == words(caption.translate(OCR_FOLD)) and left <= x and x + width <= right \
                    and top + 20 < y and y + height <= bottom:
                return x + width // 2, y + height // 2
    return None


class DialogChecks:
    def __init__(self, runner, conn, deadline, guest=None, disk=None):
        """`disk(path, nonce)`: the guest's own bytes of `path`, `None` when absent."""
        self.runner, self.conn, self.deadline, self.guest, self.disk = runner, conn, deadline, guest, disk

    def key(self, *names):
        self.runner.keys_immediate(self.conn, *names)
        # A fast typist's pace. Back-to-back chords with no gap are input no
        # person produces; under load the guest loses part of such a burst
        # before the display server sees it (ledger row), which is measured
        # separately rather than through every dialog step.
        time.sleep(KEY_GAP_SECONDS)

    def wait(self, label, predicate):
        end = min(self.deadline, time.monotonic() + PAINT_SECONDS)
        # Every distinct rejected frame is kept: a blinking caret or cursor
        # alternates frames, and the last one alone hides what the other showed.
        rejected = {}
        while True:
            if self.guest is not None and self.guest.poll() is not None:
                self.runner.die(f"QEMU exited during {label}")
            path, digest = self.runner.screenshot(self.conn, label)
            result = predicate(path)
            if result:
                return path, result
            if digest not in rejected:
                kept = path.with_name(f"{path.stem}-rejected-{digest[:12]}{path.suffix}")
                kept.write_bytes(path.read_bytes())
                rejected[digest] = kept
            if time.monotonic() >= end:
                self.runner.die(f"{label} was not visibly verified; retained {', '.join(map(str, rejected.values()))}")
            time.sleep(0.25)

    def dialog(self, label, title, captions):
        def painted(path):
            rect = dialog_rect(path, title)
            if rect is None:
                return None
            if not all(control_word(path, rect, caption) for caption in captions):
                return None
            crop_image(path, rect, Path(f"{self.runner.SCREEN}-{label}-dialog.png"))
            return rect
        return self.wait(label, painted)

    def click_caption(self, path, rect, caption):
        point = control_word(path, rect, caption)
        if point is None:
            self.runner.die(f"{caption} caption absent inside dialog {rect}")
        width, height = self.runner.image_size(path)
        self.runner.click(self.conn, *point, width, height)

    def document(self, label, text):
        def painted(path):
            rect = self.runner.locate_notepad_window(path)
            if rect is None:
                return False
            # Exclude the title and menu: a filename containing the token is
            # not evidence that the edit control loaded the saved contents.
            left, top, right, bottom = rect
            menu = menu_bar_word(path, rect, "File")
            if menu is None:
                return False
            client = (left, menu[1] + menu[3], right, bottom)
            if client[1] >= bottom:
                return False
            crop = Path(f"{self.runner.SCREEN}-{label}-document.png")
            crop_image(path, client, crop)
            return text_in_crop(crop, text)
        return self.wait(label, painted)

    def filename(self, value):
        self.key("alt", "n")
        self.key("ctrl", "a")
        punctuation = {":": ("shift", "semicolon"), "\\": ("backslash",), ".": ("dot",), "-": ("minus",)}
        for char in value:
            self.key(*punctuation.get(char, (char,)))

    def run(self):
        r = self.runner
        self.open_from_menu()
        self.key("alt", "h")
        self.wait("help-menu", lambda path: "about" in words(r.ocr_raw(path)))
        self.key("a")
        path, rect = self.dialog("about", "About Notepad", ("OK", "license"))
        self.click_caption(path, rect, "OK")
        self.wait("about-closed", lambda path: dialog_rect(path, "About Notepad") is None)
        self.document("after-about", r.TOKEN)

        # Ctrl+S on an untitled document must open Save As.
        self.key("ctrl", "s")
        path, rect = self.dialog("save-as", "Save As", ("Save", "Cancel"))
        # Open the file-type combo using its mnemonic, then the standard
        # combo shortcut; require the second filter, not just the closed value.
        self.key("alt", "t")
        self.key("alt", "down")
        self.wait("save-type-dropdown", lambda path: self.dropdown(path, "Save As"))
        self.key("esc")
        filename = f"z:\\tmp\\notepad-{r.RUN}.txt"
        self.filename(filename)
        self.dialog("save-filename", "Save As", ("Save", "Cancel"))
        # The button's own mnemonic: "Save in:" also reads as the word Save.
        self.key("alt", "s")
        self.wait("saved", lambda path: dialog_rect(path, "Save As") is None
                  and f"notepad-{r.RUN}" in r.ocr(path))
        guest_path = f"/tmp/notepad-{r.RUN}.txt"
        self.on_disk("saved", guest_path, r.TOKEN)
        # Change the document and save again to exercise Save on a named file.
        updated = r.TOKEN + "-saved"
        self.key("ctrl", "a")
        r.type_text(self.conn, updated)
        self.document("edited-before-save", updated)
        self.key("ctrl", "s")
        self.key("ctrl", "n")
        self.wait("new-document", lambda path: "untitled" in words(r.ocr_raw(path))
                  and updated not in r.ocr(path))
        self.key("ctrl", "o")
        path, rect = self.dialog("open", "Open", ("Open", "Cancel"))
        self.key("alt", "t")
        self.key("alt", "down")
        self.wait("open-type-dropdown", lambda path: self.dropdown(path, "Open"))
        self.key("esc")
        self.filename(filename)
        path, rect = self.dialog("open-filename", "Open", ("Open", "Cancel"))
        self.click_caption(path, rect, "Open")
        self.wait("open-closed", lambda path: dialog_rect(path, "Open") is None)
        self.document("reopened-document", updated)
        self.on_disk("resaved", guest_path, updated)
        # Exercise both Cancel buttons with a clean, named document.
        self.key("alt", "f")
        self.wait("file-menu", lambda path: "save as" in " ".join(words(r.ocr_raw(path))))
        self.key("a")
        path, rect = self.dialog("save-as-cancel", "Save As", ("Save", "Cancel"))
        self.click_caption(path, rect, "Cancel")
        self.wait("save-as-cancelled", lambda path: dialog_rect(path, "Save As") is None)
        self.key("ctrl", "o")
        path, rect = self.dialog("open-cancel", "Open", ("Open", "Cancel"))
        self.click_caption(path, rect, "Cancel")
        self.wait("open-cancelled", lambda path: dialog_rect(path, "Open") is None)
        self.document("after-dialog-cancel", updated)
        self.menus()
        print("windows-notepad-acceptance: dialogs PASS (About, captions, Save As, Save, Open, file types, Cancel, content round trip, bytes on disk)")

    def on_disk(self, label, path, text):
        """The saved file holds exactly the document's text, read outside Wine."""
        if self.disk is None:
            return
        data = self.disk(path, label)
        if data != text.encode():
            self.runner.die(f"{label}: {path} holds {data!r} on disk, expected {text!r}")
        print(f"windows-notepad-acceptance: {label} on disk ({path}, {len(data)} bytes)")

    def open_from_menu(self):
        r = self.runner
        path, _ = r.screenshot(self.conn, "before-open-menu")
        rect = r.locate_notepad_window(path)
        item = menu_bar_word(path, rect, "File") if rect else None
        if item is None:
            r.die(f"File absent from Notepad menu bar; retained {path}")
        width, height = r.image_size(path)
        left, top, item_width, item_height = item
        # A QMP release acknowledgement precedes desktop delivery. Keep the
        # pointer on the clicked target while observing the resulting UI.
        r.click(self.conn, left + item_width // 2, top + item_height // 2, width, height)
        menu = (left, top, min(width, left + 320), min(height, top + 480))
        path, point = self.wait("open-menu-item", lambda frame: control_word(frame, menu, "Open"))
        r.click(self.conn, *point, width, height)
        path, rect = self.dialog("open-from-menu", "Open", ("Open", "Cancel"))
        self.click_caption(path, rect, "Cancel")
        self.wait("open-menu-cancelled", lambda frame: dialog_rect(frame, "Open") is None)
        self.document("after-open-menu", r.TOKEN)

    def menus(self):
        entries = (("File", "f", ("new", "open", "save", "exit")),
                   ("Edit", "e", ("undo", "copy", "paste", "replace", "select")),
                   ("Format", "o", ("word", "wrap", "font")),
                   ("View", "v", ("status", "bar")),
                   ("Help", "h", ("contents", "about")))
        for title, mnemonic, expected in entries:
            path, _ = self.runner.screenshot(self.conn, f"before-{title.lower()}-menu")
            rect = self.runner.locate_notepad_window(path)
            item = menu_bar_word(path, rect, title) if rect else None
            if item is None:
                self.runner.die(f"{title} absent from Notepad menu bar; retained {path}")
            width, height = self.runner.image_size(path)
            left, top, _, item_height = item
            box = (left, top + item_height, min(width, left + 320), min(height, top + 480))
            crop = Path(f"{self.runner.SCREEN}-{title.lower()}-menu.png")
            def painted(frame):
                crop_image(frame, box, crop)
                text = menu_words(self.runner.ocr_raw, crop)
                return all(word in text for word in expected)
            if painted(path):
                self.runner.die(f"{title} menu evidence already present before opening; retained {crop}")
            self.key("alt", mnemonic)
            self.wait(f"{title.lower()}-menu-items", painted)
            self.key("esc")
            self.wait(f"{title.lower()}-menu-dismissed", lambda frame: not painted(frame))

    def dropdown(self, path, title):
        rect = dialog_rect(path, title)
        if rect is None:
            return False
        crop = Path(f"{self.runner.SCREEN}-file-types.png")
        crop_image(path, rect, crop)
        text = words(self.runner.ocr_raw(upscaled(crop)))
        return "all" in text and "files" in text and "text" in text
