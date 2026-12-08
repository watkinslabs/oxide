"""Independent read of a file Notepad saved: the guest's root shell reads it
through the kernel's VFS, not through Wine, so a save the dialog reported is
checked against the bytes on disk.

The console echoes the typed command; the reply marker is assembled by
`printf` from parts, so the echo never matches it.
"""
import base64
import re
import time

TAG = "NOTEPAD-FILE"
# Bound on the shell answering one read.
READ_SECONDS = 30


def command(path, nonce):
    """Root-shell command printing `path`'s size and base64 contents."""
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path):
        raise ValueError(path)
    return (f"f={path}; printf '[%s-%s] size=%s data=%s end\\n' {TAG} {nonce} "
            f"\"$(stat -c %s $f 2>/dev/null || echo missing)\" \"$(base64 -w0 $f 2>/dev/null)\"\n").encode()


def parse(text, nonce):
    """`(found, bytes)` from the reply: `(True, None)` for a missing file,
    `(False, None)` before the reply has arrived."""
    match = re.search(re.escape(f"[{TAG}-{nonce}]") + r" size=(\d+|missing) data=([A-Za-z0-9+/=]*) end", text)
    if match is None:
        return False, None
    if match.group(1) == "missing":
        return True, None
    data = base64.b64decode(match.group(2))
    # A console line split by kernel output fails this and reads again.
    return (True, data) if len(data) == int(match.group(1)) else (False, None)


def read(send, text, path, nonce, clock=time.monotonic, pause=time.sleep):
    """Bytes of `path`, `None` when it does not exist; raises TimeoutError."""
    send(command(path, nonce))
    end = clock() + READ_SECONDS
    while clock() < end:
        found, data = parse(text(), nonce)
        if found:
            return data
        pause(0.1)
    raise TimeoutError(path)
