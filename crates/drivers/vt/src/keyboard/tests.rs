// Module manifest: `handler` drives key events from the input core into the
// VT tty sink under each keyboard mode; `raw` pins the raw encodings.
#[path = "tests/handler.rs"]
mod handler;
#[path = "tests/raw.rs"]
mod raw;
