//! Realized faces of the session: the one owner of every kernel reader's text
//! metrics. A logical font is realized by the font backend before any of its
//! metrics are read, and the answer is kept here per face; a face that has
//! not been realized has no metrics at all, so no reader can fall back to a
//! guess beside the face the glyphs are rasterized in.
use super::{FaceCells, Font};
use sync::{Spinlock, TaskList};

/// Faces kept realized at once. A face pushed out is realized again by its
/// next reader, so the bound costs a backend round trip, never a wrong number.
pub const REALIZED_FACES: usize = 16;

struct Realized { slots: [Option<(Font, FaceCells)>; REALIZED_FACES], next: usize }

static REALIZED: Spinlock<Realized, TaskList> = Spinlock::new(Realized { slots: [None; REALIZED_FACES], next: 0 });

/// Keep the realization the backend answered for one face, replacing an
/// earlier one of the same face or else the oldest slot. # C: O(REALIZED_FACES)
pub fn publish_realized_face(font: Font, cells: FaceCells) {
    let mut table = REALIZED.lock();
    if let Some(slot) = table.slots.iter_mut().find(|slot| slot.is_some_and(|(face, _)| face == font)) {
        *slot = Some((font, cells));
        return;
    }
    let index = table.next;
    table.slots[index] = Some((font, cells));
    table.next = (index + 1) % REALIZED_FACES;
}

/// The realization of one face, absent until the backend has realized it.
/// # C: O(REALIZED_FACES)
pub fn realized_face(font: Font) -> Option<FaceCells> {
    REALIZED.lock().slots.iter().flatten().find(|(face, _)| *face == font).map(|(_, cells)| *cells)
}

#[cfg(test)]
#[path = "tests/realized.rs"]
mod tests;
