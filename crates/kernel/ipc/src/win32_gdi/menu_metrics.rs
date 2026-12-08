//! Cells one menu bar and its popups are measured with, taken from the
//! nonclient profile's menu font rather than from the face a device context
//! happens to carry. The same font is selected into the device context the
//! items draw through, so an item rectangle and the run inside it are
//! measured by one face.
//!
//! The reference measures each label with the selected menu font's own text
//! extent and pads the item by twice the face's character size, which it
//! reaches through one measurement of a fifty-two letter sample. Both numbers
//! come from the menu face's realization (`realized`): the face is realized
//! before a menu is measured, and every later measurement sums its advances
//! in place. A face nothing has realized has no menu metrics.
use super::{menu_font, realized_face, FaceCells, GdiError, GdiManager, MENU_HEIGHT};
#[cfg(test)]
use sync::{Spinlock, TaskList};

/// Rows the menu band clears above the menu font's own cell. The normalized
/// profile floors its stored menu height by the same margin over the face's
/// cell height.
const BAND_MARGIN: i32 = 2;

/// Rows the band adds above the tallest item it holds.
const BAND_BORDER: i32 = 1;

/// Cells one menu is measured with, and the band a bar of them claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MenuMetrics { pub char_width: i32, pub char_height: i32, pub bar_height: i32, pub cells: FaceCells }

impl MenuMetrics {
    /// Cells of a fixed-pitch fixture face whose baseline is its cell bottom.
    /// # C: O(N_cells)
    #[cfg(test)]
    pub fn uniform(char_width: i32, char_height: i32, bar_height: i32) -> Self {
        Self { char_width, char_height, bar_height, cells: FaceCells::uniform(char_width, char_height, char_height) }
    }

    /// Cells of a face whose advances have been measured: the character size
    /// is the one the sample quotes, never a caller's guess. # C: O(1)
    pub fn measured(cells: FaceCells, bar_height: i32) -> Self {
        let (char_width, char_height) = cells.char_size();
        Self { char_width, char_height, bar_height, cells }
    }

    /// Measure one realized face for menu use: the character size and cell
    /// height it reports, and the band a bar drawn in it claims. The band is
    /// the profile's menu height, raised when the face is too tall to sit in
    /// it, plus the one row of top border a bar begins with. # C: O(N_cells)
    pub fn from_face(cells: FaceCells) -> Self {
        let (_, char_height) = cells.char_size();
        let menu_height = MENU_HEIGHT.max(BAND_MARGIN.saturating_add(char_height));
        Self::measured(cells, menu_height.saturating_add(BAND_BORDER))
    }
}

/// Cells the profile's menu font measures every menu with, once that face is
/// realized. # C: O(N_cells)
pub fn menu_bar_metrics() -> Option<MenuMetrics> { menu_font().and_then(realized_face).map(MenuMetrics::from_face) }

impl GdiManager {
    /// The process's menu font object, created once and reused by every menu
    /// paint the way the reference keeps one menu `HFONT` per process. A
    /// deleted or restyled face is replaced rather than handed back.
    /// # C: O(N_objects)
    pub fn menu_face(&mut self) -> Result<u32, GdiError> {
        let font = menu_font().ok_or(GdiError::NoSuchObject)?;
        if let Some((handle, cached)) = self.menu_face {
            if cached == font && self.contains_object(handle) { return Ok(handle); }
        }
        let handle = self.create_font(font)?;
        self.menu_face = Some((handle, font));
        Ok(handle)
    }
}

/// Serialises the tests that read the session-wide menu face against the one
/// that replaces it, because the face is one record for the whole session.
/// # C: O(1)
#[cfg(test)]
pub fn face_test_lock() -> &'static Spinlock<(), TaskList> {
    static LOCK: Spinlock<(), TaskList> = Spinlock::new(());
    &LOCK
}

/// Realize the profile's menu face as a fixed-pitch fixture, the one every
/// test measuring a menu reads; the caller holds `face_test_lock`.
/// # C: O(REALIZED_FACES)
#[cfg(test)]
pub fn fixture_menu_face() -> MenuMetrics {
    if let Some(font) = menu_font() { super::publish_realized_face(font, FaceCells::uniform(6, 15, 12)); }
    menu_bar_metrics().unwrap()
}

#[cfg(test)]
#[path = "tests/menu_metrics.rs"]
mod tests;
