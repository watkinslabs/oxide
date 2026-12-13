//! Text attributes belong to the same canonical DC as its pixels and font.
use super::{Font, GdiError, GdiManager};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextAttributes {
    /// COLORREFs as set, every form included; resolved at each use
    /// (`GdiManager::dc_rgb`).
    pub foreground: u32,
    pub background: u32,
    pub background_mode: u32,
    pub alignment: u32,
    pub current_position: (i32, i32),
}

impl Default for TextAttributes {
    fn default() -> Self {
        Self { foreground: 0, background: 0x00ff_ffff, background_mode: 2,
            alignment: 0, current_position: (0, 0) }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextState { pub font: Font, pub attributes: TextAttributes, pub width: i32, pub height: i32,
    /// Justification amount per break character and the remainder distributed
    /// one unit at a time over the leading break characters.
    pub break_extra: i32, pub break_rem: i32,
    /// Snapshot-only MM_TEXT translation; never another mutable DC attribute owner.
    pub origin: (i64, i64) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextAttribute { Foreground, Background, BackgroundMode, Alignment }

impl GdiManager {
    /// Import the client-projected text fields before an operation that reads
    /// them. The client record is their store for NT-owned DCs. # C: O(DCs)
    pub fn load_text_attributes(&mut self, dc: u32, attributes: TextAttributes) -> Result<(), GdiError> {
        let (_, state) = self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        state.ensure_active()?;
        state.text = attributes;
        Ok(())
    }

    /// An owned snapshot remains valid after the caller releases the GDI lock.
    /// # C: O(DCs + fonts)
    pub fn text_state(&self, dc: u32) -> Result<TextState, GdiError> {
        let (_, state) = self.dcs.iter().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        state.ensure_active()?;
        Ok(TextState { font: self.selected_font(dc)?, attributes: state.text, width: state.width, height: state.height,
            break_extra: state.justification.0, break_rem: state.justification.1, origin: (0, 0) })
    }

    /// Return the previous value; invalid input leaves the DC unchanged.
    /// # C: O(DCs)
    pub fn set_text_attribute(&mut self, dc: u32, attribute: TextAttribute, value: u32) -> Result<u32, GdiError> {
        let (_, state) = self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        state.ensure_active()?;
        let field = match attribute {
            TextAttribute::Foreground => &mut state.text.foreground,
            TextAttribute::Background => &mut state.text.background,
            TextAttribute::BackgroundMode if value == 1 || value == 2 => &mut state.text.background_mode,
            TextAttribute::Alignment if valid_alignment(value) => &mut state.text.alignment,
            _ => return Err(GdiError::InvalidText),
        };
        Ok(core::mem::replace(field, value))
    }

    /// Store the justification split already computed for this device context. # C: O(DCs)
    pub fn set_justification(&mut self, dc: u32, split: (i32, i32)) -> Result<(), GdiError> {
        let (_, state) = self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        state.ensure_active()?;
        state.justification = split;
        Ok(())
    }

    /// MoveTo/current-position updates use the same DC owner. # C: O(DCs)
    pub fn set_text_position(&mut self, dc: u32, position: (i32, i32)) -> Result<(i32, i32), GdiError> {
        // An open path takes the new position as the origin of its next stroke.
        if self.path_recording(dc).unwrap_or(false) { self.path_move_to(dc, position.0, position.1)?; }
        self.set_text_position_without_path(dc, position)
    }

    /// Update the DC current position after a drawing operation that has
    /// already advanced the path's own stroke cursor. # C: O(DCs)
    pub fn set_text_position_without_path(&mut self, dc: u32, position: (i32, i32)) -> Result<(i32, i32), GdiError> {
        let (_, state) = self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        state.ensure_active()?;
        Ok(core::mem::replace(&mut state.text.current_position, position))
    }
}

fn valid_alignment(value: u32) -> bool {
    value & !0x011f == 0 && matches!(value & 6, 0 | 2 | 6) && matches!(value & 0x18, 0 | 8 | 0x18)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_selected_font_are_snapshots_of_one_owner() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(20, 30).unwrap();
        let old = gdi.text_state(dc).unwrap();
        assert_eq!(old.attributes, TextAttributes::default());
        let font = Font::sized(22, 11, 700, true);
        let handle = gdi.create_font(font).unwrap();
        gdi.select_font(dc, handle).unwrap();
        assert_eq!(gdi.text_state(dc).unwrap().font, font);
        assert_eq!(Some(old.font), gdi.stock_font(super::super::DEFAULT_DC_FONT_HANDLE));
        gdi.delete_object(handle).unwrap();
        assert_eq!(gdi.text_state(dc).unwrap().font, font);
        gdi.select_font(dc, super::super::DEFAULT_DC_FONT_HANDLE).unwrap();
        assert_eq!(gdi.text_state(dc).unwrap().font, old.font);
    }

    #[test]
    fn justification_is_device_context_state_read_back_with_the_text_snapshot() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(4, 4).unwrap();
        let state = gdi.text_state(dc).unwrap();
        assert_eq!((state.break_extra, state.break_rem), (0, 0));
        assert_eq!(gdi.set_justification(dc, (3, 1)), Ok(()));
        let state = gdi.text_state(dc).unwrap();
        assert_eq!((state.break_extra, state.break_rem), (3, 1));
        // A second device context keeps its own justification.
        let other = gdi.create_dc(4, 4).unwrap();
        assert_eq!(gdi.text_state(other).unwrap().break_extra, 0);
        assert_eq!(gdi.set_justification(0, (1, 0)), Err(GdiError::NoSuchObject));
        gdi.delete_object(dc).unwrap();
        assert_eq!(gdi.set_justification(dc, (1, 0)), Err(GdiError::NoSuchObject));
    }

    #[test]
    fn mutation_returns_old_value_and_invalid_requests_are_atomic() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(1, 1).unwrap();
        assert_eq!(gdi.set_text_attribute(dc, TextAttribute::Foreground, 0x123456), Ok(0));
        assert_eq!(gdi.set_text_attribute(dc, TextAttribute::BackgroundMode, 1), Ok(2));
        assert_eq!(gdi.set_text_position(dc, (-3, 4)), Ok((0, 0)));
        let old = gdi.text_state(dc).unwrap();
        for (kind, value) in [(TextAttribute::BackgroundMode, 3), (TextAttribute::Alignment, 4),
            (TextAttribute::Alignment, u32::MAX)] {
            assert_eq!(gdi.set_text_attribute(dc, kind, value), Err(GdiError::InvalidText));
            assert_eq!(gdi.text_state(dc).unwrap(), old);
        }
        // A palette index is kept as set, not refused or flattened.
        assert_eq!(gdi.set_text_attribute(dc, TextAttribute::Background, 0x0100_0009), Ok(0x00ff_ffff));
        assert_eq!(gdi.text_state(dc).unwrap().attributes.background, 0x0100_0009);
        assert_eq!(gdi.text_state(0), Err(GdiError::NoSuchObject));
        gdi.delete_object(dc).unwrap();
        assert_eq!(gdi.text_state(dc), Err(GdiError::NoSuchObject));
    }
}
