//! Colour resolution into the pixels a context draws; 31fk§4.
//! The sole owner of colour to destination pixel and of the monochrome rules:
//! - A COLORREF names an RGB colour, a palette entry of the context's
//!   palette (PALETTEINDEX; an index past the palette takes entry 0), or a raw
//!   destination pixel (DIBINDEX; any index the depth can store, else 0).
//! - A plain resolution maps to the nearest colour-table entry.
//! - A monochrome destination resolves a drawing foreground (pen, brush,
//!   text) differently: an exact table-entry match keeps that entry; any other
//!   colour takes the entry opposite the background colour's nearest one,
//!   except the background colour itself, which takes its nearest. An opaque
//!   background beside such a foreground is the foreground's opposite entry
//!   unless the foreground colour is the background colour.
//! - A copy into a monochrome bitmap with no colour table sets exactly the bits
//!   whose stored source value equals the source background colour encoded in
//!   the source's own format.
use super::{Bitmap, Rgb, encode, pixels, resolve};
use super::super::GdiManager;

/// COLORREF forms, selected by the high word.
const PALETTEINDEX_FLAG: u32 = 0x0100_0000;
const DIBINDEX_TAG: u32 = 0x10ff;
const INDEX_MASK: u32 = 0xffff;
const RGB_MASK: u32 = 0x00ff_ffff;
const MONO_BPP: u32 = 1;

/// What one COLORREF names on a context's destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DcColor {
    /// An XRGB colour still to be mapped onto the destination.
    Rgb(u32),
    /// A raw stored pixel value.
    Pixel(u32),
}

/// COLORREF (0x00bbggrr) to the canonical XRGB word. # C: O(1)
pub fn colorref_xrgb(color: u32) -> u32 { ((color & 0xff) << 16) | (color & 0xff00) | ((color >> 16) & 0xff) }

/// Monochrome foreground index: an exact entry keeps it, the background colour
/// takes its nearest entry, every other colour the opposite one. # C: O(1)
pub fn mono_foreground_index(table: &[Rgb; 2], color: u32, background: u32) -> u32 {
    mono_index(table, color, background, color & RGB_MASK == background & RGB_MASK)
}

fn mono_index(table: &[Rgb; 2], color: u32, background: u32, same: bool) -> u32 {
    let color = color & RGB_MASK;
    if color == table[0].xrgb() { return 0; }
    if color == table[1].xrgb() { return 1; }
    let nearest = pixels::nearest_index(table, background & RGB_MASK);
    if same { nearest } else { nearest ^ 1 }
}

/// Monochrome opaque-background index beside one foreground colour. # C: O(1)
pub fn mono_background_index(table: &[Rgb; 2], foreground: u32, background: u32) -> u32 {
    let index = mono_foreground_index(table, foreground, background);
    if foreground & RGB_MASK == background & RGB_MASK { index } else { index ^ 1 }
}

/// Stored value a copy into a table-less monochrome bitmap compares each source
/// value against: the background's nearest entry at indexed depths, its encoded
/// word at direct depths (an A8R8G8B8 word with a zero alpha byte). # C: O(table)
pub fn mono_key(source: &Bitmap, background: u32) -> u32 {
    encode(source.bpp, background & RGB_MASK, source.color_table(), source.masks())
}

impl GdiManager {
    /// The two-entry table of a selected monochrome bitmap; a device-dependent
    /// one holds black and white. None for every other destination, a context's
    /// own direct-colour storage included. # C: O(DCs + bitmaps)
    pub fn dc_mono_table(&self, dc: u32) -> Option<[Rgb; 2]> {
        let bitmap = self.bitmap(self.dc_bitmap(dc)?).ok()?;
        if bitmap.bpp != MONO_BPP { return None; }
        let table = bitmap.color_table();
        Some([table.first().copied().unwrap_or_default(), table.get(1).copied().unwrap_or_default()])
    }

    /// Resolve the COLORREF forms against a context: its palette for a palette
    /// index, its destination depth for a raw pixel index. # C: O(DCs + bitmaps + palettes)
    pub fn dc_colorref(&self, dc: u32, colorref: u32) -> DcColor {
        if colorref >> 16 == DIBINDEX_TAG {
            let index = colorref & INDEX_MASK;
            let bpp = self.dc_bitmap(dc).and_then(|handle| self.bitmap(handle).ok()).map(|bitmap| bitmap.bpp);
            let storable = bpp.is_some_and(|bpp| pixels::is_indexed(bpp) && index < 1 << bpp);
            return DcColor::Pixel(if storable { index } else { 0 });
        }
        if colorref & PALETTEINDEX_FLAG != 0 {
            let palette = self.dc_palette(dc).unwrap_or(super::super::stock::DEFAULT_PALETTE_HANDLE);
            let entry = self.palette_entry(palette, colorref & INDEX_MASK).or_else(|| self.palette_entry(palette, 0));
            return DcColor::Rgb(entry.map_or(0, |entry| entry.xrgb()));
        }
        DcColor::Rgb(colorref_xrgb(colorref & RGB_MASK))
    }

    /// XRGB colour one COLORREF names on a context, before any mapping onto
    /// the destination: the colour itself, the palette entry a PALETTEINDEX
    /// selects, or the destination table entry a DIBINDEX selects (black
    /// with no table or past it). Text and background colours stay
    /// COLORREFs in their record and resolve here at each use.
    /// # C: O(DCs + bitmaps + palettes)
    pub fn dc_rgb(&self, dc: u32, colorref: u32) -> u32 {
        match self.dc_colorref(dc, colorref) { DcColor::Rgb(color) => color, pixel => self.dc_resolved_xrgb(dc, pixel) }
    }

    /// XRGB colour a pixel resolution stores on a context's destination,
    /// without the monochrome foreground rule: the colour itself on a direct
    /// surface. # C: O(DCs + bitmaps + table)
    pub fn dc_resolved_xrgb(&self, dc: u32, color: DcColor) -> u32 {
        let bitmap = self.dc_bitmap(dc).and_then(|handle| self.bitmap(handle).ok());
        match (color, bitmap) {
            (DcColor::Pixel(raw), Some(bitmap)) => resolve(bitmap.bpp, raw, bitmap.color_table(), bitmap.masks()) & RGB_MASK,
            (DcColor::Rgb(xrgb), Some(bitmap)) => {
                let raw = encode(bitmap.bpp, xrgb, bitmap.color_table(), bitmap.masks());
                resolve(bitmap.bpp, raw, bitmap.color_table(), bitmap.masks()) & RGB_MASK
            }
            (DcColor::Pixel(raw), None) => raw & RGB_MASK,
            (DcColor::Rgb(xrgb), None) => xrgb,
        }
    }

    /// One-bit DIBs compare table entries by RGB but compare the original
    /// COLORREFs for the background exception. Palette tags matter there.
    /// Table-less bitmaps still require brush dithering. # C: O(DCs + bitmaps + palettes)
    pub(crate) fn foreground_colorref(&self, dc: u32, foreground: u32, background: u32) -> DcColor {
        let color = self.dc_colorref(dc, foreground);
        if let DcColor::Rgb(rgb) = color {
            if let Some(table) = self.dc_mono_table(dc) {
                if !self.dc_is_table_less_mono(dc) {
                    return DcColor::Pixel(mono_index(&table, rgb, self.dc_rgb(dc, background), foreground == background));
                }
            }
        }
        color
    }

    /// Resolve a drawing foreground once, before the stroke takes the
    /// destination mutably. Raw DIB indices bypass RGB quantization.
    /// # C: O(DCs + bitmaps + colour table)
    pub(crate) fn foreground_pixel(&self, dc: u32, color: DcColor, background: u32) -> u32 {
        let rgb = match color { DcColor::Pixel(value) => return value, DcColor::Rgb(rgb) => rgb };
        let Some(bitmap) = self.dc_bitmap(dc).and_then(|handle| self.bitmap(handle).ok()) else { return rgb; };
        if let Some(table) = self.dc_mono_table(dc) { return mono_foreground_index(&table, rgb, background); }
        encode(bitmap.bpp, rgb, bitmap.color_table(), bitmap.masks())
    }

    /// A drawing foreground on this context's destination, XRGB in and out: a
    /// monochrome destination applies the foreground rule, every other one
    /// answers the colour unchanged. # C: O(DCs + bitmaps)
    pub fn dc_foreground(&self, dc: u32, color: u32, background: u32) -> u32 {
        match self.dc_mono_table(dc) {
            Some(table) => table[mono_foreground_index(&table, color, background) as usize].xrgb(),
            None => color,
        }
    }

    /// The opaque background drawn beside one foreground, XRGB in and out.
    /// # C: O(DCs + bitmaps)
    pub fn dc_background(&self, dc: u32, foreground: u32, background: u32) -> u32 {
        match self.dc_mono_table(dc) {
            Some(table) => table[mono_background_index(&table, foreground, background) as usize].xrgb(),
            None => background,
        }
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_pixel_color.rs"]
mod tests;
