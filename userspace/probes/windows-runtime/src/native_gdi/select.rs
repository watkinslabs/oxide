//! Realization (`31ge§12`): one logical font selected to one listed face
//! and realized at its size, kept for every later request naming the same
//! logical font. Every text, measurement and query callback realizes
//! through here; no other face table exists.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use syscall::nt_native_gdi::LogicalFace;
use windows_gdi::{BitmapScale, CodePage, Identity, RasterFont, Simulations};
use super::matching::{self, Want};
use super::registry::{self, Face};

/// `OUT_TT_ONLY_PRECIS`: the request admits outline faces only.
const OUT_TT_ONLY_PRECIS: u8 = 7;
/// `lfWeight` above which a face without a bold style is emboldened.
const BOLD_THRESHOLD: i32 = 550;
/// `CP_SYMBOL`: a symbol face is indexed by the character's low byte.
const CP_SYMBOL: u32 = 42;
/// A logical width this many times the cell height or more is ignored.
const MAX_WIDTH_RATIO: i32 = 100;

/// One realization: the face, the name it reports, the charset it realizes
/// with, its cache number (assigned once, when it is first realized) and the
/// styles it synthesizes (bit 0 bold, bit 1 italic) because its face lacks them.
pub(super) struct Realized { pub font: RasterFont, pub face: Face, pub name: Vec<u16>, pub charset: u8, pub cache_num: u32, pub simulations: u16 }

/// `simulations` bits of a realization.
pub(super) const SIMULATED_BOLD: u16 = 0x1;
pub(super) const SIMULATED_ITALIC: u16 = 0x2;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key { face: LogicalFace, height: i32, width: i32, weight: i32, italic: u32 }

static CACHE: OnceLock<Mutex<HashMap<Key, Arc<Realized>>>> = OnceLock::new();

/// Font resources can change which face a logical font selects.  Drop
/// realizations after an add/remove so a later request observes that list.
pub(super) fn invalidate_cache() {
    if let Some(cache) = CACHE.get() {
        if let Ok(mut cache) = cache.lock() { cache.clear(); }
    }
}

/// The realization of one logical font. `None` when no face can be
/// selected or the face does not realize at the size. # C: O(faces log faces) on first use
pub(super) fn realize(height: i32, width: i32, weight: i32, italic: u32, face: &LogicalFace) -> Option<Arc<Realized>> {
    if height.checked_abs()? > syscall::nt_native_gdi::MAX_HEIGHT || width.checked_abs()? > syscall::nt_native_gdi::MAX_WIDTH
        || italic > 1 || !(0..=1000).contains(&weight) { return None; }
    let key = Key { face: *face, height, width, weight, italic };
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(found) = cache.lock().ok()?.get(&key) { return Some(Arc::clone(found)); }
    let want = Want { face: *face, height, weight, italic: italic != 0, can_use_bitmap: face.out_precision != OUT_TT_ONLY_PRECIS };
    let choice = matching::select(&registry::list(), &want, super::codepage::ansi())?;
    let realized = Arc::new(build(choice, &key)?);
    cache.lock().ok()?.insert(key, Arc::clone(&realized));
    Some(realized)
}

fn build(choice: matching::Choice, key: &Key) -> Option<Realized> {
    let face = choice.face;
    let (underline, strike_out) = (key.face.underline != 0, key.face.strike_out != 0);
    // The requested weight wins over a misleading style bit on a regular
    // face; Wine synthesizes bold whenever the face's numeric weight is below
    // the bold threshold and no real bold face was selected.
    let fake_bold = key.weight > BOLD_THRESHOLD && face.meta.weight < BOLD_THRESHOLD;
    let fake_italic = key.italic != 0 && !face.meta.italic();
    let font = match &face.meta.bitmap {
        None => {
            let identity = Identity { charset: choice.charset, pitch_and_family: face.meta.pitch_and_family, underline, strike_out };
            // Wine ignores an outline width once it exceeds 100 times the
            // realized cell height; this prevents pathological aspect ratios.
            let width = if key.height == 0 || key.width == 0 { 0 } else {
                let height = key.height.saturating_abs();
                let ratio = key.width.saturating_abs().saturating_add(height - 1) / height;
                if ratio > MAX_WIDTH_RATIO { 0 } else { key.width }
            };
            RasterFont::from_outline_height(&face.outline()?, key.height).ok()?
                .with_simulations(Simulations { bold: fake_bold, italic: fake_italic })
                .with_logical_width(width).ok()?.with_identity(identity)
        }
        Some(bitmap) => {
            let header = &bitmap.header;
            let scale_y = matching::bitmap_scale(key.height, face.meta.size.height, face.meta.size.internal_leading);
            let average = if key.height != 0 { key.width.abs() } else { 0 };
            let cell = i32::from(header.pixel_height).max(1);
            let scale_x = if average != 0 && (average + cell - 1) / cell <= MAX_WIDTH_RATIO && header.avg_width != 0 {
                f64::from(average) / f64::from(header.avg_width) } else { f64::from(scale_y) };
            let codepage = if choice.codepage == CP_SYMBOL { Arc::new(CodePage::identity(CP_SYMBOL)) } else { super::codepage::table(choice.codepage)? };
            let identity = Identity { charset: header.charset, pitch_and_family: header.pitch_and_family, underline, strike_out };
            RasterFont::from_bitmap(Arc::clone(bitmap), BitmapScale { scale_y, scale_x, fake_bold }, codepage).with_identity(identity)
        }
    };
    let simulations = if fake_bold { SIMULATED_BOLD } else { 0 } | if fake_italic { SIMULATED_ITALIC } else { 0 };
    Some(Realized { font, face, name: choice.name, charset: choice.charset, cache_num: registry::next_realization(), simulations })
}

impl std::ops::Deref for Realized {
    type Target = RasterFont;
    fn deref(&self) -> &RasterFont { &self.font }
}

#[cfg(test)]
#[path = "select_tests.rs"]
mod tests;
