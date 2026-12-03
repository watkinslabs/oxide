//! The desktop's keyboard layouts: the layouts of the display's keymap, each
//! under its layout handle, and the one the display has in effect. A handle no
//! display layout carries selects the US layout.
//!
//! Handle shape: the low word is the user locale; the high word is the
//! layout's language, or `0xf000 | id` for a second layout of a language
//! already present (ids count from 1 in keymap order).

use alloc::{sync::Arc, vec::Vec};
use syscall::nt_compositor::keymap::Keymap;
use super::KbdLayout;

const ALIAS_LAYOUT: u32 = 0xf000;

/// Layouts one display keymap defines, in keymap order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Layouts { layouts: Vec<Arc<KbdLayout>>, active: u64 }

/// # C: O(1)
const fn handle(high: u32, locale: u32) -> u64 { ((high << 16) | (locale & 0xffff)) as u64 }

impl Layouts {
    /// Build every layout of a keymap under `locale`. # C: O(N_layouts * (N_keys + SCAN_TABLE))
    pub fn from_keymap(map: &Keymap, locale: u32) -> Self {
        let mut layouts: Vec<Arc<KbdLayout>> = Vec::new();
        let mut langs: Vec<u16> = Vec::new();
        let mut next_id = 1u32;
        for layout in &map.layouts {
            let lang = super::xkb::langid(&layout.name);
            let hkl = if langs.contains(&lang) { next_id += 1; handle(ALIAS_LAYOUT | (next_id - 1), locale) } else { handle(lang as u32, locale) };
            langs.push(lang);
            layouts.push(Arc::new(super::xkb::build(layout, hkl)));
        }
        let active = layouts.get(map.active as usize).map_or(super::super::locale_layout(locale), |layout| layout.hkl);
        Self { layouts, active }
    }

    /// The layout the display has in effect. # C: O(1)
    pub fn active(&self) -> u64 { self.active }
    /// Every layout handle, in keymap order. # C: O(N_layouts)
    pub fn handles(&self) -> Vec<u64> { self.layouts.iter().map(|layout| layout.hkl).collect() }
    /// # C: O(N_layouts)
    pub fn get(&self, hkl: u64) -> Option<&Arc<KbdLayout>> { self.layouts.iter().find(|layout| layout.hkl == hkl) }
}

/// The layout one handle selects: the display's layout under it, or the US
/// layout. # C: O(N_layouts), or O(SCAN_TABLE) building the US layout
pub fn resolve(layouts: Option<&Layouts>, hkl: u64) -> Arc<KbdLayout> {
    layouts.and_then(|layouts| layouts.get(hkl)).cloned().unwrap_or_else(|| Arc::new(KbdLayout::us(hkl)))
}
