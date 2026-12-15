//! The font list: every face this process can realize, grouped into
//! families in the reference's order, with the substitutes and family
//! replacements a face request is resolved through (`31ge§12`).
//!
//! Families sort with the three default families first (Swiss, modern,
//! roman), vertical families after horizontal ones, then case-insensitively
//! by name. Faces sort regular, bold, italic, bold italic within a family; a
//! face equal to a listed one (same full name; for bitmap faces also the
//! same size and signature) only takes a reference when it is the same
//! file, replaces it when its version is newer, and is dropped otherwise.
use std::sync::Arc;
use super::face_bytes::FaceBytes;
use super::face_meta::{FaceMeta, FS_DBCS_MASK, NTM_BOLD, NTM_ITALIC, NTM_REGULAR};

/// Face records are addressed by a realization handle that is never reused.
const FIRST_HANDLE: u32 = 1;
/// `LF_FACESIZE - 1` and `LF_FULLFACESIZE - 1`: name units compared.
pub(super) const FACE_COMPARE_UNITS: usize = 31;
pub(super) const FULL_COMPARE_UNITS: usize = 63;
const VERTICAL: u16 = b'@' as u16;

#[derive(Clone)]
pub(super) struct Face {
    pub handle: u32,
    pub bytes: Arc<FaceBytes>,
    pub path: Vec<u16>,
    pub writetime: u64,
    pub weight: i32,
    pub italic: bool,
    /// Outstanding font-resource additions; a face reaching zero is removed.
    pub refs: u32,
    /// Non-zero for a face installed from caller memory rather than a file.
    pub memory: u32,
    /// AddFontResourceEx flags for a file-backed resource.
    pub resource_flags: u32,
    pub meta: Arc<FaceMeta>,
    /// The family the face is listed under: its own, or `@` and its own for
    /// the vertical copy of a double-byte face.
    pub family: Vec<u16>,
    pub vertical: bool,
    /// What is derived from the face once and kept: its parsed outlines and
    /// its enumeration record, as the reference keeps a face's enum data.
    pub cache: Arc<FaceCache>,
}

/// Derived once per face, shared by its vertical copy.
#[derive(Default)]
pub(super) struct FaceCache {
    pub outline: std::sync::OnceLock<Option<windows_gdi::OutlineFace>>,
    pub enum_metrics: std::sync::OnceLock<Option<([u8; 60], i32, i32, i32)>>,
}

impl Face {
    /// The face's outlines, parsed on first use. # C: O(font) first, O(1) after
    pub fn outline(&self) -> Option<windows_gdi::OutlineFace> {
        self.cache.outline.get_or_init(|| windows_gdi::OutlineFace::parse(&self.bytes, 0).ok()).clone()
    }
}

impl Face {
    /// Family, full and style names as the list reports them. # C: O(names)
    pub fn names(&self) -> Option<[Vec<u16>; 3]> {
        let full = if self.vertical { [&[VERTICAL][..], &self.meta.full].concat() } else { self.meta.full.clone() };
        Some([self.family.clone(), full, self.meta.style.clone()])
    }
    /// The full name the list compares, vertical prefix included. # C: O(name)
    pub fn full_name(&self) -> Vec<u16> { self.names().map(|names| names[1].clone()).unwrap_or_default() }
}

/// One `FontSubstitutes` entry: a name and optional charset mapped to a
/// name and optional charset (`-1` for none).
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Subst { pub from: Vec<u16>, pub from_charset: i32, pub to: Vec<u16>, pub to_charset: i32 }

#[derive(Default)]
pub(super) struct FontList {
    faces: Vec<Face>,
    next_handle: u32,
    realizations: u32,
    pub substs: Vec<Subst>,
    /// Family replacements: a missing family answered by another's faces.
    pub replacements: Vec<(Vec<u16>, Vec<u16>)>,
    /// The Swiss, modern and roman default families, once chosen.
    pub defaults: [Vec<u16>; 3],
}

/// Fold one UTF-16 unit for the reference's case-insensitive face names. # C: O(1)
pub(super) fn fold(unit: u16) -> u16 {
    let Some(c) = char::from_u32(u32::from(unit)) else { return unit; };
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) { (Some(u), None) if (u as u32) <= 0xffff => u as u16, _ => unit }
}

/// Case-insensitive name order over at most `units` units. # C: O(units)
pub(super) fn name_cmp(a: &[u16], b: &[u16], units: usize) -> std::cmp::Ordering {
    let a = a.iter().take_while(|u| **u != 0).take(units).map(|u| fold(*u));
    let b = b.iter().take_while(|u| **u != 0).take(units).map(|u| fold(*u));
    a.cmp(b)
}

pub(super) fn name_eq(a: &[u16], b: &[u16]) -> bool { name_cmp(a, b, usize::MAX).is_eq() }

fn style_order(face: &Face) -> u32 {
    match face.meta.ntm_flags & (NTM_REGULAR | NTM_BOLD | NTM_ITALIC) {
        NTM_REGULAR => 0, NTM_BOLD => 1, NTM_ITALIC => 2, flags if flags == NTM_BOLD | NTM_ITALIC => 3, _ => 9999,
    }
}

fn faces_equal(a: &Face, b: &Face) -> bool {
    if !name_cmp(&a.full_name(), &b.full_name(), usize::MAX).is_eq() { return false; }
    a.meta.scalable || (a.meta.size.y_ppem == b.meta.size.y_ppem && a.meta.fs == b.meta.fs)
}

impl FontList {
    pub fn new() -> Self { Self { next_handle: FIRST_HANDLE, ..Self::default() } }

    /// Every listed face, families in list order, faces in style order. # C: O(faces log faces)
    pub fn faces(&self) -> Vec<Face> {
        let mut faces = self.faces.clone();
        faces.sort_by(|a, b| self.family_cmp(&a.family, &b.family));
        faces
    }

    /// The reference's family order. # C: O(name)
    pub fn family_cmp(&self, a: &[u16], b: &[u16]) -> std::cmp::Ordering {
        let priority = |name: &[u16]| self.defaults.iter().position(|d| !d.is_empty() && name_cmp(name, d, FACE_COMPARE_UNITS).is_eq()).unwrap_or(3);
        let vertical = |name: &[u16]| usize::from(name.first() == Some(&VERTICAL));
        priority(a).cmp(&priority(b)).then(vertical(a).cmp(&vertical(b)))
            .then_with(|| name_cmp(&a[vertical(a)..], &b[vertical(b)..], FACE_COMPARE_UNITS))
    }

    /// Faces of one family by exact (case-insensitive) family name, in style order. # C: O(faces)
    pub fn family_faces(&self, name: &[u16]) -> Vec<Face> {
        self.faces.iter().filter(|face| name_cmp(&face.family, name, FACE_COMPARE_UNITS).is_eq()).cloned().collect()
    }

    /// The family names in list order. # C: O(faces log faces)
    pub fn family_names(&self) -> Vec<Vec<u16>> {
        let mut names: Vec<Vec<u16>> = Vec::new();
        for face in self.faces() { if !names.last().is_some_and(|last| name_eq(last, &face.family)) { names.push(face.family.clone()); } }
        names
    }

    pub fn face(&self, handle: u32) -> Option<Face> { self.faces.iter().find(|face| face.handle == handle).cloned() }

    /// Add every face one file holds. Returns the faces counted the way the
    /// reference counts an added resource (a vertical copy counts again).
    /// # C: O(faces * file faces)
    pub fn add(&mut self, metas: Vec<FaceMeta>, bytes: Arc<FaceBytes>, path: &[u16], writetime: u64, memory: u32, resource_flags: u32) -> u32 {
        let mut added = 0;
        for meta in metas {
            let meta = Arc::new(meta);
            let cache = Arc::new(FaceCache::default());
            let vertical = meta.csb0() & FS_DBCS_MASK != 0;
            for copy in [false, true] {
                if copy && !vertical { continue; }
                let family = if copy { [&[VERTICAL][..], &meta.family].concat() } else { meta.family.clone() };
                let face = Face { handle: 0, bytes: Arc::clone(&bytes), path: path.to_vec(), writetime, weight: meta.weight,
                    italic: meta.italic(), refs: 1, memory, resource_flags, meta: Arc::clone(&meta), family, vertical: copy, cache: Arc::clone(&cache) };
                self.insert(face);
                added += 1;
            }
        }
        added
    }

    fn insert(&mut self, mut face: Face) {
        let same_family = |other: &Face| name_cmp(&other.family, &face.family, FACE_COMPARE_UNITS).is_eq();
        if let Some(index) = self.faces.iter().position(|other| same_family(other) && face.resource_flags == other.resource_flags && faces_equal(&face, other)) {
            let existing = &mut self.faces[index];
            if !face.path.is_empty() && name_eq(&face.path, &existing.path) { existing.refs = existing.refs.saturating_add(1); return; }
            if face.meta.version <= existing.meta.version { return; }
            face.handle = self.allocate();
            self.faces[index] = face;
            return;
        }
        face.handle = self.allocate();
        let order = style_order(&face);
        let at = self.faces.iter().position(|other| same_family(other) && style_order(other) > order)
            .or_else(|| self.faces.iter().rposition(same_family).map(|index| index + 1))
            .unwrap_or(self.faces.len());
        self.faces.insert(at, face);
    }

    fn allocate(&mut self) -> u32 {
        let handle = self.next_handle.max(FIRST_HANDLE);
        self.next_handle = handle.saturating_add(1);
        handle
    }

    /// Drop one reference to every face of a file; the last reference removes it. # C: O(faces)
    pub fn remove_path(&mut self, path: &[u16], resource_flags: u32) -> bool {
        let mut found = false;
        self.faces.retain_mut(|face| {
            if face.memory != 0 || face.resource_flags != resource_flags || !name_eq(&face.path, path) { return true; }
            found = true;
            face.refs -= 1;
            face.refs != 0
        });
        found
    }

    /// Drop the faces one memory installation added. # C: O(faces)
    pub fn remove_memory(&mut self, token: u32) -> bool {
        if token != 0 { self.faces.retain(|face| face.memory != token); }
        true
    }

    /// A realization counter that only ever increases. # C: O(1)
    pub fn next_realization(&mut self) -> u32 { self.realizations = self.realizations.saturating_add(1); self.realizations }

    /// Choose each default family as the first of its fallback list the
    /// list holds. # C: O(faces)
    pub fn reorder(&mut self, fallbacks: [&[&str; 3]; 3]) {
        for (slot, names) in fallbacks.into_iter().enumerate() {
            let found = names.iter().map(|name| name.encode_utf16().collect::<Vec<u16>>())
                .find(|name| self.faces.iter().any(|face| name_eq(&face.family, name)));
            if let Some(name) = found { self.defaults[slot] = name; }
        }
    }

    /// The first substitute for a name and charset. # C: O(substitutes)
    pub fn subst(&self, name: &[u16], charset: i32) -> Option<&Subst> {
        self.substs.iter().find(|s| name_cmp(&s.from, name, usize::MAX).is_eq() && (s.from_charset == charset || s.from_charset == -1))
    }

    /// Add a substitute unless one for the same name and charset exists. # C: O(substitutes)
    pub fn add_subst(&mut self, subst: Subst) {
        if self.subst(&subst.from, subst.from_charset).is_none() { self.substs.push(subst); }
    }
}

#[cfg(test)]
#[path = "font_list_tests.rs"]
mod tests;
