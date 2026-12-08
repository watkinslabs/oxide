// CPU-model table matching: vendor, family, model, stepping range and
// hybrid core type; the first matching row wins. Pure.

use super::decode::CpuIdent;
use super::feature::Vendor;

/// Vendor selector; `Any` matches every vendor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum V { Any, Is(Vendor) }

/// One table row; `None` fields match anything.
#[derive(Copy, Clone, Debug)]
pub struct Row<T: Copy> {
    pub vendor: V,
    pub family: Option<u32>,
    pub model: Option<u32>,
    /// Inclusive stepping range.
    pub steps: (u32, u32),
    pub cpu_type: Option<u32>,
    pub data: T,
}

pub const STEP_ANY: (u32, u32) = (0, 0xf);

/// Row for `vendor`/`family`/any model. # C: O(1)
pub const fn fam<T: Copy>(vendor: V, family: Option<u32>, data: T) -> Row<T> {
    Row { vendor, family, model: None, steps: STEP_ANY, cpu_type: None, data }
}
/// Intel family-6 row for `model`, steppings `lo..=hi`. # C: O(1)
pub const fn intel<T: Copy>(model: u32, lo: u32, hi: u32, data: T) -> Row<T> {
    Row { vendor: V::Is(Vendor::Intel), family: Some(super::ids::INTEL_FAM6), model: Some(model), steps: (lo, hi), cpu_type: None, data }
}
/// Intel family-6 row for `model` and hybrid core type `ty`. # C: O(1)
pub const fn intel_type<T: Copy>(model: u32, ty: u32, data: T) -> Row<T> {
    Row { vendor: V::Is(Vendor::Intel), family: Some(super::ids::INTEL_FAM6), model: Some(model), steps: STEP_ANY, cpu_type: Some(ty), data }
}
/// Vendor row for one `family`/`model`/`step`. # C: O(1)
pub const fn exact<T: Copy>(vendor: Vendor, family: u32, model: u32, step: u32, data: T) -> Row<T> {
    Row { vendor: V::Is(vendor), family: Some(family), model: Some(model), steps: (step, step), cpu_type: None, data }
}

/// First row matching `id`. # C: O(rows)
pub fn first<T: Copy>(rows: &[Row<T>], id: &CpuIdent) -> Option<T> {
    rows.iter().find(|r| {
        (match r.vendor { V::Any => true, V::Is(v) => v == id.vendor })
            && r.family.is_none_or(|f| f == id.family)
            && r.model.is_none_or(|m| m == id.model)
            && (r.steps.0..=r.steps.1).contains(&id.stepping)
            && r.cpu_type.is_none_or(|t| t == id.cpu_type)
    }).map(|r| r.data)
}

/// A row matches and the running
/// microcode is at least its revision. # C: O(rows)
pub fn min_microcode(rows: &[Row<u32>], id: &CpuIdent) -> bool {
    first(rows, id).is_some_and(|rev| id.microcode >= rev)
}
