// Module manifest:
// - layout: on-disk fields, feature bits, offsets, and parser.
// - features: feature predicates and checksum-seed selection.
// - geometry: block-group and descriptor geometry.
// - tests: parser and geometry contracts.

mod layout;
pub use layout::*;
mod features;
mod geometry;

#[cfg(test)]
#[path = "superblock/tests.rs"]
mod tests;
