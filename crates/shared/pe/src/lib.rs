#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
extern crate alloc;
#[cfg(any(test, feature = "hosted"))] extern crate std;
mod parser;
pub use parser::*;
pub mod builtin;
pub mod image_info;
pub mod image_view;
pub mod image_pages;
pub mod server_image;
pub mod version_res;
pub use image_info::{image_information, ImageInformation, SECTION_IMAGE_INFORMATION_BYTES};
pub use image_view::{image_layout, image_section, shared_writable_sections, materialize_view, view_alignment, view_layout, ImageSection, SpanProt, ViewSpan};
pub use image_pages::{fill_view, view_runs, PageSource, ViewRun};
pub mod nt_stub;
pub mod nt_context;
pub mod catalog;
pub mod apiset;
pub mod loader_list;
pub mod loader_name;
pub mod ntdll;
#[cfg(any(test, feature = "hosted"))] pub mod fixture;
#[cfg(test)] mod tests;
