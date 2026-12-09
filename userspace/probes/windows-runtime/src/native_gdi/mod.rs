//! Module manifest: `native` registers the callback and draws text;
//! `select` realizes a logical font through `matching` (the face ladder)
//! over `registry` (the process font list, built by `font_init` with
//! `nls_fonts` code-page defaults and `nt_fonts` registry access, kept in
//! `font_list` with `face_meta` per face and `face_bytes` per file);
//! `codepage` owns the process code pages; render uses windows-gdi;
//! `measure`, `query`, `family`, `outline`, `nonclient` answer the queries;
//! `platform` owns the callback ABI.
mod native;
mod render;
mod measure;
mod query;
mod resource;
mod outline;
mod registry;
mod family;
mod nonclient;
mod platform;
mod face_bytes;
mod face_meta;
mod font_list;
mod font_init;
mod nls_fonts;
mod codepage;
mod matching;
mod select;
#[cfg(all(target_arch = "x86_64", not(test)))]
mod nt_fonts;
#[cfg(test)]
mod test_fonts;
pub use native::install;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod measure_tests;
#[cfg(test)]
mod query_tests;
#[cfg(test)]
mod glyph_tests;
#[cfg(test)]
mod query_entry_tests;
#[cfg(test)]
mod nonclient_tests;
#[cfg(test)]
mod edit_run_tests;
