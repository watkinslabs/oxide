//! Module manifest. Shared reads use canonical current metadata images. Write ownership
//! protects metadata publication, and descriptor reads use the same buffers.

#[path = "metadata/cache.rs"]
mod cache;
#[path = "metadata/forget.rs"]
mod forget;
#[path = "metadata/descriptors.rs"]
mod descriptors;
#[path = "metadata/read.rs"]
mod read;
#[path = "metadata/write.rs"]
mod write;

pub(super) use cache::{publish_metadata, META_CACHE_MAX_BLOCKS};
pub(crate) use forget::RunningForgets;

#[cfg(test)]
#[path = "metadata/tests/buffers.rs"]
mod tests;

#[cfg(test)]
#[path = "metadata/tests/lifetime.rs"]
mod lifetime_tests;

#[cfg(test)]
#[path = "metadata/tests/reuse.rs"]
mod reuse_tests;
