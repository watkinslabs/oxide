//! Module manifest. Shared reads use the clean buffer cache. Write ownership
//! protects metadata publication, and descriptor reads use the same buffers.

#[path = "metadata/cache.rs"]
mod cache;
#[path = "metadata/descriptors.rs"]
mod descriptors;
#[path = "metadata/read.rs"]
mod read;
#[path = "metadata/write.rs"]
mod write;

pub(super) use cache::publish_metadata;

#[cfg(test)]
#[path = "metadata/tests/buffers.rs"]
mod tests;
