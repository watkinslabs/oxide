mod fileops;
mod ioctl;
pub(crate) mod locking;
mod publication;
mod registry;
mod shared;

pub(crate) use publication::{current_endpoint, model_device, unregister_device};
#[cfg(test)]
pub use publication::unregister_node;
#[cfg(test)]
pub use fileops::make_evdev_inode;
pub use ioctl::handle_evdev_ioctl;
pub(crate) use registry::register_device;
pub use registry::init;
#[cfg(test)]
pub use registry::register_node;

#[cfg(test)]
pub(crate) mod tests;
