//! Module manifest: an image whose Windows machine setup (`31x§2`) completed
//! at image build, as a distribution image ships its first-boot configuration
//! already applied. `record` (the installer's install-record decision),
//! `units` (the capture boot's units and script, staged only into the scratch
//! copy), `capture` (the captured tree to debugfs commands), `build` (cache
//! lookup, the headless capture boot, injection, publication).
mod build;
mod capture;
pub(crate) mod record;
mod units;
pub(crate) use build::ensure;
