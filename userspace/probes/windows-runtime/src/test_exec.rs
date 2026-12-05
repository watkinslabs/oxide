//! Test-only exclusion between writing an executable fixture and forking.
//! A child forked while another test thread holds a fresh executable open for
//! writing inherits that descriptor until its own exec closes it; exec of the
//! fixture inside that window fails ETXTBSY. Writers hold the lock exclusively,
//! every forking test holds it shared across its spawn.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{PoisonError, RwLock, RwLockReadGuard};

const FIXTURE_MODE: u32 = 0o755;
static FIXTURES: RwLock<()> = RwLock::new(());

/// Write `body` to `path` as an executable while no test forks.
/// # C: O(body)
pub fn write_executable(path: &Path, body: &str) {
    let _writing = FIXTURES.write().unwrap_or_else(PoisonError::into_inner);
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(FIXTURE_MODE)).unwrap();
}

/// Held across a test's fork so no fixture is open for writing in the child.
/// # C: O(1)
pub fn forking() -> RwLockReadGuard<'static, ()> { FIXTURES.read().unwrap_or_else(PoisonError::into_inner) }
