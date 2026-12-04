//! Where a completion's user writes go: the issuing process's address
//! space, reached through the running task's own mapping only when the
//! running task shares it. A completion runs in whichever task retires the
//! operation (a closer, a value setter, a directory mutator, a driver host),
//! so the running task's mapping is never assumed. Ungated for hosted tests.

use alloc::sync::Arc;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Route { Local, Remote }

/// Route a write into `issuer` from a task running on `current`. # C: O(1)
pub(crate) fn route<T>(current: Option<&Arc<T>>, issuer: &Arc<T>) -> Route {
    if current.is_some_and(|own| Arc::ptr_eq(own, issuer)) { Route::Local } else { Route::Remote }
}

#[cfg(test)]
#[path = "tests/nt_io_route.rs"]
mod tests;
