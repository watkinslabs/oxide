//! Completion writes land in the issuing address space.

use super::*;

/// The closer or value setter of a key another process watches runs on its
/// own mapping: the write must go to the watcher's address space.
#[test]
fn another_process_completes_through_the_issuers_address_space() {
    let (issuer, closer) = (Arc::new(1u8), Arc::new(2u8));
    assert_eq!(route(Some(&closer), &issuer), Route::Remote);
    assert_eq!(route(None, &issuer), Route::Remote, "kernel context has no own mapping");
}

#[test]
fn the_issuer_itself_writes_through_its_own_mapping() {
    let issuer = Arc::new(1u8);
    let same = Arc::clone(&issuer);
    assert_eq!(route(Some(&same), &issuer), Route::Local);
}
