//! Exec-time matching: magic under mask, extension after the last dot, the
//! enable switches, newest-first precedence and the namespace fallback.

use alloc::sync::Arc;

use crate::binfmt_misc::entry::{parse_register, Entry};
use crate::binfmt_misc::instance::{self, Instance};
use crate::binfmt_misc::uapi::BINPRM_BUF_SIZE;

fn head(bytes: &[u8]) -> [u8; BINPRM_BUF_SIZE] {
    let mut buf = [0u8; BINPRM_BUF_SIZE];
    buf[..bytes.len()].copy_from_slice(bytes);
    buf
}

fn add(inst: &Instance, line: &[u8]) -> Arc<Entry> {
    let entry = Arc::new(Entry::new(parse_register(line).unwrap(), None, 0));
    inst.add(entry.clone(), &[]).unwrap();
    entry
}

fn found(inst: &Instance, buf: &[u8], interp: &[u8]) -> Option<alloc::string::String> {
    inst.search(&head(buf), interp).map(|e| e.name.clone())
}

#[test]
fn magic_matches_at_its_offset() {
    let inst = Instance::new();
    add(&inst, b":pe:M:2:AB::/bin/x:");
    assert_eq!(found(&inst, b"..AB", b"a"), Some("pe".into()));
    assert_eq!(found(&inst, b"AB..", b"a"), None);
}

#[test]
fn a_mask_clears_the_bits_it_does_not_test() {
    let inst = Instance::new();
    add(&inst, b":m:M::\\x40:\\xf0:/bin/x:");
    assert_eq!(found(&inst, &[0x4f], b"a"), Some("m".into()));
    assert_eq!(found(&inst, &[0x5f], b"a"), None);
}

#[test]
fn magic_past_the_end_of_a_short_file_compares_against_zero_padding() {
    let inst = Instance::new();
    add(&inst, b":z:M::A\\x00\\x00::/bin/x:");
    assert_eq!(found(&inst, b"A", b"a"), Some("z".into()));
}

#[test]
fn an_extension_is_the_text_after_the_last_dot_of_the_requested_name() {
    let inst = Instance::new();
    add(&inst, b":exe:E::exe::/bin/x:");
    assert_eq!(found(&inst, b"", b"./game.tar.exe"), Some("exe".into()));
    assert_eq!(found(&inst, b"", b"./game.EXE"), None);
    assert_eq!(found(&inst, b"", b"/dir.exe/game"), None);
    assert_eq!(found(&inst, b"", b"exe"), None);
}

#[test]
fn a_disabled_handler_or_instance_claims_nothing() {
    let inst = Instance::new();
    let e = add(&inst, b":pe:M::MZ::/bin/x:");
    e.set_enabled(false);
    assert_eq!(found(&inst, b"MZ", b"a"), None);
    e.set_enabled(true);
    inst.set_enabled(false);
    assert_eq!(found(&inst, b"MZ", b"a"), None);
    inst.set_enabled(true);
    assert_eq!(found(&inst, b"MZ", b"a"), Some("pe".into()));
}

#[test]
fn the_newest_matching_handler_wins() {
    let inst = Instance::new();
    add(&inst, b":old:M::MZ::/bin/x:");
    add(&inst, b":new:M::M::/bin/y:");
    assert_eq!(found(&inst, b"MZ", b"a"), Some("new".into()));
}

#[test]
fn a_held_handler_outlives_its_removal() {
    let inst = Instance::new();
    let e = add(&inst, b":pe:M::MZ::/bin/x:");
    let held = inst.search(&head(b"MZ"), b"a").unwrap();
    inst.remove(&e);
    assert_eq!(found(&inst, b"MZ", b"a"), None);
    assert_eq!(held.interpreter, b"/bin/x");
}

#[test]
fn a_name_is_registered_once_and_control_names_are_taken() {
    let inst = Instance::new();
    add(&inst, b":pe:M::MZ::/bin/x:");
    let dup = Arc::new(Entry::new(parse_register(b":pe:M::MZ::/bin/y:").unwrap(), None, 0));
    assert_eq!(inst.add(dup, &[]), Err(vfs::VfsError::Eexist));
    let ctl = Arc::new(Entry::new(parse_register(b":status:M::MZ::/bin/y:").unwrap(), None, 0));
    assert_eq!(inst.add(ctl, &["status", "register"]), Err(vfs::VfsError::Eexist));
}

/// A user namespace that never mounted its own instance uses its nearest
/// ancestor's handlers; once it mounts one, its own list shadows the parent.
#[test]
fn exec_uses_the_nearest_namespace_that_owns_an_instance() {
    use namespace_identity::{allocate, initial, NamespaceKind::User};
    let root = initial(User);
    let child = allocate(User, root.clone(), Some(root.clone())).unwrap();
    let grandchild = allocate(User, child.clone(), Some(child.clone())).unwrap();
    assert!(Arc::ptr_eq(&instance::for_exec(&grandchild), &instance::initial()));
    let own = instance::get_or_create(&child);
    assert!(Arc::ptr_eq(&instance::for_exec(&grandchild), &own));
    assert!(Arc::ptr_eq(&instance::for_exec(&child), &own));
    assert!(Arc::ptr_eq(&instance::get_or_create(&child), &own), "a second mount shares the instance");
    assert!(Arc::ptr_eq(&instance::for_exec(&root), &instance::initial()));
}
