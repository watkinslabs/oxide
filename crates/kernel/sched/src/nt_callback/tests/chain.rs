use super::*;

struct Fake(usize);
impl StackTop for Fake { fn top(&self) -> *mut u8 { self.0 as *mut u8 } }


const BASE: usize = 0x1000;

#[test]
fn entry_top_follows_the_newest_level_and_falls_back_to_the_base_stack() {
    let mut chain = Chain::new();
    let base = BASE as *mut u8;
    assert_eq!(chain.entry_top(base), base);
    assert_eq!(chain.entry_top_after_return(base), base);
    chain.push(Fake(0x2000), 0).unwrap();
    assert_eq!(chain.entry_top(base) as usize, 0x2000);
    assert_eq!(chain.entry_top_after_return(base), base, "returning from the only level re-enters on the base stack");
    chain.push(Fake(0x3000), 0).unwrap();
    assert_eq!(chain.entry_top(base) as usize, 0x3000);
    assert_eq!(chain.entry_top_after_return(base) as usize, 0x2000);
    assert_eq!(chain.pop().unwrap().stack.0, 0x3000, "levels complete newest first");
    assert_eq!(chain.entry_top(base) as usize, 0x2000);
}

#[test]
fn depth_admits_the_limit_and_refuses_one_more() {
    let mut chain = Chain::new();
    for n in 0..NT_CALLBACK_DEPTH { assert!(chain.push(Fake(BASE + n), 0).is_ok(), "level {n}"); }
    assert_eq!(chain.push(Fake(0), 0).err(), Some(Refused::Depth));
    assert_eq!(chain.depth(), NT_CALLBACK_DEPTH, "a refused level leaves the chain unchanged");
}

#[test]
fn a_level_address_survives_deeper_pushes() {
    // The enter stub writes the waiting SP through this pointer after deeper
    // levels may already exist on a later re-entry; the box must not move.
    let mut chain = Chain::new();
    let first = chain.push(Fake(0x2000), 0).unwrap();
    for n in 0..32 { chain.push(Fake(0x3000 + n), 0).unwrap(); }
    // SAFETY: `first` names the boxed level still owned by `chain`.
    unsafe { (*first).saved_sp = 0x55; }
    while chain.depth() > 1 { chain.pop(); }
    assert_eq!(chain.newest().unwrap().saved_sp, 0x55);
}

#[test]
fn clear_takes_every_level() {
    let mut chain = Chain::new();
    chain.push(Fake(0x2000), 0).unwrap();
    chain.push(Fake(0x3000), 0).unwrap();
    assert_eq!(chain.clear().len(), 2);
    assert_eq!(chain.depth(), 0);
}

#[test]
fn pop_stack_completes_newest_level() {
    let mut chain = Chain::new();
    chain.push(Fake(0x2000), 0).unwrap();
    chain.push(Fake(0x3000), 0).unwrap();
    assert_eq!(chain.pop_stack().map(|stack| stack.0), Some(0x3000), "newest level's stack");
    assert_eq!(chain.depth(), 1);
    assert_eq!(chain.pop_stack().map(|stack| stack.0), Some(0x2000));
    assert!(chain.pop_stack().is_none(), "empty chain");
}

#[test]
fn push_builds_level_in_place() {
    let mut chain = Chain::new();
    let at = chain.push(Fake(0x2000), 0x77).unwrap();
    let level = chain.newest().unwrap();
    assert!(core::ptr::eq(at, level), "returned pointer names the stored level");
    assert_eq!((level.stack.0, level.saved_sp, level.reply, level.exception_list), (0x2000, 0, None, 0x77));
    assert!(level.fp.iter().all(|byte| *byte == 0), "FP set starts zeroed");
}

#[test]
fn a_conversion_swaps_only_the_newest_level_stack() {
    let mut chain = Chain::new();
    let base = BASE as *mut u8;
    assert_eq!(chain.replace_newest_stack(Fake(0x9000)).err().map(|s| s.0), Some(0x9000), "no level: the base stack is the caller's");
    chain.push(Fake(0x2000), 0).unwrap();
    chain.push(Fake(0x3000), 0).unwrap();
    assert_eq!(chain.replace_newest_stack(Fake(0x7000)).ok().map(|s| s.0), Some(0x3000));
    assert_eq!(chain.entry_top(base) as usize, 0x7000, "the next entry lands on the replacement");
    assert_eq!(chain.entry_top_after_return(base) as usize, 0x2000, "the waiting level's stack is untouched");
}
