use super::*;

struct Fake(usize);
impl StackTop for Fake { fn top(&self) -> *mut u8 { self.0 as *mut u8 } }

fn level(top: usize) -> Level<Fake> { Level { stack: Fake(top), saved_sp: 0, reply: None, fp: [0; crate::nt_callback::FP_BYTES], exception_list: 0 } }

const BASE: usize = 0x1000;

#[test]
fn entry_top_follows_the_newest_level_and_falls_back_to_the_base_stack() {
    let mut chain = Chain::new();
    let base = BASE as *mut u8;
    assert_eq!(chain.entry_top(base), base);
    assert_eq!(chain.entry_top_after_return(base), base);
    chain.push(level(0x2000)).unwrap();
    assert_eq!(chain.entry_top(base) as usize, 0x2000);
    assert_eq!(chain.entry_top_after_return(base), base, "returning from the only level re-enters on the base stack");
    chain.push(level(0x3000)).unwrap();
    assert_eq!(chain.entry_top(base) as usize, 0x3000);
    assert_eq!(chain.entry_top_after_return(base) as usize, 0x2000);
    assert_eq!(chain.pop().unwrap().stack.0, 0x3000, "levels complete newest first");
    assert_eq!(chain.entry_top(base) as usize, 0x2000);
}

#[test]
fn depth_admits_the_limit_and_refuses_one_more() {
    let mut chain = Chain::new();
    for n in 0..NT_CALLBACK_DEPTH { assert!(chain.push(level(BASE + n)).is_ok(), "level {n}"); }
    assert_eq!(chain.push(level(0)).err(), Some(Refused::Depth));
    assert_eq!(chain.depth(), NT_CALLBACK_DEPTH, "a refused level leaves the chain unchanged");
}

#[test]
fn a_level_address_survives_deeper_pushes() {
    // The enter stub writes the waiting SP through this pointer after deeper
    // levels may already exist on a later re-entry; the box must not move.
    let mut chain = Chain::new();
    let first = chain.push(level(0x2000)).unwrap();
    for n in 0..32 { chain.push(level(0x3000 + n)).unwrap(); }
    // SAFETY: `first` names the boxed level still owned by `chain`.
    unsafe { (*first).saved_sp = 0x55; }
    while chain.depth() > 1 { chain.pop(); }
    assert_eq!(chain.newest().unwrap().saved_sp, 0x55);
}

#[test]
fn clear_takes_every_level() {
    let mut chain = Chain::new();
    chain.push(level(0x2000)).unwrap();
    chain.push(level(0x3000)).unwrap();
    assert_eq!(chain.clear().len(), 2);
    assert_eq!(chain.depth(), 0);
}
