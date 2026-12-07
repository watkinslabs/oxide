//! Winsock address-reuse rules for TCP binds. Host TCP sockets all allow
//! address reuse, so the socket server decides conflicts itself: a bound
//! TCP address refuses a second bind unless both sockets asked for reuse,
//! an exclusive any-address bind covers every address of its port, and a
//! dual-stack IPv6 bind also claims the IPv4 address it maps.

use alloc::vec::Vec;
use sync::{Spinlock, TaskList as BoundLock};
use super::uapi::{STATUS_ACCESS_DENIED, STATUS_SHARING_VIOLATION};

/// One bound TCP address: host family, port and address bytes (IPv4 in
/// the first four).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BoundAddr { pub v6: bool, pub port: u16, pub addr: [u8; 16] }

impl BoundAddr {
    fn is_any(&self) -> bool { self.addr == [0; 16] }
    /// The IPv4 address an IPv6 address stands for: a mapped or compatible
    /// address, or with `map_unspecified` the unspecified address. # C: O(1)
    pub fn ipv4_of(&self, map_unspecified: bool) -> Option<Self> {
        if !self.v6 { return None; }
        let a = &self.addr;
        let v4 = |b: &[u8]| { let mut addr = [0u8; 16]; addr[..4].copy_from_slice(b); Some(Self { v6: false, port: self.port, addr }) };
        if map_unspecified && self.is_any() { return v4(&[0; 4]); }
        let compat = a[..12] == [0; 12] && u32::from_be_bytes([a[12], a[13], a[14], a[15]]) > 1;
        let mapped = a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff;
        if compat || mapped { v4(&a[12..16]) } else { None }
    }
}

struct Entry { addr: BoundAddr, match_any: bool, reuse: i32 }

static BOUND: Spinlock<Vec<Entry>, BoundLock> = Spinlock::new(Vec::new());

fn matches(entry: &Entry, addr: &BoundAddr, match_any: bool) -> bool {
    entry.addr.v6 == addr.v6 && entry.addr.port == addr.port && (entry.match_any || match_any || entry.addr.addr == addr.addr)
}

/// The refusal a bind of `addr` meets, if any. `exclusive` and `reuse` are
/// the binding socket's options; `v6only` whether an IPv6 bind stays off
/// the IPv4 addresses it maps. # C: O(N_bound)
pub fn check(addr: &BoundAddr, exclusive: bool, reuse: bool, v6only: bool) -> Option<u32> {
    let list = BOUND.lock();
    let refusal = |probe: &BoundAddr| {
        let match_any = exclusive && probe.is_any();
        list.iter().find(|entry| matches(entry, probe, match_any)).and_then(|entry| {
            (entry.reuse == -1 || !reuse).then_some(if reuse || entry.match_any { STATUS_ACCESS_DENIED } else { STATUS_SHARING_VIOLATION })
        })
    };
    if let Some(status) = refusal(addr) { return Some(status); }
    if !addr.v6 || v6only { return None; }
    addr.ipv4_of(exclusive).and_then(|v4| refusal(&v4))
}

/// Record a bind of `addr` (and its mapped IPv4 address for a dual-stack
/// socket); returns the addresses to release when the socket goes. # C: O(N_bound)
pub fn register(addr: &BoundAddr, exclusive: bool, reuse: bool, v6only: bool) -> Vec<BoundAddr> {
    let mut held = Vec::new();
    let mut put = |probe: BoundAddr| {
        let mut list = BOUND.lock();
        let match_any = exclusive && probe.is_any();
        if let Some(entry) = list.iter_mut().find(|entry| matches(entry, &probe, match_any)) {
            if entry.reuse == -1 { return; }
            entry.reuse += 1;
            held.push(entry.addr);
        } else {
            list.push(Entry { addr: probe, match_any, reuse: if reuse { 1 } else { -1 } });
            held.push(probe);
        }
    };
    put(*addr);
    if addr.v6 && !v6only { if let Some(v4) = addr.ipv4_of(exclusive) { put(v4); } }
    held
}

/// Release addresses `register` returned. # C: O(N_bound)
pub fn release(held: &[BoundAddr]) {
    let mut list = BOUND.lock();
    for addr in held {
        let Some(index) = list.iter().position(|entry| entry.addr == *addr) else { continue };
        let entry = &mut list[index];
        if entry.reuse > 1 { entry.reuse -= 1; } else { list.swap_remove(index); }
    }
}
