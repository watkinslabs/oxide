use super::super::memory::Memory;
pub use alloc::{vec, vec::Vec};

/// Client memory made of disjoint regions; any access outside one faults.
#[derive(Default)]
pub(super) struct Fake { pub regions: Vec<(u64, Vec<u8>)> }

impl Fake {
    pub fn with(mut self, base: u64, bytes: &[u8]) -> Self { self.regions.push((base, bytes.to_vec())); self }
    pub fn bytes(&self, base: u64) -> &[u8] { &self.regions.iter().find(|(at, _)| *at == base).unwrap().1 }
    fn find(&mut self, address: u64, len: usize) -> Option<&mut [u8]> {
        self.regions.iter_mut().find_map(|(base, bytes)| {
            let start = address.checked_sub(*base)? as usize;
            bytes.get_mut(start..start.checked_add(len)?)
        })
    }
}

impl Memory for Fake {
    fn read(&mut self, address: u64, out: &mut [u8]) -> bool {
        self.find(address, out.len()).map(|bytes| out.copy_from_slice(bytes)).is_some()
    }
    fn write(&mut self, address: u64, input: &[u8]) -> bool {
        self.find(address, input.len()).map(|bytes| bytes.copy_from_slice(input)).is_some()
    }
}

pub fn wide(text: &str) -> Vec<u8> { text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }
pub fn u64_at(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }
pub fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }
pub fn set64(bytes: &mut [u8], at: usize, value: u64) { bytes[at..at + 8].copy_from_slice(&value.to_le_bytes()); }
pub fn set32(bytes: &mut [u8], at: usize, value: u32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()); }
