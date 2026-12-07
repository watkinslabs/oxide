//! Object type names and the type table order every enumeration reports.
use super::NtObjectType;

/// Type objects in table order; a type's index is its position (`\ObjectTypes`).
pub const TYPE_NAMES: [&str; 23] = ["Type", "Directory", "SymbolicLink", "Token", "Job", "Process", "Thread",
    "DebugObject", "Event", "Mutant", "Semaphore", "Timer", "KeyedEvent", "WindowStation", "Desktop", "Device",
    "IoCompletion", "File", "Section", "Key", "UserApcReserve", "IoCompletionReserve", "ALPC Port"];

impl NtObjectType {
    /// Name of this object's type; pipe ends are files. # C: O(1)
    pub fn type_name(self) -> &'static str {
        match self.type_index() { Some(index) => TYPE_NAMES[index as usize], None => match self {
            Self::ActivationContext => "ActivationContext", Self::DeviceManager => "DeviceManager", _ => "IoRequest" } }
    }
    /// Type index a handle to this object reports: a handle to a device
    /// comes from a file open of it and is a file. # C: O(1)
    pub fn handle_type_index(self) -> Option<u32> { if self == Self::Device { Self::File.type_index() } else { self.type_index() } }
    /// Type name a handle to this object reports; empty for the driver-host
    /// objects, which are of no named type. # C: O(1)
    pub fn handle_type_name(self) -> &'static str {
        match self.handle_type_index() { Some(index) => TYPE_NAMES[index as usize], None if self == Self::ActivationContext => "ActivationContext", None => "" }
    }
    /// Index in [`TYPE_NAMES`]; `None` for kinds that are no object type. # C: O(1)
    pub fn type_index(self) -> Option<u32> {
        let name = match self {
            Self::Process => "Process", Self::Thread => "Thread", Self::File | Self::NamedPipe => "File",
            Self::Directory => "Directory", Self::Section => "Section", Self::SymbolicLink => "SymbolicLink",
            Self::Event => "Event", Self::Semaphore => "Semaphore", Self::Mutant => "Mutant", Self::Timer => "Timer",
            Self::CompletionPort => "IoCompletion", Self::Token => "Token", Self::Key => "Key", Self::Job => "Job",
            Self::WindowStation => "WindowStation", Self::Desktop => "Desktop", Self::KeyedEvent => "KeyedEvent",
            Self::Device => "Device", Self::Type => "Type", Self::DebugObject => "DebugObject", Self::AlpcPort => "ALPC Port", Self::UserApcReserve => "UserApcReserve",
            Self::IoCompletionReserve => "IoCompletionReserve", Self::ActivationContext | Self::DeviceManager | Self::IoRequest => return None,
        };
        TYPE_NAMES.iter().position(|entry| *entry == name).map(|index| index as u32)
    }
}

use core::sync::atomic::{AtomicU32, Ordering};

const TYPES: usize = TYPE_NAMES.len();
static OBJECTS: [AtomicU32; TYPES] = [const { AtomicU32::new(0) }; TYPES];
static OBJECTS_MAX: [AtomicU32; TYPES] = [const { AtomicU32::new(0) }; TYPES];
static HANDLES: [AtomicU32; TYPES] = [const { AtomicU32::new(0) }; TYPES];
static HANDLES_MAX: [AtomicU32; TYPES] = [const { AtomicU32::new(0) }; TYPES];

/// Live objects and handles of one type, with their high-water marks.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TypeStats { pub objects: u32, pub handles: u32, pub objects_max: u32, pub handles_max: u32 }

/// Counts of the type at `index`. # C: O(1)
pub fn type_stats(index: usize) -> TypeStats {
    if index >= TYPES { return TypeStats::default(); }
    TypeStats { objects: OBJECTS[index].load(Ordering::Relaxed), handles: HANDLES[index].load(Ordering::Relaxed),
        objects_max: OBJECTS_MAX[index].load(Ordering::Relaxed), handles_max: HANDLES_MAX[index].load(Ordering::Relaxed) }
}

fn raise(count: &AtomicU32, max: &AtomicU32) { let now = count.fetch_add(1, Ordering::Relaxed) + 1; max.fetch_max(now, Ordering::Relaxed); }

/// One object's membership in its type's live count, released when the
/// object goes.
pub(in super::super) struct TypeCount(Option<u8>);

impl TypeCount {
    pub(in super::super) fn new(kind: NtObjectType) -> Self {
        let index = kind.type_index().map(|index| index as usize);
        if let Some(index) = index { raise(&OBJECTS[index], &OBJECTS_MAX[index]); }
        Self(index.map(|index| index as u8))
    }
    /// A handle to this object was created. # C: O(1)
    pub(in super::super) fn handle_opened(&self) { if let Some(index) = self.0 { raise(&HANDLES[index as usize], &HANDLES_MAX[index as usize]); } }
    /// A handle to this object was closed. # C: O(1)
    pub(in super::super) fn handle_closed(&self) { if let Some(index) = self.0 { HANDLES[index as usize].fetch_sub(1, Ordering::Relaxed); } }
}

impl Drop for TypeCount {
    fn drop(&mut self) { if let Some(index) = self.0 { OBJECTS[index as usize].fetch_sub(1, Ordering::Relaxed); } }
}
