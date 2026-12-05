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
    /// Index in [`TYPE_NAMES`]; `None` for kinds that are no object type. # C: O(1)
    pub fn type_index(self) -> Option<u32> {
        let name = match self {
            Self::Process => "Process", Self::Thread => "Thread", Self::File | Self::NamedPipe => "File",
            Self::Directory => "Directory", Self::Section => "Section", Self::SymbolicLink => "SymbolicLink",
            Self::Event => "Event", Self::Semaphore => "Semaphore", Self::Mutant => "Mutant", Self::Timer => "Timer",
            Self::CompletionPort => "IoCompletion", Self::Token => "Token", Self::Key => "Key", Self::Job => "Job",
            Self::WindowStation => "WindowStation", Self::Desktop => "Desktop", Self::KeyedEvent => "KeyedEvent",
            Self::Device => "Device", Self::ActivationContext | Self::DeviceManager | Self::IoRequest => return None,
        };
        TYPE_NAMES.iter().position(|entry| *entry == name).map(|index| index as u32)
    }
}
