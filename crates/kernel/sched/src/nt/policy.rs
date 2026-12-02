/// Native process priority class and its base level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum NtPriorityClass { Idle, BelowNormal, Normal, AboveNormal, High, Realtime }

impl NtPriorityClass {
    /// Process base level of this class. # C: O(1)
    pub const fn base(self) -> u8 {
        match self { Self::Idle => 4, Self::BelowNormal => 6, Self::Normal => 8,
            Self::AboveNormal => 10, Self::High => 13, Self::Realtime => 24 }
    }
    /// # C: O(1)
    pub const fn realtime(self) -> bool { matches!(self, Self::Realtime) }
}
