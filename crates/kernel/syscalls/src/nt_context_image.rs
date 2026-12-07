//! Host-testable decoding for one AMD64 Windows `CONTEXT` restore image.

const CONTEXT_BYTES: usize = 0x4d0;
const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_CONTROL: u32 = 0x0000_0001;
const CONTEXT_INTEGER: u32 = 0x0000_0002;
const CONTEXT_SEGMENTS: u32 = 0x0000_0004;
const CONTEXT_FLOATING_POINT: u32 = 0x0000_0008;
const CONTEXT_DEBUG_REGISTERS: u32 = 0x0000_0010;
const CONTEXT_XSTATE: u32 = 0x0000_0040;
const CONTEXT_HIGH_FLAGS: u32 = 0xd800_0000;
const CONTEXT_SUPPORTED: u32 = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER
    | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS | CONTEXT_HIGH_FLAGS;
/// `Dr0`, `Dr1`, `Dr2`, `Dr3`, `Dr6`, `Dr7`.
const DEBUG_OFFSETS: [usize; 6] = [0x48, 0x50, 0x58, 0x60, 0x68, 0x70];
const CONTEXT_CS_OFFSET: usize = 0x38;
const CONTEXT_SS_OFFSET: usize = 0x42;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RestoreImage {
    pub flags: u32,
    pub rflags: u32,
    pub cs: u16,
    pub ss: u16,
    pub registers: [u64; 17],
    pub floating: Option<[u8; 512]>,
    /// `Dr0`..`Dr3`, `Dr6`, `Dr7` when the record names the debug group.
    pub debug: Option<[u64; 6]>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Error { Invalid, Unsupported }

impl RestoreImage {
    pub const RAX: usize = 0;
    pub const RCX: usize = 1;
    pub const RDX: usize = 2;
    pub const RBX: usize = 3;
    pub const RSP: usize = 4;
    pub const RBP: usize = 5;
    pub const RSI: usize = 6;
    pub const RDI: usize = 7;
    pub const R8: usize = 8;
    pub const R9: usize = 9;
    pub const R10: usize = 10;
    pub const R11: usize = 11;
    pub const R12: usize = 12;
    pub const R13: usize = 13;
    pub const R14: usize = 14;
    pub const R15: usize = 15;
    pub const RIP: usize = 16;

    pub fn has_integer(&self) -> bool { self.flags & CONTEXT_INTEGER != 0 }

    /// Validate control state before it becomes a user return frame. The
    /// flags word is not refused: the resume path keeps the kernel-owned bits
    /// (bit 1, IF, IOPL, NT, VM, VIF, VIP) and takes only the user-modifiable
    /// ones, as a signal return does.
    /// # C: O(1)
    pub fn validate_user_return(&self, user_cs: u64, user_ss: u64) -> Result<(), Error> {
        if self.cs as u64 != user_cs || self.ss as u64 != user_ss { return Err(Error::Invalid); }
        Ok(())
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Result<RestoreImage, Error> {
    if bytes.len() != CONTEXT_BYTES { return Err(Error::Invalid); }
    let flags = read_u32(bytes, 0x30)?;
    if flags & CONTEXT_AMD64 != CONTEXT_AMD64 || flags & CONTEXT_CONTROL == 0 { return Err(Error::Invalid); }
    if flags & CONTEXT_XSTATE != 0 { return Err(Error::Unsupported); }
    if flags & !CONTEXT_SUPPORTED != 0 { return Err(Error::Invalid); }
    let offsets = [0x78, 0x80, 0x88, 0x90, 0x98, 0xa0, 0xa8, 0xb0, 0xb8,
        0xc0, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8];
    let mut registers = [0u64; 17];
    for (slot, offset) in registers.iter_mut().zip(offsets) { *slot = read_u64(bytes, offset)?; }
    let floating = if flags & CONTEXT_FLOATING_POINT != 0 {
        let mut image = [0u8; 512];
        image.copy_from_slice(bytes.get(0x100..0x300).ok_or(Error::Invalid)?);
        Some(image)
    } else { None };
    let debug = if flags & CONTEXT_DEBUG_REGISTERS != 0 {
        let mut values = [0u64; 6];
        for (slot, offset) in values.iter_mut().zip(DEBUG_OFFSETS) { *slot = read_u64(bytes, offset)?; }
        Some(values)
    } else { None };
    Ok(RestoreImage { flags, rflags: read_u32(bytes, 0x44)?,
        cs: read_u16(bytes, CONTEXT_CS_OFFSET)?, ss: read_u16(bytes, CONTEXT_SS_OFFSET)?,
        registers, floating, debug })
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(bytes.get(offset..offset + 4).ok_or(Error::Invalid)?.try_into().map_err(|_| Error::Invalid)?))
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(bytes.get(offset..offset + 2).ok_or(Error::Invalid)?.try_into().map_err(|_| Error::Invalid)?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(bytes.get(offset..offset + 8).ok_or(Error::Invalid)?.try_into().map_err(|_| Error::Invalid)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> [u8; CONTEXT_BYTES] {
        let mut bytes = [0u8; CONTEXT_BYTES];
        bytes[0x30..0x34].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT).to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&0x202u32.to_le_bytes());
        bytes[CONTEXT_CS_OFFSET..CONTEXT_CS_OFFSET + 2].copy_from_slice(&0x4bu16.to_le_bytes());
        bytes[CONTEXT_SS_OFFSET..CONTEXT_SS_OFFSET + 2].copy_from_slice(&0x43u16.to_le_bytes());
        bytes[0x78..0x80].copy_from_slice(&7u64.to_le_bytes());
        bytes[0x98..0xa0].copy_from_slice(&0x7000u64.to_le_bytes());
        bytes[0xf8..0x100].copy_from_slice(&0x4000u64.to_le_bytes());
        bytes[0x118..0x11c].copy_from_slice(&0x1f80u32.to_le_bytes());
        bytes
    }

    #[test]
    fn decodes_control_integer_and_fxsave_transactionally() {
        let image = decode(&full()).unwrap();
        assert_eq!(image.registers[RestoreImage::RAX], 7);
        assert_eq!(image.registers[RestoreImage::RSP], 0x7000);
        assert_eq!(image.registers[RestoreImage::RIP], 0x4000);
        assert_eq!(&image.floating.unwrap()[24..28], &0x1f80u32.to_le_bytes());
    }

    #[test]
    fn rejects_records_without_control_or_amd64_identity() {
        let mut bytes = full();
        bytes[0x30..0x34].copy_from_slice(&CONTEXT_INTEGER.to_le_bytes());
        assert_eq!(decode(&bytes), Err(Error::Invalid));
        bytes[0x30..0x34].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_INTEGER).to_le_bytes());
        assert_eq!(decode(&bytes), Err(Error::Invalid));
    }

    #[test]
    fn rejects_unowned_xstate_component() {
        let mut bytes = full();
        bytes[0x30..0x34].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_XSTATE).to_le_bytes());
        assert_eq!(decode(&bytes), Err(Error::Unsupported));
    }

    /// The debug group is carried, `Dr0`..`Dr3`, `Dr6`, `Dr7` from 0x48.
    #[test]
    fn carries_the_debug_group_only_when_named() {
        let mut bytes = full();
        for (index, offset) in DEBUG_OFFSETS.into_iter().enumerate() { bytes[offset..offset + 8].copy_from_slice(&(index as u64 + 0x10).to_le_bytes()); }
        assert_eq!(decode(&bytes).unwrap().debug, None);
        bytes[0x30..0x34].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS).to_le_bytes());
        assert_eq!(decode(&bytes).unwrap().debug, Some([0x10, 0x11, 0x12, 0x13, 0x14, 0x15]));
    }

    #[test]
    fn accepts_only_native_user_segments_and_any_flags_word() {
        let image = decode(&full()).unwrap();
        assert!(image.validate_user_return(0x4b, 0x43).is_ok());
        let mut bad = full();
        bad[CONTEXT_CS_OFFSET..CONTEXT_CS_OFFSET + 2].copy_from_slice(&0x23u16.to_le_bytes());
        assert_eq!(decode(&bad).unwrap().validate_user_return(0x4b, 0x43), Err(Error::Invalid));
        // IOPL set, bit 1 clear, or only IF: the resume path sanitises the
        // word (keeps the kernel-owned bits) instead of refusing the record.
        for rflags in [0x3202u32, 0x200, 0x0] {
            let mut word = full();
            word[0x44..0x48].copy_from_slice(&rflags.to_le_bytes());
            assert_eq!(decode(&word).unwrap().validate_user_return(0x4b, 0x43), Ok(()));
            let resumed = hal::uregs::x86_64::sigreturn_eflags(0x202, u64::from(rflags));
            assert_eq!(resumed & 0x3202, 0x202, "bit 1 and IF kept, IOPL never taken");
        }
    }

    #[test]
    fn the_startup_record_resumes_on_the_selectors_this_kernels_return_frames_run_on() {
        // A new process is resumed by its runtime through the same restore
        // path as any other context, so the record the loader builds has to
        // pass this validation. A mismatch refuses the first resume and lets
        // the thread-start path run off its end through a zeroed stack slot.
        let cs = hal_x86_64::USER_CS_SELECTOR;
        let ss = hal_x86_64::USER_SS_SELECTOR;
        assert_eq!((cs, ss), (0x33, 0x2b));
        let selectors = pe::nt_context::UserSelectors { cs: cs as u16, ss: ss as u16 };
        let mut record = alloc::boxed::Box::new([0u8; pe::nt_context::CONTEXT_BYTES]);
        pe::nt_context::write_startup_context(&mut record, 0x1800_1000, 0x1400_1000, 0, 0x7fff_0000, selectors);
        let image = decode(&record[..]).expect("the startup record is a decodable restore image");
        assert_eq!(image.validate_user_return(cs, ss), Ok(()));
        // The pair is load-bearing: any other one is refused.
        let mut foreign = alloc::boxed::Box::new([0u8; pe::nt_context::CONTEXT_BYTES]);
        pe::nt_context::write_startup_context(&mut foreign, 0x1800_1000, 0x1400_1000, 0, 0x7fff_0000,
            pe::nt_context::UserSelectors { cs: 0x4b, ss: 0x43 });
        assert_eq!(decode(&foreign[..]).unwrap().validate_user_return(cs, ss), Err(Error::Invalid));
    }
}
