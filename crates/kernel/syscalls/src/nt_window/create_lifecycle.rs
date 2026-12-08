//! Create-message records and results: the `CREATESTRUCTW` the creation
//! messages carry and the two answers that reject a window.

/// x86-64 `CREATESTRUCTW` values supplied to a WndProc callback. Pointer and
/// handle fields stay 64-bit; the five scalar fields retain Windows widths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CreateStructArgs {
    pub lp_create_params: u64,
    pub instance: u64,
    pub menu: u64,
    pub parent: u64,
    pub cy: i32,
    pub cx: i32,
    pub y: i32,
    pub x: i32,
    pub style: i32,
    pub name: u64,
    pub class: u64,
    pub ex_style: u32,
}

/// The caller-specific return ABI is deliberately separate from the borrowed
/// CREATESTRUCT payload. Raw NtUserCreateWindowEx answers HWND/NULL; the
/// native route answers HWND or an NTSTATUS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateReturnConvention { RawHandle, NativeStatus }

impl CreateReturnConvention {
    /// The failure answer in this convention. # C: O(1)
    pub(crate) fn failure(self, native_status: u64) -> u64 {
        match self {
            Self::RawHandle => 0,
            Self::NativeStatus => native_status,
        }
    }
}

pub(crate) const CREATE_STRUCT_BYTES: usize = 80;

/// Serialize the exact x86-64 CREATESTRUCTW layout used as WM_NCCREATE's and
/// WM_CREATE's lParam: the kernel record the window-procedure call packs.
pub(crate) fn serialize_create_struct(params: CreateStructArgs) -> [u8; CREATE_STRUCT_BYTES] {
    let mut bytes = [0u8; CREATE_STRUCT_BYTES];
    let pointer = |bytes: &mut [u8; CREATE_STRUCT_BYTES], offset: usize, value: u64| { bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes()); };
    let scalar = |bytes: &mut [u8; CREATE_STRUCT_BYTES], offset: usize, value: u32| { bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes()); };
    pointer(&mut bytes, 0, params.lp_create_params);
    pointer(&mut bytes, 8, params.instance);
    pointer(&mut bytes, 16, params.menu);
    pointer(&mut bytes, 24, params.parent);
    scalar(&mut bytes, 32, params.cy as u32);
    scalar(&mut bytes, 36, params.cx as u32);
    scalar(&mut bytes, 40, params.y as u32);
    scalar(&mut bytes, 44, params.x as u32);
    scalar(&mut bytes, 48, params.style as u32);
    pointer(&mut bytes, 56, params.name);
    pointer(&mut bytes, 64, params.class);
    scalar(&mut bytes, 72, params.ex_style);
    bytes
}

/// Offset of `lpszClass` in the x86-64 `CREATESTRUCTW`.
pub(crate) const CREATE_STRUCT_CLASS: usize = 64;
/// Values at or below this are resource ordinals, not string pointers.
const MAX_INT_RESOURCE: u64 = 0xffff;

/// The record both creation messages and the creation hook see. A caller that
/// named its class by atom sees that atom in `lpszClass`; a caller that named
/// it by string sees the class's own base name, never a versioned spelling
/// the caller typed, so the name follows the record and `lpszClass` addresses
/// it at `record_address` (where the record is mapped) plus its offset.
/// # C: O(name)
pub(crate) fn create_record(params: CreateStructArgs, base_name: Option<&[u16]>, record_address: u64) -> alloc::vec::Vec<u8> {
    let mut record = alloc::vec::Vec::from(serialize_create_struct(params));
    let Some(name) = base_name.filter(|_| params.class > MAX_INT_RESOURCE) else { return record; };
    let class = record_address.wrapping_add(CREATE_STRUCT_BYTES as u64);
    record[CREATE_STRUCT_CLASS..CREATE_STRUCT_CLASS + 8].copy_from_slice(&class.to_le_bytes());
    for unit in name.iter().chain(core::iter::once(&0)) { record.extend_from_slice(&unit.to_le_bytes()); }
    record
}

impl CreateStructArgs {
    /// A zeroed direct native create request remains ABI-shaped and carries no
    /// borrowed caller pointers; the raw Wine adapter supplies real fields.
    #[cfg(target_os = "oxide-kernel")]
    pub(crate) const fn empty(parent: u64) -> Self {
        Self { lp_create_params: 0, instance: 0, menu: 0, parent, cy: 0, cx: 0, y: 0, x: 0, style: 0, name: 0, class: 0, ex_style: 0 }
    }
}

/// The two procedure answers that reject a window: zero to `WM_NCCREATE`,
/// signed -1 to `WM_CREATE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateTransition {
    Continue,
    Reject,
    Commit,
}

pub(crate) fn after_nc_create(result: u64) -> CreateTransition {
    if result == 0 { CreateTransition::Reject } else { CreateTransition::Continue }
}

pub(crate) fn after_create(result: u64) -> CreateTransition {
    if result == u64::MAX { CreateTransition::Reject } else { CreateTransition::Commit }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nccreate_zero_rejects_and_nonzero_advances() {
        assert_eq!(after_nc_create(0), CreateTransition::Reject);
        assert_eq!(after_nc_create(1), CreateTransition::Continue);
        assert_eq!(after_nc_create(u64::MAX), CreateTransition::Continue);
    }

    #[test]
    fn create_signed_minus_one_rejects_only_minus_one() {
        assert_eq!(after_create(u64::MAX), CreateTransition::Reject);
        assert_eq!(after_create(0), CreateTransition::Commit);
        assert_eq!(after_create(1), CreateTransition::Commit);
    }

    #[test]
    fn rejection_preserves_caller_return_convention() {
        assert_eq!(CreateReturnConvention::RawHandle.failure(0xc000_000d), 0);
        assert_eq!(CreateReturnConvention::NativeStatus.failure(0xc000_000d), 0xc000_000d);
    }

    #[test]
    fn serialization_matches_create_struct_offsets_and_signed_scalars() {
        let params = CreateStructArgs { lp_create_params: 1, instance: 2, menu: 3, parent: 4, cy: -5, cx: 6, y: -7, x: 8, style: -9, name: 10, class: 11, ex_style: 12 };
        let bytes = serialize_create_struct(params);
        assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), 4);
        assert_eq!(i32::from_le_bytes(bytes[32..36].try_into().unwrap()), -5);
        assert_eq!(i32::from_le_bytes(bytes[48..52].try_into().unwrap()), -9);
        assert_eq!(u64::from_le_bytes(bytes[56..64].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(bytes[72..76].try_into().unwrap()), 12);
        assert!(bytes[76..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn record_class_is_the_base_name_for_a_string_caller_and_the_atom_otherwise() {
        const AT: u64 = 0xffff_c000_0000_0000;
        let name: alloc::vec::Vec<u16> = "WineTestClass".encode_utf16().collect();
        let string = CreateStructArgs { lp_create_params: 0, instance: 0, menu: 0, parent: 0, cy: 0, cx: 0, y: 0, x: 0, style: 0, name: 0, class: 0x7fff_0000, ex_style: 0 };
        let record = create_record(string, Some(&name), AT);
        assert_eq!(u64::from_le_bytes(record[64..72].try_into().unwrap()), AT + 80);
        let text: alloc::vec::Vec<u16> = record[80..].chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
        assert_eq!(&text[..name.len()], &name[..]);
        assert_eq!(text[name.len()..], [0]);
        let atom = CreateStructArgs { class: 1234, ..string };
        let record = create_record(atom, Some(&name), AT);
        assert_eq!(record.len(), 80);
        assert_eq!(u64::from_le_bytes(record[64..72].try_into().unwrap()), 1234);
    }

    #[test]
    fn create_struct_preserves_windows_scalar_and_pointer_shapes() {
        let value = CreateStructArgs { lp_create_params: 0x1234_5678_9abc_def0, instance: 1, menu: 2, parent: 3, cy: -4, cx: 5, y: -6, x: 7, style: -8, name: 9, class: 10, ex_style: 11 };
        assert_eq!(value.cy, -4);
        assert_eq!(value.name, 9);
        assert_eq!(value.ex_style, 11);
    }
}
