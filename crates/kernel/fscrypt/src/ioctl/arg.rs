//! Fixed fscrypt ioctl argument decoding and encoding.

use syscall::errno::Errno;

use crate::uapi::*;

/// Master-key name carried by the ioctl ABI.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum KeySpec {
    Descriptor([u8; KEY_DESCRIPTOR_SIZE]),
    Identifier([u8; KEY_IDENTIFIER_SIZE]),
}

/// Fixed fields of an add-key request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddKey {
    pub spec: KeySpec,
    pub flags: u32,
    pub key_id: u32,
    pub raw_size: u32,
}

/// Read a little-endian 32-bit field. # C: O(1)
pub fn u32_at(bytes: &[u8], at: usize) -> Result<u32, Errno> {
    let field = bytes.get(at..at + 4).ok_or(Errno::Efault)?;
    Ok(u32::from_le_bytes(field.try_into().map_err(|_| Errno::Efault)?))
}

/// Read a little-endian 64-bit field. # C: O(1)
pub fn u64_at(bytes: &[u8], at: usize) -> Result<u64, Errno> {
    let field = bytes.get(at..at + 8).ok_or(Errno::Efault)?;
    Ok(u64::from_le_bytes(field.try_into().map_err(|_| Errno::Efault)?))
}

/// Store a little-endian 32-bit field. # C: O(1)
pub fn put_u32(bytes: &mut [u8], at: usize, value: u32) -> Result<(), Errno> {
    bytes.get_mut(at..at + 4).ok_or(Errno::Efault)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Store a little-endian 64-bit field. # C: O(1)
pub fn put_u64(bytes: &mut [u8], at: usize, value: u64) -> Result<(), Errno> {
    bytes.get_mut(at..at + 8).ok_or(Errno::Efault)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Decode a fixed key specifier. # C: O(1)
pub fn key_spec(bytes: &[u8], at: usize) -> Result<KeySpec, Errno> {
    if u32_at(bytes, at + SPEC_RESERVED)? != 0 { return Err(Errno::Einval); }
    match u32_at(bytes, at + SPEC_TYPE)? {
        KEY_SPEC_TYPE_DESCRIPTOR => {
            let mut value = [0u8; KEY_DESCRIPTOR_SIZE];
            value.copy_from_slice(bytes.get(at + SPEC_UNION..at + SPEC_UNION + KEY_DESCRIPTOR_SIZE)
                .ok_or(Errno::Efault)?);
            Ok(KeySpec::Descriptor(value))
        }
        KEY_SPEC_TYPE_IDENTIFIER => {
            let mut value = [0u8; KEY_IDENTIFIER_SIZE];
            value.copy_from_slice(bytes.get(at + SPEC_UNION..at + SPEC_UNION + KEY_IDENTIFIER_SIZE)
                .ok_or(Errno::Efault)?);
            Ok(KeySpec::Identifier(value))
        }
        _ => Err(Errno::Einval),
    }
}

/// Encode a fixed key specifier. # C: O(1)
pub fn put_key_spec(bytes: &mut [u8], at: usize, spec: &KeySpec) -> Result<(), Errno> {
    let (kind, value): (u32, &[u8]) = match spec {
        KeySpec::Descriptor(value) => (KEY_SPEC_TYPE_DESCRIPTOR, value),
        KeySpec::Identifier(value) => (KEY_SPEC_TYPE_IDENTIFIER, value),
    };
    put_u32(bytes, at + SPEC_TYPE, kind)?;
    bytes.get_mut(at + SPEC_UNION..at + SPEC_UNION + value.len())
        .ok_or(Errno::Efault)?.copy_from_slice(value);
    Ok(())
}

fn reserved_zero(bytes: &[u8], at: usize, words: usize) -> Result<(), Errno> {
    for index in 0..words {
        if u32_at(bytes, at + index * 4)? != 0 { return Err(Errno::Einval); }
    }
    Ok(())
}

/// Decode and validate the fixed add-key record. # C: O(1)
pub fn add_key(bytes: &[u8], cap_sys_admin: bool) -> Result<AddKey, Errno> {
    let spec = key_spec(bytes, ADD_KEY_SPECIFIER)?;
    reserved_zero(bytes, ADD_KEY_RESERVED, ADD_KEY_RESERVED_WORDS)?;
    if matches!(spec, KeySpec::Descriptor(_)) && !cap_sys_admin { return Err(Errno::Eacces); }
    let flags = u32_at(bytes, ADD_KEY_FLAGS)?;
    if flags & !ADD_KEY_FLAG_HW_WRAPPED != 0 { return Err(Errno::Einval); }
    if flags != 0 && !matches!(spec, KeySpec::Identifier(_)) { return Err(Errno::Einval); }
    let key_id = u32_at(bytes, ADD_KEY_KEY_ID)?;
    let raw_size = u32_at(bytes, ADD_KEY_RAW_SIZE)?;
    if key_id != 0 {
        if raw_size != 0 { return Err(Errno::Einval); }
    } else {
        let max = if flags == 0 { MAX_RAW_KEY_SIZE } else { MAX_HW_WRAPPED_KEY_SIZE };
        if (raw_size as usize) < MIN_KEY_SIZE || raw_size as usize > max {
            return Err(Errno::Einval);
        }
    }
    Ok(AddKey { spec, flags, key_id, raw_size })
}

/// Decode and validate a remove-key record. # C: O(1)
pub fn remove_key(bytes: &[u8], cap_sys_admin: bool) -> Result<KeySpec, Errno> {
    let spec = key_spec(bytes, REMOVE_KEY_SPECIFIER)?;
    reserved_zero(bytes, REMOVE_KEY_RESERVED, REMOVE_KEY_RESERVED_WORDS)?;
    if matches!(spec, KeySpec::Descriptor(_)) && !cap_sys_admin { return Err(Errno::Eacces); }
    Ok(spec)
}

/// Decode and validate a key-status record. # C: O(1)
pub fn key_status(bytes: &[u8]) -> Result<KeySpec, Errno> {
    let spec = key_spec(bytes, KEY_STATUS_SPECIFIER)?;
    reserved_zero(bytes, KEY_STATUS_RESERVED, KEY_STATUS_RESERVED_WORDS)?;
    Ok(spec)
}
