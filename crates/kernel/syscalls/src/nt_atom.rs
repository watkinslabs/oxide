//! Process-local Windows atom service.

#![cfg(target_os = "oxide-kernel")]

use alloc::vec::Vec;
use syscall::nt::{NtCall, NtService};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
use crate::nt_atom_name::FIRST_STRING_ATOM;
const MAX_ATOMS: usize = 0x4000;

pub fn dispatch(call: NtCall) -> Option<u64> {
    match call.service {
        NtService::AddAtom => Some(add(call.args.a0, crate::nt_obj_sig::ulong(call.args.a1) as usize, call.args.a2)),
        NtService::DeleteAtom => Some(delete(call.args.a0 as u16)),
        NtService::FindAtom => Some(find(call.args.a0, crate::nt_obj_sig::ulong(call.args.a1) as usize, call.args.a2)),
        NtService::QueryInformationAtom => {
            let request = crate::nt_obj_sig::query_information_atom([call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4]);
            Some(query(request.atom, request.class, request.buffer, request.size as usize, request.return_size))
        }
        _ => None,
    }
}








fn add(name: u64, length: usize, output: u64) -> u64 {
    if output == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let value = match atom_name(name, length) { Ok(NameArgument::Table(value)) => value,
        Ok(NameArgument::Integer(atom)) => return write_atom(output, atom), Err(status) => return status };
    let mut atoms = cur.thread_group.nt_atoms.lock();
    let index = if let Some(index) = atoms.iter().position(|entry| crate::nt_atom_name::same_name(entry, &value)) {
        index
    } else {
        if let Some(index) = atoms.iter().position(Vec::is_empty) {
            atoms[index] = value;
            index
        } else {
            if atoms.len() >= MAX_ATOMS { return STATUS_NO_MEMORY; }
            atoms.push(value);
            atoms.len() - 1
        }
    };
    let Some(atom) = FIRST_STRING_ATOM.checked_add(index as u16) else { return STATUS_NO_MEMORY; };
    if uaccess::copy_to_user(output, &atom.to_le_bytes()).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

fn delete(atom: u16) -> u64 {
    if atom == 0 { return STATUS_INVALID_HANDLE; }
    if atom < FIRST_STRING_ATOM { return STATUS_SUCCESS; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let index = (atom - FIRST_STRING_ATOM) as usize;
    let mut atoms = cur.thread_group.nt_atoms.lock();
    if index >= atoms.len() || atoms[index].is_empty() { return STATUS_INVALID_HANDLE; }
    atoms[index].clear();
    STATUS_SUCCESS
}

fn find(name: u64, length: usize, output: u64) -> u64 {
    if output == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let value = match atom_name(name, length) { Ok(NameArgument::Table(value)) => value,
        Ok(NameArgument::Integer(atom)) => return write_atom(output, atom), Err(status) => return status };
    let atoms = cur.thread_group.nt_atoms.lock();
    let Some(index) = atoms.iter().position(|entry| crate::nt_atom_name::same_name(entry, &value)) else { return STATUS_OBJECT_NAME_NOT_FOUND; };
    let Some(atom) = FIRST_STRING_ATOM.checked_add(index as u16) else { return STATUS_OBJECT_NAME_NOT_FOUND; };
    write_atom(output, atom)
}

/// What one name argument of the three string-named atom services resolves
/// to: an integer atom named by its own value or by a spelled-out number, or
/// the name bytes to match against the table.
enum NameArgument { Integer(u16), Table(Vec<u8>) }

/// Resolve the name argument, reading it only once its value says it is an
/// address. # C: O(n) plus one usercopy
fn atom_name(name: u64, length: usize) -> Result<NameArgument, u64> {
    match crate::nt_atom_name::classify_pointer(name, length)? {
        crate::nt_atom_name::Name::Integer(atom) => return Ok(NameArgument::Integer(atom)),
        crate::nt_atom_name::Name::Table => {}
    }
    let mut value = Vec::new();
    if value.try_reserve_exact(length).is_err() { return Err(STATUS_NO_MEMORY); }
    value.resize(length, 0);
    if uaccess::copy_from_user(&mut value, name).is_err() { return Err(STATUS_INVALID_PARAMETER); }
    let units: Vec<u16> = value.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    match crate::nt_atom_name::classify_text(&units)? {
        crate::nt_atom_name::Name::Integer(atom) => Ok(NameArgument::Integer(atom)),
        crate::nt_atom_name::Name::Table => Ok(NameArgument::Table(value)),
    }
}

fn write_atom(output: u64, atom: u16) -> u64 {
    if uaccess::copy_to_user(output, &atom.to_le_bytes()).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

fn query(atom: u16, class: u32, info: u64, length: usize, return_length: u64) -> u64 {
    if class != 0 || info == 0 || length < 6 { return if class == 0 { STATUS_INVALID_PARAMETER } else { STATUS_INVALID_INFO_CLASS }; }
    if atom == 0 { return STATUS_INVALID_HANDLE; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let name = if atom < FIRST_STRING_ATOM {
        let mut digits = [0u8; 6];
        let mut value = atom as u32;
        let mut end = digits.len();
        while value != 0 { end -= 1; digits[end] = b'0' + (value % 10) as u8; value /= 10; }
        let mut bytes = Vec::with_capacity((digits.len() - end + 1) * 2);
        bytes.extend_from_slice(&(b'#' as u16).to_le_bytes());
        for byte in &digits[end..] { bytes.extend_from_slice(&(*byte as u16).to_le_bytes()); }
        bytes
    } else {
        let index = (atom - FIRST_STRING_ATOM) as usize;
        let atoms = cur.thread_group.nt_atoms.lock();
        let Some(value) = atoms.get(index).filter(|value| !value.is_empty()) else { return STATUS_INVALID_HANDLE; };
        value.clone()
    };
    const HEADER_BYTES: usize = 6;
    let required = HEADER_BYTES.saturating_add(name.len());
    if return_length != 0 && uaccess::put_user_u32(return_length, required as u32).is_err() { return STATUS_INVALID_PARAMETER; }
    // `sizeof(ATOM_BASIC_INFORMATION)` is eight bytes on x64: the trailing
    // alignment includes the first WCHAR slot after the six-byte header.
    let capacity = length.saturating_sub(HEADER_BYTES + 2);
    if capacity < 4 { return STATUS_BUFFER_TOO_SMALL; }
    // Windows returns the portion that fits, and reports that portion in the
    // header. A caller with room for the full name also receives its WCHAR
    // terminator; the name itself remains bounded by the caller's buffer.
    let copied = name.len().min(capacity) & !1;
    let mut header = [0u8; HEADER_BYTES];
    header[0..2].copy_from_slice(&1u16.to_le_bytes());
    header[2..4].copy_from_slice(&(if atom < FIRST_STRING_ATOM { 1u16 } else { 1u16 }).to_le_bytes());
    header[4..6].copy_from_slice(&(copied as u16).to_le_bytes());
    if uaccess::copy_to_user(info, &header).is_err() { return STATUS_INVALID_PARAMETER; }
    if uaccess::copy_to_user(info + HEADER_BYTES as u64, &name[..copied]).is_err() { return STATUS_INVALID_PARAMETER; }
    if copied == name.len() && length.saturating_sub(HEADER_BYTES) >= copied + 2
        && uaccess::copy_to_user(info + HEADER_BYTES as u64 + copied as u64, &[0, 0]).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
