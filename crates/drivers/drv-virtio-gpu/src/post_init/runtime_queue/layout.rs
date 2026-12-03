//! DMA command-slot layout. One ctrl slot carries a command header, its
//! reply and a short payload inline; a cursor slot carries one command.

/// Bytes of one ctrl slot: header 0x000..0x100, reply 0x200..0x230,
/// inline payload 0x400..0x1000.
pub(in crate::post_init) const CTRL_SLOT_BYTES: usize = 0x1000;
/// Bytes of the header area at the start of a ctrl slot.
pub(in crate::post_init) const HEADER_BYTES: usize = 0x100;
/// Offset of the device-writable reply inside a ctrl slot.
pub(in crate::post_init) const RESP_OFF: usize = 0x200;
/// Largest reply a runtime command receives.
pub(in crate::post_init) const MAX_RESP_BYTES: usize = 0x30;
/// Offset of the inline payload inside a ctrl slot.
pub(in crate::post_init) const DATA_OFF: usize = 0x400;
/// Payload bytes carried inside a ctrl slot; longer payloads get their own run.
pub(in crate::post_init) const INLINE_PAYLOAD_BYTES: usize = CTRL_SLOT_BYTES - DATA_OFF;
/// Bytes of one cursor slot (a cursor command is 56 bytes, no reply).
pub(in crate::post_init) const CURSOR_SLOT_BYTES: usize = 0x100;
/// Response descriptor length for a command whose reply is a bare header.
pub(in crate::post_init) const NODATA_RESP_LEN: usize = 24;
