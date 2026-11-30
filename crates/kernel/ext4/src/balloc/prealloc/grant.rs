//! Normalized buddy reservations carry the actual disk grant separately.
#[derive(Clone, Copy)]
pub(crate) enum PreallocOwner { Inode(u32), Group(usize) }

#[derive(Clone, Copy)]
pub(crate) struct PreallocRequest {
    pub(crate) owner: PreallocOwner,
    pub(crate) logical: u32,
    pub(crate) offset: u32,
    pub(crate) requested: u32,
}
