use vfs::{Ext4TuneParams, Inode, KResult, VfsError};

use super::data::ext4_state_of;

pub(crate) fn get(inode: &Inode) -> KResult<Ext4TuneParams> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.get_tune().map_err(|_| VfsError::Eio)
}

pub(crate) fn prepare(cap_sys_admin: bool) -> KResult<()> {
    if cap_sys_admin { Ok(()) } else { Err(VfsError::Eperm) }
}

pub(crate) fn validate(inode: &Inode, params: Ext4TuneParams) -> KResult<Ext4TuneParams> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.validate_tune(params)
}

pub(crate) fn set(inode: &Inode, params: Ext4TuneParams) -> KResult<()> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.set_tune(&params).map_err(|_| VfsError::Eio)
}
