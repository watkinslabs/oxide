use alloc::sync::Arc;

/// Keep one allocation for all names of a shared console node. Each factory
/// call supplies the reference for that publication. # C: O(1)
pub(super) fn shared_node(inode: vfs::InodeHold) -> drv::NodeFactory {
    let node = Arc::clone(&inode);
    Arc::new(move || vfs::InodeHold::acquire(&node))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_vcs_aliases_own_one_reference_per_publication() {
        let template = vfs::InodeBuilder::new(
            crate::ids::VCS_INO,
            vfs::mk_mode(vfs::FileType::CharDev, 0o600),
            vfs::default_inode_ops(),
            vfs::default_file_ops(),
        ).build();
        let vcs = shared_node(vfs::InodeHold::adopt(Arc::clone(&template)));
        let vcs0 = Arc::clone(&vcs);
        assert_eq!(template.i_count(), 0);

        let first = vcs();
        let second = vcs0();
        assert!(Arc::ptr_eq(first.inode(), &template));
        assert!(Arc::ptr_eq(second.inode(), &template));
        assert_eq!(template.i_count(), 2);

        drop(first);
        assert_eq!(template.i_count(), 1);
        let republished = vcs();
        assert!(Arc::ptr_eq(republished.inode(), &template));
        assert_eq!(template.i_count(), 2);

        drop(second);
        drop(republished);
        assert_eq!(template.i_count(), 0);
    }
}
