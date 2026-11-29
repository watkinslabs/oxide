use core::sync::atomic::Ordering;

/// `i_writecount` accessors. The counter
/// is one word with two signs: `>0` writers, `<0` execs. Both directions refuse
/// the other, which is what makes `ETXTBSY` mutual — a running binary cannot be
/// opened for write, and a file open for write cannot be executed.
impl super::Inode {
    /// Linux `get_write_access` — `atomic_inc_unless_negative`. # C: O(1)
    pub fn get_write_access(&self) -> crate::KResult<()> {
        let mut cur = self.i_writecount.load(core::sync::atomic::Ordering::Acquire);
        loop {
            if cur < 0 { return Err(crate::VfsError::Etxtbsy); }
            match self.i_writecount.compare_exchange_weak(
                cur, cur + 1,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(seen) => cur = seen,
            }
        }
    }

    /// Linux `deny_write_access` — `atomic_dec_unless_positive`. # C: O(1)
    pub fn deny_write_access(&self) -> crate::KResult<()> {
        let mut cur = self.i_writecount.load(core::sync::atomic::Ordering::Acquire);
        loop {
            if cur > 0 { return Err(crate::VfsError::Etxtbsy); }
            match self.i_writecount.compare_exchange_weak(
                cur, cur - 1,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(seen) => cur = seen,
            }
        }
    }

    /// Linux `put_write_access` — unconditional decrement. # C: O(1)
    pub fn put_write_access(&self) {
        self.i_writecount.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }

    /// Linux `allow_write_access` — unconditional increment. # C: O(1)
    pub fn allow_write_access(&self) {
        self.i_writecount.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }

    /// Current `i_writecount`, for tests and `/proc` style reporting. # C: O(1)
    pub fn writecount(&self) -> i32 {
        self.i_writecount.load(core::sync::atomic::Ordering::Acquire)
    }
}

/// `i_readcount` accessors: how many open file descriptions hold this inode
/// open for reading ONLY. The reference is taken for the whole life of such a
/// description and released by `File::drop`, exactly like the writer reference,
/// so the count answers "who has it open right now", never "who read it".
impl super::Inode {
    /// One more read-only open of this inode (Linux `i_readcount_inc`).
    /// # C: O(1)
    pub fn i_readcount_inc(&self) {
        self.i_readcount.fetch_add(1, Ordering::AcqRel);
    }

    /// One fewer read-only open (Linux `i_readcount_dec`). The count may never
    /// go negative: a release with no matching acquire would let an exclusive
    /// lease be granted over a reader that still has the file open. # C: O(1)
    pub fn i_readcount_dec(&self) {
        let prev = self.i_readcount.fetch_sub(1, Ordering::AcqRel);
        hal::kassert!(prev > 0, "i_readcount released more times than acquired");
    }

    /// Live count of read-only opens, for the lease admission test and for
    /// `/proc`-style reporting. # C: O(1)
    pub fn readcount(&self) -> i32 {
        self.i_readcount.load(Ordering::Acquire)
    }
}
