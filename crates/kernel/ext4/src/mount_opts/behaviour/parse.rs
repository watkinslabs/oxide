// Token names of the behavioural (non-quota) mount options, and the table that
// turns one written token into a change to `Ext4Behaviour`.
//
// Splitting the table off `behaviour.rs` keeps the option CONTRACT (what each
// name is called, what shape of value it takes) in one file and the state it
// produces in another.

use vfs::{KResult, VfsError};

use super::{DataErrorPolicy, DataMode, DaxMode, ErrorsPolicy, Ext4Behaviour, DEFAULT_COMMIT_SECS, DEFAULT_LI_WAIT_MULT,
            MAX_COMMIT_SECS, MAX_JOURNAL_IOPRIO};

pub const OPT_ERRORS: &str = "errors";
pub const OPT_DATA: &str = "data";
pub const OPT_DATA_ERR: &str = "data_err";
pub const OPT_ABORT: &str = "abort";
pub const OPT_COMMIT: &str = "commit";
pub const OPT_JOURNAL_IOPRIO: &str = "journal_ioprio";
pub const OPT_MAX_DIR_SIZE_KB: &str = "max_dir_size_kb";
pub const OPT_BARRIER: &str = "barrier";
pub const OPT_NOBARRIER: &str = "nobarrier";
pub const OPT_DISCARD: &str = "discard";
pub const OPT_NODISCARD: &str = "nodiscard";
pub const OPT_DELALLOC: &str = "delalloc";
pub const OPT_NODELALLOC: &str = "nodelalloc";
pub const OPT_BLOCK_VALIDITY: &str = "block_validity";
pub const OPT_NOBLOCK_VALIDITY: &str = "noblock_validity";
pub const OPT_NOUID32: &str = "nouid32";
pub const OPT_DEBUG: &str = "debug";
pub const OPT_NOLOAD: &str = "noload";
pub const OPT_NORECOVERY: &str = "norecovery";
pub const OPT_WARN_ON_ERROR: &str = "warn_on_error";
pub const OPT_NOWARN_ON_ERROR: &str = "nowarn_on_error";
pub const OPT_STRIPE: &str = "stripe";
pub const OPT_RESUID: &str = "resuid";
pub const OPT_RESGID: &str = "resgid";
pub const OPT_DAX: &str = "dax";
pub const OPT_INIT_ITABLE: &str = "init_itable";
pub const OPT_NOINIT_ITABLE: &str = "noinit_itable";
pub const OPT_MB_OPTIMIZE_SCAN: &str = "mb_optimize_scan";
pub const OPT_JOURNAL_CHECKSUM: &str = "journal_checksum";
pub const OPT_NOJOURNAL_CHECKSUM: &str = "nojournal_checksum";
pub const OPT_JOURNAL_ASYNC_COMMIT: &str = "journal_async_commit";
pub const OPT_ACL: &str = "acl";
pub const OPT_USER_XATTR: &str = "user_xattr";
pub const OPT_AUTO_DA_ALLOC: &str = "auto_da_alloc";
pub const OPT_NOAUTO_DA_ALLOC: &str = "noauto_da_alloc";
pub const OPT_INODE_READAHEAD_BLKS: &str = "inode_readahead_blks";
pub const OPT_DEBUG_WANT_EXTRA_ISIZE: &str = "debug_want_extra_isize";
pub const OPT_DIOREAD_NOLOCK: &str = "dioread_nolock";
pub const OPT_DIOREAD_LOCK: &str = "dioread_lock";
pub const OPT_NODIOREAD_NOLOCK: &str = "nodioread_nolock";
pub const OPT_NO_PREFETCH_BLOCK_BITMAPS: &str = "no_prefetch_block_bitmaps";
pub const OPT_NOMBCACHE: &str = "nombcache";
pub const OPT_NO_MBCACHE: &str = "no_mbcache";

/// `mb_optimize_scan=` takes exactly these two values.
const MB_OPTIMIZE_OFF: u32 = 0;
const MB_OPTIMIZE_ON: u32 = 1;

impl Ext4Behaviour {
    /// Consume one behavioural option. `Ok(false)` = not one of these keys.
    ///
    /// A value that is not one of the values the option takes is refused. It
    /// used to be swallowed, which made `-o errors=remount-rw` — a typo with
    /// no such value — mount silently with the default policy.
    /// # C: O(len(val))
    pub fn parse_one(&mut self, key: &str, val: Option<&str>) -> KResult<bool> {
        match key {
            OPT_ERRORS => self.errors = ErrorsPolicy::from_name(value(val)?).ok_or(VfsError::Einval)?,
            OPT_DATA => self.data = DataMode::from_name(value(val)?).ok_or(VfsError::Einval)?,
            OPT_DATA_ERR => self.data_error = match value(val)? {
                "abort" => DataErrorPolicy::Abort,
                "ignore" => DataErrorPolicy::Ignore,
                _ => return Err(VfsError::Einval),
            },
            OPT_ABORT => { flag(val)?; self.force_abort = true; }
            OPT_COMMIT => {
                let n = number(value(val)?)?;
                // Zero does not mean "never commit"; it means "the default".
                if n == 0 { self.commit_secs = DEFAULT_COMMIT_SECS; }
                else if n > MAX_COMMIT_SECS { return Err(VfsError::Einval); }
                else { self.commit_secs = n; }
            }
            OPT_JOURNAL_IOPRIO => {
                let n = number(value(val)?)?;
                if n > MAX_JOURNAL_IOPRIO { return Err(VfsError::Einval); }
                self.journal_ioprio = n;
            }
            OPT_MAX_DIR_SIZE_KB => self.max_dir_size_kb = number(value(val)?)?,
            // `barrier` carries a value in its other spelling, where a zero
            // turns it OFF — the same answer `nobarrier` gives.
            OPT_BARRIER => self.barrier = match val {
                None => true,
                Some(v) => number(v)? != 0,
            },
            OPT_NOBARRIER => { flag(val)?; self.barrier = false; }
            OPT_DISCARD => { flag(val)?; self.discard = true; }
            OPT_NODISCARD => { flag(val)?; self.discard = false; }
            OPT_DELALLOC => { flag(val)?; self.delalloc = true; }
            OPT_NODELALLOC => { flag(val)?; self.delalloc = false; }
            "grpid" | "bsdgroups" => { flag(val)?; self.grpid = true; }
            "nogrpid" | "sysvgroups" => { flag(val)?; self.grpid = false; }
            "bsddf" => { flag(val)?; self.minix_df = false; }
            "minixdf" => { flag(val)?; self.minix_df = true; }
            OPT_NOUID32 => { flag(val)?; self.no_uid32 = true; }
            OPT_DEBUG => { flag(val)?; self.debug = true; }
            OPT_BLOCK_VALIDITY => { flag(val)?; self.block_validity = true; }
            OPT_NOBLOCK_VALIDITY => { flag(val)?; self.block_validity = false; }
            // Two spellings of one answer: do not replay the journal.
            OPT_NOLOAD | OPT_NORECOVERY => { flag(val)?; self.noload = true; }
            OPT_WARN_ON_ERROR => { flag(val)?; self.warn_on_error = true; }
            OPT_NOWARN_ON_ERROR => { flag(val)?; self.warn_on_error = false; }
            OPT_JOURNAL_CHECKSUM => { flag(val)?; self.journal_checksum = Some(true); }
            OPT_NOJOURNAL_CHECKSUM => { flag(val)?; self.journal_checksum = Some(false); }
            OPT_JOURNAL_ASYNC_COMMIT => {
                flag(val)?;
                self.journal_async_commit = true;
                self.journal_checksum = Some(true);
            }
            OPT_ACL => { flag(val)?; self.posix_acl = true; }
            OPT_USER_XATTR => { flag(val)?; self.user_xattr = true; }
            OPT_AUTO_DA_ALLOC => self.auto_da_alloc = match val {
                None => true,
                Some(v) => number(v)? != 0,
            },
            OPT_NOAUTO_DA_ALLOC => { flag(val)?; self.auto_da_alloc = false; }
            OPT_INODE_READAHEAD_BLKS => {
                let n = number(value(val)?)?;
                // Linux accepts zero or a power of two below 2^31.
                if n != 0 && (n >= (1u32 << 31) || !n.is_power_of_two()) {
                    return Err(VfsError::Einval);
                }
                self.inode_readahead_blks = n;
            }
            OPT_DEBUG_WANT_EXTRA_ISIZE => {
                let n = number(value(val)?)?;
                // Linux requires room for a field of at least four bytes and
                // keeps the inode tail naturally two-byte aligned. The inode
                // size supplies the upper bound during mount admission.
                if n < 4 || n & 1 != 0 { return Err(VfsError::Einval); }
                self.want_extra_isize = n;
            }
            OPT_DIOREAD_NOLOCK => { flag(val)?; self.dio_read_nolock = true; }
            OPT_DIOREAD_LOCK | OPT_NODIOREAD_NOLOCK => {
                flag(val)?; self.dio_read_nolock = false;
            }
            OPT_NO_PREFETCH_BLOCK_BITMAPS => { flag(val)?; self.prefetch_block_bitmaps = false; }
            OPT_NOMBCACHE | OPT_NO_MBCACHE => { flag(val)?; self.mbcache = false; }
            OPT_STRIPE => self.stripe = number(value(val)?)?,
            OPT_RESUID => self.resuid = number(value(val)?)?,
            OPT_RESGID => self.resgid = number(value(val)?)?,
            // Lazy inode-table initialisation. The bare word selects the
            // default wait multiplier; the valued spelling names its own.
            OPT_INIT_ITABLE => self.li_wait_mult = Some(match val {
                None => DEFAULT_LI_WAIT_MULT,
                Some(v) => number(v)?,
            }),
            OPT_NOINIT_ITABLE => { flag(val)?; self.li_wait_mult = None; }
            OPT_MB_OPTIMIZE_SCAN => self.mb_optimize_scan = Some(match number(value(val)?)? {
                MB_OPTIMIZE_OFF => false,
                MB_OPTIMIZE_ON => true,
                _ => return Err(VfsError::Einval),
            }),
            // The parser records policy; the mount owner validates the device
            // capability after it has opened the superblock. This is Linux's
            // separation between `s_mount_opt` and `fs_dax_get_by_bdev`.
            OPT_DAX => self.dax = match val {
                None => DaxMode::Always,
                Some(v) => DaxMode::from_name(v).ok_or(VfsError::Einval)?,
            },
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// The value of a key that requires one. # C: O(1)
fn value(val: Option<&str>) -> KResult<&str> { val.ok_or(VfsError::Einval) }

/// Refuse a value on a key that takes none. # C: O(1)
fn flag(val: Option<&str>) -> KResult<()> {
    if val.is_some() { return Err(VfsError::Einval); }
    Ok(())
}

/// A plain unsigned decimal value, with nothing else in it. # C: O(len)
fn number(val: &str) -> KResult<u32> {
    if val.is_empty() { return Err(VfsError::Einval); }
    val.parse::<u32>().map_err(|_| VfsError::Einval)
}
