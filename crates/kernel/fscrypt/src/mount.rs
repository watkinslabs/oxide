//! Mount-wide fscrypt policy shared by every filesystem.
//!
//! Linux keeps `test_dummy_encryption` parsing and the per-boot dummy key in
//! fscrypt.  Filesystems only decide whether their on-disk format advertises
//! encryption and whether a remount may adopt the parsed policy.  Keeping the
//! parser and key here prevents each filesystem from inventing a second key,
//! policy spelling, or conflict rule.

use syscall::errno::Errno;
use sync::{FscryptDummy, Spinlock};

use crate::policy::{KeyId, Policy};
use crate::uapi::{MODE_AES_256_CTS, MODE_AES_256_XTS, POLICY_V1, POLICY_V2};
use crate::MasterKey;

const DUMMY_KEY_SIZE: usize = 64;
pub const DUMMY_V1_DESCRIPTOR: [u8; 8] = [0x42; 8];

static DUMMY_SECRET: Spinlock<Option<[u8; DUMMY_KEY_SIZE]>, FscryptDummy> =
    Spinlock::new(None);

/// The policy generation selected by the mount option.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum PolicyVersion { V1, V2 }

/// The real policy applied to every new inode under a dummy-encrypted mount.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct DummyPolicy { policy: Policy }

impl DummyPolicy {
    /// Build the exact Linux dummy policy for `version`. # C: O(1)
    pub fn for_version(version: PolicyVersion) -> Self {
        let (raw_version, key) = match version {
            PolicyVersion::V1 => (POLICY_V1, KeyId::Descriptor(DUMMY_V1_DESCRIPTOR)),
            PolicyVersion::V2 => (POLICY_V2, KeyId::Identifier(dummy_master_key().identifier())),
        };
        Self { policy: Policy {
            version: raw_version,
            contents_mode: MODE_AES_256_XTS,
            filenames_mode: MODE_AES_256_CTS,
            flags: 0,
            log2_data_unit_size: 0,
            key,
        } }
    }

    /// Policy stored in inherited inode contexts. # C: O(1)
    pub fn policy(&self) -> Policy { self.policy }

    /// User-visible generation name. # C: O(1)
    pub fn version(&self) -> PolicyVersion {
        if self.policy.version == POLICY_V1 { PolicyVersion::V1 } else { PolicyVersion::V2 }
    }
}

/// Return the one per-boot dummy key.  The secret is generated once and is
/// never persisted, so files created through this testing option deliberately
/// become unreadable after reboot, matching Linux. # C: O(1)
pub fn dummy_master_key() -> MasterKey {
    let raw = {
        let mut secret = DUMMY_SECRET.lock();
        if secret.is_none() {
            let mut bytes = [0u8; DUMMY_KEY_SIZE];
            crng::fill(&mut bytes);
            *secret = Some(bytes);
        }
        secret.expect("dummy secret initialized")
    };
    MasterKey::new(&raw).expect("64-byte fscrypt dummy key is valid")
}

/// Parse `test_dummy_encryption[=v1|=v2]` over a prior occurrence.
/// A bare or empty value selects v2; repeated identical policies are accepted
/// and conflicting generations are refused. # C: O(len)
pub fn parse_dummy(existing: Option<DummyPolicy>, arg: Option<&str>)
    -> Result<DummyPolicy, Errno>
{
    let want = match arg.unwrap_or("v2") {
        "" | "v2" => DummyPolicy::for_version(PolicyVersion::V2),
        "v1" => DummyPolicy::for_version(PolicyVersion::V1),
        _ => return Err(Errno::Einval),
    };
    match existing {
        Some(had) if had != want => Err(Errno::Einval),
        _ => Ok(want),
    }
}

/// Render a parsed policy in an explicit, stable spelling. # C: O(1)
pub fn show_dummy(policy: &DummyPolicy) -> &'static str {
    match policy.version() {
        PolicyVersion::V1 => ",test_dummy_encryption=v1",
        PolicyVersion::V2 => ",test_dummy_encryption=v2",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammar_and_conflicts_match_linux() {
        let v2 = parse_dummy(None, None).unwrap();
        assert_eq!(v2.version(), PolicyVersion::V2);
        assert_eq!(parse_dummy(None, Some("")).unwrap(), v2);
        assert_eq!(parse_dummy(Some(v2), Some("v2")), Ok(v2));
        let v1 = parse_dummy(None, Some("v1")).unwrap();
        assert_eq!(v1.version(), PolicyVersion::V1);
        assert_eq!(parse_dummy(Some(v1), Some("v2")), Err(Errno::Einval));
        assert_eq!(parse_dummy(None, Some("V2")), Err(Errno::Einval));
    }

    #[test]
    fn v2_policy_names_the_single_dummy_key() {
        let policy = DummyPolicy::for_version(PolicyVersion::V2).policy();
        assert_eq!(policy.key, KeyId::Identifier(dummy_master_key().identifier()));
    }
}
