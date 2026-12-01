//! The dummy policy's spellings, its conflict rule, and where encryption
//! happens.

use syscall::errno::Errno;

use crate::opts::crypt::{self, DummyPolicy, PolicyVersion};
use crate::opts::{parse, show, Options};

fn p(s: &str) -> Result<Options, Errno> { parse(&Options::defaults(), s) }

#[test]
fn a_bare_request_asks_for_the_current_generation() {
    let got = crypt::parse_dummy(None, None).unwrap();
    assert_eq!(got.version(), PolicyVersion::V2);
}

#[test]
fn both_generations_can_be_named() {
    assert_eq!(crypt::parse_dummy(None, Some("v1")).unwrap().version(), PolicyVersion::V1);
    assert_eq!(crypt::parse_dummy(None, Some("v2")).unwrap().version(), PolicyVersion::V2);
}

#[test]
fn a_generation_that_does_not_exist_is_refused() {
    for arg in ["v0", "v3", "1", "V1"] {
        assert_eq!(crypt::parse_dummy(None, Some(arg)), Err(Errno::Einval), "{arg}");
    }
}

#[test]
fn the_policy_names_the_modes_the_dummy_key_is_used_with() {
    let got = crypt::parse_dummy(None, Some("v1")).unwrap().policy();
    assert_eq!(got.contents_mode, fscrypt::uapi::MODE_AES_256_XTS);
    assert_eq!(got.filenames_mode, fscrypt::uapi::MODE_AES_256_CTS);
}

#[test]
fn asking_twice_for_the_same_policy_is_not_a_conflict() {
    let first = crypt::parse_dummy(None, Some("v2")).unwrap();
    assert_eq!(crypt::parse_dummy(Some(first), Some("v2")), Ok(first));
    assert_eq!(crypt::parse_dummy(Some(first), None), Ok(first));
}

#[test]
fn asking_for_two_different_policies_is_refused() {
    // Only one of them can be what the files get, and picking either silently
    // would encrypt a volume under a policy half the line did not ask for.
    let v1 = crypt::parse_dummy(None, Some("v1")).unwrap();
    assert_eq!(crypt::parse_dummy(Some(v1), Some("v2")), Err(Errno::Einval));
}

#[test]
fn the_shared_engine_admits_the_dummy_policy() {
    assert_eq!(p("test_dummy_encryption").unwrap().dummy_policy.unwrap().version(), PolicyVersion::V2);
    assert_eq!(p("test_dummy_encryption=v1").unwrap().dummy_policy.unwrap().version(), PolicyVersion::V1);
}

#[test]
fn asking_where_encryption_happens_is_never_an_error() {
    // Unlike the policy, this moves only WHERE the same ciphertext is
    // produced, so a build that cannot do it in the block layer does it in the
    // filesystem and the caller still gets what it asked for.
    let o = p("inlinecrypt").unwrap();
    assert!(o.inlinecrypt);
    assert_eq!(p("inlinecrypt=yes"), Err(Errno::Einval));
}

#[test]
fn a_policy_round_trips_through_the_line_it_is_rendered_as() {
    for v in [PolicyVersion::V1, PolicyVersion::V2] {
        let mut o = Options::defaults();
        o.dummy_policy = Some(DummyPolicy::for_version(v));
        let line = show(&o, 0);
        assert!(line.contains("test_dummy_encryption="), "{line}");
        // The rendering names the generation explicitly, so a remount cannot
        // land on a different one because the default moved.
        let spelling = match v { PolicyVersion::V1 => "=v1", PolicyVersion::V2 => "=v2" };
        assert!(line.contains(spelling), "{line}");
    }
}
