//! Boot-state readers observe the policy the one writer publishes.
use selinux::{BootConfig, Engine, Enforcing, StagedPolicy};
use selinux_runtime::{active, install, policy_seq, with, PolicyWriter};

#[test]
fn state_readers_observe_the_published_policy() {
    assert!(!active());
    assert_eq!(policy_seq(), 0);
    assert!(install(BootConfig { enabled: true, enforcing: Some(Enforcing::Permissive) }));
    assert!(!active());
    assert_eq!(policy_seq(), 0);

    let path = "/home/nd/oxide/images/build/lite-x86_64-root/etc/selinux/targeted/policy/policy.34";
    let Ok(image) = std::fs::read(path) else { return };
    let mut writer = PolicyWriter::claim().expect("the one writer");
    assert!(PolicyWriter::claim().is_none(), "a second writer is refused");
    writer.load(StagedPolicy::parse(&image).unwrap()).unwrap();

    assert!(active());
    assert_eq!(policy_seq(), 1);
    assert_eq!(with(|s| s.state().consults_policy()), Some(active()));
    assert_eq!(with(|s| s.tables().map(|t| t.seqno)), Some(Some(policy_seq())));
    assert!(!install(BootConfig::default()));
}
