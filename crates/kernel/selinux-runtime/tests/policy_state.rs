//! Readers of the boot state share the security server's publication boundary.
use selinux::{BootConfig, Enforcing, StagedPolicy};
use selinux_runtime::{active, install, policy_seq, with};

#[test]
fn state_readers_observe_the_published_policy() {
    assert!(!active());
    assert_eq!(policy_seq(), 0);
    assert!(install(BootConfig { enabled: true, enforcing: Some(Enforcing::Permissive) }));
    assert!(!active());
    assert_eq!(policy_seq(), 0);

    let path = "/home/nd/oxide/images/build/lite-x86_64-root/etc/selinux/targeted/policy/policy.34";
    let Ok(image) = std::fs::read(path) else { return };
    let staged = StagedPolicy::parse(&image).unwrap();
    // A reader beginning while a writer owns the server sees the committed
    // policy after publication. The temporarily empty slot is not "inactive".
    let (ready, start) = std::sync::mpsc::channel();
    let (enter, entering) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let reader = threads.spawn(move || {
            start.recv().unwrap();
            enter.send(()).unwrap();
            (active(), policy_seq())
        });
        with(|server| {
            ready.send(()).unwrap();
            entering.recv().unwrap();
            server.install_policy(staged).unwrap();
        }).unwrap();
        assert_eq!(reader.join().unwrap(), (true, 1));
    });

    assert_eq!(with(|server| server.state().consults_policy()), Some(active()));
    assert_eq!(with(|server| server.state().seqno), Some(policy_seq()));
    assert!(!install(BootConfig::default()));
}
