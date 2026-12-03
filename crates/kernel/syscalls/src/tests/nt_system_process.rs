use super::SHUTDOWN_GRACE_NS;

/// The reference object server's default idle timeout before shutdown.
#[test]
fn shutdown_grace_is_three_seconds() { assert_eq!(SHUTDOWN_GRACE_NS, 3_000_000_000); }
