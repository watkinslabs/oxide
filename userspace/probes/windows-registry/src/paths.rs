//! System registry service locations (`31ac§3`).

/// Machine configuration directory: the machine hive, the Default user hive
/// and the installer's record (`31x§2`).
pub const MACHINE_CONFIG_DIR: &str = "/var/lib/oxide/windows";
pub const MACHINE_DATABASE: &str = "/var/lib/oxide/windows/machine.db";
pub const DEFAULT_USER_HIVE: &str = "/var/lib/oxide/windows/default-user.hive";
/// System service endpoint every account connects to.
pub const MACHINE_SOCKET: &str = "/run/oxide/windows/registry.sock";
