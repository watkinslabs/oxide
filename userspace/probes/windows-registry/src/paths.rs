//! System registry service locations (`31ac§3`), from the one system layout
//! definition (`winlayout`).

/// Machine configuration directory: the machine hive, the Default user hive
/// and the installer's record (`31x§2`).
pub const MACHINE_CONFIG_DIR: &str = winlayout::MACHINE_CONFIG_DIR;
pub const MACHINE_DATABASE: &str = winlayout::MACHINE_DATABASE;
pub const DEFAULT_USER_HIVE: &str = winlayout::DEFAULT_USER_HIVE;
/// System service endpoint every account connects to.
pub const MACHINE_SOCKET: &str = winlayout::MACHINE_SOCKET;
