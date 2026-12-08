//! Module manifest: model records; change-notification delivery; registry database; key security (root descriptors, hive owner, creator); element-by-element lookup and link reparse; access-checked operations; database persistence and hive transfer; store session; wire framing; service listener; service stop commit; account routing to the machine hive; Default user hive export; logon environment; system service locations; socket activation; client/advapi adapters.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
pub use syscall::registry_wire;
pub use syscall::registry_name::{Name, NameStr};

mod model;
mod registry;
mod security;
mod checked;
mod walk;
mod persist;
mod store;
mod wire;
mod service;
pub mod shutdown;
mod notifier;
mod limits;
mod route;
mod default_user;
pub mod logon;
pub mod activation;
pub mod paths;
mod client;
mod advapi;
pub use model::*;
pub use client::Client;
pub use advapi::Advapi;
pub use wire::serve_connection;
pub use service::{serve_listener, serve_client, peer_subject, Peers, Role, ServerLimits};
pub use notifier::{Notifier, Sink};
pub use security::{machine_root, account_root};
pub use ntsec;
pub use route::MACHINE_TAG;
pub use default_user::{export_default_user, generalize_profile, EXCLUDED as DEFAULT_USER_EXCLUDED};
pub use limits::{REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME};
use registry::*;
use walk::Walk;
use security::Creator;
use limits::*;
#[cfg(test)]
mod tests;
