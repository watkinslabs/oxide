//! The guest's registry path, hosted (KI-1645): a machine service over a
//! fresh machine hive, an account service over the account hive a boot left
//! behind, and the kernel's own frames, token enclosure and link-reparse
//! reissue driving them as kernelbase drives `NtCreateKey`/`NtOpenKeyEx`.
extern crate alloc;

#[allow(dead_code)]
#[path = "../../../../crates/kernel/syscalls/src/nt_registry_frames.rs"]
mod frames;

#[allow(dead_code)]
#[path = "../../../../crates/kernel/syscalls/src/nt_registry_request.rs"]
mod request;

use frames::{decode_reply, frame_as, frame_create, frame_key, frame_open, frame_set, resolve_reparse, Reply};
use std::{io::{Read, Write}, num::NonZeroUsize, os::unix::net::{UnixListener, UnixStream}, path::PathBuf, sync::atomic::{AtomicU32, Ordering}};
use syscall::{registry_name::{Name, NameStr}, registry_path, registry_wire};
use windows_registry::{ntsec::Subject, serve_listener, Hive, Peers, Registry, RegistryStore, Role, ServerLimits};

static NEXT: AtomicU32 = AtomicU32::new(0);
const LIMITS: ServerLimits = ServerLimits { max_clients: NonZeroUsize::new(16).unwrap() };
const MAX: u32 = 0x0200_0000;
const OBJECT_NAME_NOT_FOUND: u64 = registry_wire::ERROR_MISSING_KEY as u64;

/// Machine and account services as the guest runs them; `account_db` is the
/// account hive to serve (copied), `machine_peer` whom the machine service
/// sees connecting (the account service's identity).
struct Guest { base: PathBuf, account: PathBuf }
impl Guest {
    fn start(account_db: Option<&str>, machine_peer: Subject) -> Self { Self::start_from(None, account_db, None, machine_peer) }
    /// Services over copies of captured databases: each opens (and so
    /// upgrades) its copy as the guest's services do at boot.
    fn start_from(machine_db: Option<&str>, account_db: Option<&str>, default_hive: Option<&str>, machine_peer: Subject) -> Self {
        let base = std::env::temp_dir().join(format!("oxide-guest-path-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
        if let Some(db) = machine_db { std::fs::copy(db, base.join("machine.db")).unwrap(); }
        if let Some(hive) = default_hive { std::fs::copy(hive, base.join("default-user.hive")).unwrap(); }
        let machine = base.join("machine.sock"); let account = base.join("account.sock");
        let store = RegistryStore::open_exclusive(&base.join("machine.db"), Hive::Machine).unwrap();
        let listener = UnixListener::bind(&machine).unwrap();
        std::thread::spawn(move || serve_listener(listener, store, LIMITS, Role::Machine { peers: Peers::As(machine_peer) }));
        if let Some(db) = account_db { std::fs::copy(db, base.join("account.db")).unwrap(); }
        let store = RegistryStore::open_account_exclusive(&base.join("account.db"), &base.join("default-user.hive")).unwrap();
        let listener = UnixListener::bind(&account).unwrap();
        let role = Role::Account { machine: machine.clone() };
        std::thread::spawn(move || serve_listener(listener, store, LIMITS, role));
        Self { base, account }
    }
}
impl Drop for Guest { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.base); } }

/// One process's kernel registry endpoint: frames enclosed with its token.
struct Kernel { stream: UnixStream, token: Vec<u8>, own: String, trace: Vec<String> }
#[derive(Clone)]
struct Target { root: u8, relative: Option<u64>, name: Name }

impl Kernel {
    fn new(guest: &Guest, token: Subject) -> Self {
        let own = token.user.to_string();
        Self { stream: UnixStream::connect(&guest.account).unwrap(), token: token.encode().unwrap(), own, trace: Vec::new() }
    }
    fn transact(&mut self, frame: &[u8]) -> Option<Reply> {
        let frame = frame_as(&self.token, frame);
        self.stream.write_all(&(frame.len() as u32).to_le_bytes()).unwrap(); self.stream.write_all(&frame).unwrap();
        let mut length = [0u8; 4]; self.stream.read_exact(&mut length).unwrap();
        let mut reply = vec![0u8; u32::from_le_bytes(length) as usize]; self.stream.read_exact(&mut reply).unwrap();
        decode_reply(&reply)
    }
    fn resolve(&mut self, first: Target, frame: impl Fn(&Target) -> Vec<u8>) -> Result<Reply, u64> {
        let own = self.own.clone();
        let this = core::cell::RefCell::new(self);
        let out = resolve_reparse(first, &own, |target| {
            let mut me = this.borrow_mut(); let reply = me.transact(&frame(target));
            me.trace.push(format!("{} {:?} -> {:?}", target.root, target.name, reply)); reply
        }, |_, root, name| Some(Target { root, relative: None, name }));
        out.map(|(reply, _)| reply)
    }
    /// `NtOpenKeyEx` of an absolute name (`\Registry\...`) or below `relative`.
    fn open(&mut self, relative: Option<u64>, name: impl AsRef<NameStr>) -> Result<u64, u64> { self.open_with(relative, name, 0) }
    fn open_with(&mut self, relative: Option<u64>, name: impl AsRef<NameStr>, options: u32) -> Result<u64, u64> { self.open_as(relative, name, options, ATTRIBUTES, MAX) }
    /// `NtOpenKeyEx(access, attributes{RootDirectory, name, flags}, options)`.
    fn open_as(&mut self, relative: Option<u64>, name: impl AsRef<NameStr>, ex_options: u32, flags: u32, access: u32) -> Result<u64, u64> {
        let name = name.as_ref();
        let record = attributes_record(relative.unwrap_or(0), flags);
        let attrs = request::key_attributes(&record)?;
        read_name(name, relative.is_some())?;
        let options = request::open_options(ex_options, attrs.attributes);
        let target = self.target(attrs.root, name)?;
        match self.resolve(target, |t| frame_open(t.root, t.relative, &t.name, access, options))? {
            Reply::Handle { handle, .. } => Ok(handle),
            other => Err(status(other)),
        }
    }
    /// `NtCreateKey` below `relative` with `options`.
    fn create(&mut self, relative: u64, name: impl AsRef<NameStr>, options: u32) -> Result<u64, u64> { self.create_as(relative, name, options, ATTRIBUTES | OBJ_OPENIF, MAX) }
    fn target(&self, root: u64, name: &NameStr) -> Result<Target, u64> {
        Ok(match request::key_start(root, name, &self.own)? {
            request::KeyStart::Hive { root, name } => Target { root, relative: None, name },
            request::KeyStart::Below { handle, name } => Target { root: registry_path::ROOT_MACHINE, relative: Some(handle), name },
        })
    }
    /// `NtCreateKey(access, attributes, index, class NULL, options)`.
    fn create_as(&mut self, relative: u64, name: impl AsRef<NameStr>, options: u32, flags: u32, access: u32) -> Result<u64, u64> {
        let name = name.as_ref();
        let record = attributes_record(relative, flags);
        let attrs = request::key_attributes(&record)?;
        read_name(name, true)?;
        let options = request::create_options(options, attrs.attributes);
        let target = self.target(attrs.root, name)?;
        match self.resolve(target, |t| frame_create(t.root, t.relative, &t.name, options, access, &[], NameStr::new("")))? {
            Reply::Created { handle, .. } => Ok(handle),
            other => Err(status(other)),
        }
    }
    /// `NtCreateKey` of an absolute name.
    fn create_absolute(&mut self, name: impl AsRef<NameStr>, options: u32) -> Result<u64, u64> {
        let (root, within) = registry_path::classify_absolute(name.as_ref(), &self.own.clone())?;
        match self.resolve(Target { root, relative: None, name: within }, |t| frame_create(t.root, t.relative, &t.name, options, MAX, &[], NameStr::new("")))? {
            Reply::Created { handle, .. } => Ok(handle),
            other => Err(status(other)),
        }
    }
    /// win32u `reg_create_key` with no root: the whole absolute name; on a
    /// missing intermediate, `\Registry\<hive>` then each element below
    /// it, link options only on the last.
    fn win32u_create(&mut self, name: &str, options: u32) -> Result<u64, u64> {
        match self.create_absolute(name, options) { Err(OBJECT_NAME_NOT_FOUND) => {} other => return other }
        let rest = name.strip_prefix(r"\Registry\").unwrap();
        let mut elements = rest.split('\\');
        let hive = elements.next().unwrap();
        let mut current = self.create_absolute(&format!(r"\Registry\{hive}"), options & !(registry_wire::REG_OPTION_CREATE_LINK | registry_wire::REG_OPTION_OPEN_LINK))?;
        let elements: Vec<&str> = elements.collect();
        for (index, element) in elements.iter().enumerate() {
            let options = if index + 1 < elements.len() { options & !(registry_wire::REG_OPTION_CREATE_LINK | registry_wire::REG_OPTION_OPEN_LINK) } else { options };
            let key = self.create(current, element, options)?;
            self.close(current); current = key;
        }
        Ok(current)
    }
    fn close(&mut self, key: u64) { let _ = self.transact(&frame_key(registry_wire::CLOSE, key)); }
    /// kernelbase `RegCreateKeyExW`: the whole name; on a missing
    /// intermediate the longest existing prefix opened element by element,
    /// then each remaining element created.
    fn reg_create(&mut self, root: u64, name: impl AsRef<NameStr>, options: u32) -> Result<u64, u64> {
        let name = name.as_ref();
        match self.create(root, name, options) { Err(OBJECT_NAME_NOT_FOUND) => {} other => return other }
        let elements: Vec<&NameStr> = name.split_separator().filter(|e| !e.is_empty()).collect();
        let mut current = root; let mut at = 0;
        while at < elements.len() {
            let options = if at + 1 < elements.len() { 0 } else { options & registry_wire::REG_OPTION_OPEN_LINK };
            match self.open_with(Some(current), elements[at], options) {
                Ok(key) => { if current != root { self.close(current); } current = key; at += 1; }
                Err(OBJECT_NAME_NOT_FOUND) => break,
                Err(status) => return Err(status),
            }
        }
        while at < elements.len() {
            let options = if at + 1 < elements.len() { options & !registry_wire::REG_OPTION_CREATE_LINK } else { options };
            let key = self.create(current, elements[at], options)?;
            if current != root { self.close(current); }
            current = key; at += 1;
        }
        Ok(current)
    }
}

/// A service failure code; anything else is a malformed reply. Path
/// classification statuses pass through as NTSTATUS values.
/// `OBJ_CASE_INSENSITIVE`, which ntdll adds to every key request, and the
/// `OBJ_OPENIF` it adds to a create.
const ATTRIBUTES: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;

fn attributes_record(root: u64, flags: u32) -> [u8; request::OBJECT_ATTRIBUTES_BYTES] {
    let mut bytes = [0u8; request::OBJECT_ATTRIBUTES_BYTES];
    bytes[0..4].copy_from_slice(&(request::OBJECT_ATTRIBUTES_BYTES as u32).to_le_bytes());
    bytes[8..16].copy_from_slice(&root.to_le_bytes()); bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
    bytes[24..28].copy_from_slice(&flags.to_le_bytes());
    bytes
}

/// The kernel reads the caller's UNICODE_STRING. kernelbase's per-element
/// key walk (relative names) builds it from a sub-span of the caller's
/// string with MaximumLength left as the stack held it: 0 here.
fn read_name(name: &NameStr, element_walk: bool) -> Result<usize, u64> {
    let length = (name.unit_count() * 2) as u16;
    let maximum = if element_walk { 0 } else { length };
    request::counted_name_bytes(length, maximum, 0x1000, 1 << 21).ok_or(0xc000_000d)
}

fn status(reply: Reply) -> u64 { match reply { Reply::Failure(code) => u64::from(code), _ => 0xc000_0001 } }

/// The guest's failing operations, in boot order: SetComputerNameEx's
/// keys, services' volatile ServiceCurrent then its database root, the
/// probe's reg.exe add, the class registrations mfplat and setupapi write.
fn guest_sequence(kernel: &mut Kernel) -> Vec<(String, Result<u64, u64>)> {
    let hklm = kernel.open(None, r"\Registry\Machine").expect("HKLM");
    let mut out = Vec::new();
    // win32u's registrations, in its own order: the hardware-profile and
    // control roots non-volatile first, then a source's volatile key.
    out.push(("win32u config".into(), kernel.win32u_create(r"\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current", 0)));
    out.push(("win32u enum".into(), kernel.win32u_create(r"\Registry\Machine\System\CurrentControlSet\Enum", 0)));
    out.push(("win32u control".into(), kernel.win32u_create(r"\Registry\Machine\System\CurrentControlSet\Control", 0)));
    out.push(("win32u video".into(), kernel.win32u_create(r"\Registry\Machine\System\CurrentControlSet\Control\Video\{00000000-0000-0000-0000-000000000000}\0000", registry_wire::REG_OPTION_VOLATILE)));
    // The installer's link keys (setupapi: REG_OPTION_OPEN_LINK |
    // REG_OPTION_CREATE_LINK, then SymbolicLinkValue REG_LINK, no NUL).
    let links = std::fs::read_to_string("/home/nd/oxide/lane-scratch/B3925/extract/wineinf-links.txt").unwrap_or_default();
    for line in links.lines() {
        let Some((name, target)) = line.split_once('|') else { continue };
        let target = target.trim_matches('"');
        let created = kernel.reg_create(hklm, name, registry_wire::REG_OPTION_OPEN_LINK | registry_wire::REG_OPTION_CREATE_LINK);
        if let Ok(key) = created {
            let data: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let set = kernel.transact(&frame_set(key, NameStr::new(registry_wire::SYMBOLIC_LINK_VALUE), registry_wire::REG_LINK, &data));
            if set != Some(Reply::Success) { out.push((format!("set link {name}"), Err(0xdead))); }
            kernel.close(key);
        }
        out.push((format!("link {name}"), created));
    }
    for (name, options) in [
        (r"System\CurrentControlSet\Services\Tcpip\Parameters", 0),
        (r"System\CurrentControlSet\Control\ComputerName\ComputerName", 0),
        (r"SYSTEM\CurrentControlSet\Control\ServiceCurrent", registry_wire::REG_OPTION_VOLATILE),
        (r"System\CurrentControlSet\Services", 0),
        (r"SYSTEM\CurrentControlSet\Control\B3925Probe", 0),
        (r"System\CurrentControlSet\Enum\ROOT\WINE\winebus", 0),
        (r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\ProtocolDefaults", 0),
        (r"Software\Classes\MediaFoundation\Transforms\{00000000-0000-0000-0000-000000000000}", 0),
    ] {
        out.push((name.to_string(), kernel.reg_create(hklm, name, options)));
    }
    out
}

#[test]
fn guest_registry_sequence_as_root_and_as_the_account() {
    let extracted = "/home/nd/oxide/lane-scratch/B3925/extract/registry.db";
    let account_db = std::path::Path::new(extracted).exists().then_some(extracted);
    let mut failures = Vec::new();
    // SAFETY: getuid/getgid read this process's credentials and cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    for (label, token) in [("uid0", Subject::from_unix(0, 0, &[])), ("account", Subject::from_unix(uid, gid, &[]))] {
        // The machine service sees the account service, which runs as root
        // for setup and as the account in a session.
        let peer = if label == "uid0" { Subject::from_unix(0, 0, &[]) } else { Subject::from_unix(uid, gid, &[]) };
        let guest = Guest::start(account_db, peer);
        let mut kernel = Kernel::new(&guest, token);
        for (name, result) in guest_sequence(&mut kernel) {
            eprintln!("{label} {name}: {result:x?}");
            if label == "uid0" && result.is_err() { failures.push(format!("{label} {name}: {result:x?}\n{}", kernel.trace.join("\n"))); }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Every parameter shape advapi/kernelbase pass to NtCreateKey and
/// NtOpenKeyEx, relative to an HKLM handle and crossing the
/// CurrentControlSet link: options (none, volatile, backup-restore,
/// open-link), WOW64 view bits, a NULL class.
#[test]
fn every_wrapper_parameter_shape_crosses_the_control_set_link() {
    let guest = Guest::start(None, Subject::from_unix(0, 0, &[]));
    let mut kernel = Kernel::new(&guest, Subject::from_unix(0, 0, &[]));
    let hklm = kernel.open(None, r"\Registry\Machine").unwrap();
    let path = r"System\CurrentControlSet\Control\ComputerName\ActiveComputerName";
    kernel.reg_create(hklm, r"System\CurrentControlSet\Control\ComputerName", 0).unwrap();
    let mut failures = Vec::new();
    for (index, options) in [0u32, 0x1, 0x4, 0x8].into_iter().enumerate() {
        for view in [0u32, 0x100, 0x200] {
            let name = format!("{path}{index}{view:x}");
            let made = kernel.create_as(hklm, &name, options, ATTRIBUTES | OBJ_OPENIF | if options & 0x8 != 0 { 0x100 } else { 0 }, MAX | view);
            if made.is_err() { failures.push(format!("create {options:#x} {view:#x}: {made:x?}\n{}", kernel.trace.join("\n"))); }
            let opened = kernel.open_as(Some(hklm), &name, options & 0x8, ATTRIBUTES, 0x2_0019 | view);
            if opened.is_err() { failures.push(format!("open {options:#x} {view:#x}: {opened:x?}")); }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Captured guest databases (format 4, written before names were WTF-8).
/// The captured `machine.db` is truncated (its records run past the file
/// end after 758 of 9154), so the machine service starts a fresh hive.
const EXTRACT: &str = "/home/nd/oxide/lane-scratch/B3925/extract";
fn captured(name: &str) -> Option<String> { let path = format!("{EXTRACT}/{name}"); std::path::Path::new(&path).exists().then_some(path) }

/// Revision 1, two sub-authorities, NT authority, first sub-authority 21:
/// the head of a legacy `S-1-5-21-<id>` SID.
const LEGACY_SID_HEAD: [u8; 12] = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];

/// Every captured database upgrades at open without losing a key, value,
/// descriptor or stamp (the upgraded file decodes to the same registry the
/// captured one does) and with no legacy account SID left.
#[test]
fn captured_databases_upgrade_losslessly() {
    let (mut checked, base) = (0, std::env::temp_dir().join(format!("oxide-guest-upgrade-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
    for (name, hive) in [("setup-user.db", Hive::Account), ("registry.db", Hive::Account), ("default-user.hive", Hive::Account)] {
        let Some(source) = captured(name) else { continue };
        let copy = base.join(name); std::fs::copy(&source, &copy).unwrap();
        drop(RegistryStore::open(&copy, hive).unwrap());
        let upgraded = std::fs::read(&copy).unwrap();
        assert_eq!(&upgraded[..8], b"OXREG\0\x06\0", "{name} rewritten in the current format");
        let (before, _) = Registry::load(std::path::Path::new(&source), hive).unwrap();
        let (after, rewrite) = Registry::load(&copy, hive).unwrap();
        assert!(!rewrite, "{name}");
        assert_eq!(before.encode().unwrap(), after.encode().unwrap(), "{name} kept every record");
        // The capture holds S-1-5-21-<id> owners and ACEs; none survives.
        let legacy = |bytes: &[u8]| bytes.windows(LEGACY_SID_HEAD.len()).filter(|window| *window == LEGACY_SID_HEAD).count();
        assert!(legacy(&std::fs::read(&source).unwrap()) > 0, "{name}: the capture predates the SID upgrade");
        assert_eq!(legacy(&upgraded), 0, "{name}: every legacy account SID upgraded");
        checked += 1;
    }
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("upgraded {checked} captured databases");
}

/// The guest's boot-order request sequence over services that opened the
/// captured (upgraded) databases, as the root setup process and as the
/// account, plus names holding unpaired surrogates through the kernel's
/// frames.
#[test]
fn guest_sequence_replays_over_upgraded_captured_databases() {
    if captured("registry.db").is_none() { eprintln!("no captured databases"); return; }
    // SAFETY: getuid/getgid read this process's credentials and cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut failures = Vec::new();
    for (label, token, account) in [("uid0", Subject::from_unix(0, 0, &[]), "setup-user.db"), ("account", Subject::from_unix(uid, gid, &[]), "registry.db")] {
        let guest = Guest::start_from(None, captured(account).as_deref(), captured("default-user.hive").as_deref(), token.clone());
        let mut kernel = Kernel::new(&guest, token);
        for (name, result) in guest_sequence(&mut kernel) {
            // An account may not create machine keys; only setup's run must pass.
            if label == "uid0" && result.is_err() { failures.push(format!("{label} {name}: {result:x?}\n{}", kernel.trace.join("\n"))); }
        }
        let hkcu = kernel.open(None, format!(r"\Registry\User\{}\Software", kernel.own)).expect("HKCU software");
        let mut lone: Vec<u16> = "Lone".encode_utf16().collect(); lone.push(0xd800);
        let key = kernel.create(hkcu, Name::from_utf16(&lone), 0).expect("surrogate key");
        let value = Name::from_utf16(&[0xdc00]);
        assert_eq!(kernel.transact(&frame_set(key, &value, 4, &[1, 0, 0, 0])), Some(Reply::Success));
        let Some(Reply::Values(values)) = kernel.transact(&frame_key(registry_wire::ENUM_VALUES, key)) else { panic!("enumerate") };
        assert_eq!(values, vec![(value, 4, vec![1, 0, 0, 0])]);
        let Some(Reply::Keys(keys)) = kernel.transact(&frame_key(registry_wire::ENUM_KEYS, hkcu)) else { panic!("enumerate keys") };
        assert!(keys.iter().any(|name| name.to_utf16() == lone), "{label}: the key keeps its unpaired surrogate");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// A parentless start's registry traffic on one connection (F1680 boot 1):
/// the exec door reads the registry layer of the environment, then the
/// installer's ntdll opens the session-manager key and creates its own
/// user hive root (`RtlOpenCurrentUser`) on the same stream.
#[test]
fn exec_environment_read_leaves_the_connection_usable() {
    let guest = Guest::start(None, Subject::from_unix(0, 0, &[]));
    let mut kernel = Kernel::new(&guest, Subject::from_unix(0, 0, &[]));
    for (root, key) in [(registry_path::ROOT_MACHINE, r"System\CurrentControlSet\Control\Session Manager\Environment"),
        (registry_path::ROOT_CURRENT_USER, "Environment"), (registry_path::ROOT_CURRENT_USER, "Volatile Environment"),
        (registry_path::ROOT_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList"),
        (registry_path::ROOT_MACHINE, r"Software\Microsoft\Windows\CurrentVersion"),
        (registry_path::ROOT_MACHINE, r"System\CurrentControlSet\Control\ComputerName\ActiveComputerName")] {
        let reply = kernel.resolve(Target { root, relative: None, name: Name::from(NameStr::new(key)) }, |t| frame_open(t.root, t.relative, &t.name, 1, 0));
        eprintln!("env {key}: {reply:x?}");
        if let Ok(Reply::Handle { handle, .. }) = reply {
            eprintln!("  values: {:?}", kernel.transact(&frame_key(registry_wire::ENUM_VALUES, handle)).is_some());
            kernel.close(handle);
        }
    }
    let own = kernel.own.clone();
    let session = kernel.open_as(None, r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager", 0, ATTRIBUTES, 1);
    let user = kernel.create_absolute(format!(r"\Registry\User\{own}"), 0);
    eprintln!("session manager: {session:x?} user root: {user:x?}\n{}", kernel.trace.join("\n"));
    assert_eq!(session, Err(OBJECT_NAME_NOT_FOUND), "the installer's first open is answered by the service");
    assert!(user.is_ok(), "RtlOpenCurrentUser's create is answered by the service");
}

/// `RegSaveKey` of a key below HKCU then `RegLoadKey` of that hive at
/// HKLM\Test, as an administrator account with backup and restore enabled
/// (the machine service sees the account's own credentials).
#[test]
fn saved_account_key_loads_under_the_machine_root() {
    use windows_registry::ntsec::subject::{ADMINISTRATORS_GID, SE_BACKUP_PRIVILEGE, SE_PRIVILEGE_ENABLED, SE_RESTORE_PRIVILEGE};
    let admin = || Subject::from_unix(1000, 1000, &[ADMINISTRATORS_GID]);
    let guest = Guest::start(None, admin());
    let mut token = admin();
    for (luid, attributes) in token.privileges.iter_mut() { if [SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE].contains(luid) { *attributes |= SE_PRIVILEGE_ENABLED; } }
    let mut kernel = Kernel::new(&guest, token);
    let mut key = 0;
    for name in ["Software", r"Software\Wine", r"Software\Wine\Test"] {
        key = kernel.resolve(Target { root: registry_path::ROOT_CURRENT_USER, relative: None, name: Name::from(name) },
            |t| frame_create(t.root, t.relative, &t.name, 0, MAX, &[], NameStr::new(""))).map(|reply| match reply { Reply::Created { handle, .. } => handle, other => panic!("create {name}: {other:?}") }).unwrap();
    }
    let saved = match kernel.transact(&frame_key(registry_wire::SAVE_HIVE, key)) { Some(Reply::Bytes(bytes)) => bytes, other => panic!("save: {other:?}\n{}", kernel.trace.join("\n")) };
    let loaded = kernel.transact(&frames::frame_load_hive(registry_path::ROOT_MACHINE, None, NameStr::new("Test"), &saved));
    assert_eq!(loaded, Some(Reply::Success), "load at HKLM\\Test");
    let unloaded = kernel.transact(&frames::frame_unload(registry_path::ROOT_MACHINE, None, NameStr::new("Test")));
    assert_eq!(unloaded, Some(Reply::Success), "unload of HKLM\\Test");
    // kernelbase names the target below its HKLM handle.
    let hklm = kernel.open(None, r"\Registry\Machine").expect("HKLM");
    let loaded = kernel.transact(&frames::frame_load_hive(registry_path::ROOT_MACHINE, Some(hklm), NameStr::new("Test"), &saved));
    assert_eq!(loaded, Some(Reply::Success), "load below the HKLM handle");
    let unloaded = kernel.transact(&frames::frame_unload(registry_path::ROOT_MACHINE, None, NameStr::new("Test")));
    assert_eq!(unloaded, Some(Reply::Success), "unload of HKLM\\Test");
}
