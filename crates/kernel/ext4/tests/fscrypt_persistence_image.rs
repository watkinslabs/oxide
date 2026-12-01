//! Independently formatted fscrypt media through the common ioctl owner.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use block::BlockDevice;
use core::sync::atomic::{AtomicU32, Ordering};
use fscrypt::ioctl::arg::{AddKey, KeySpec};
use fscrypt::ioctl::request::Request;
use vfs::fs::FileSystem;
use vfs::{CreateCtx, Dentry, File, OpenFlags, SuperBlock};

const IMAGE_BYTES: u64 = 16 * 1024 * 1024;
const RAW_KEY: [u8; 64] = [0x5a; 64];
const PLAIN: &[u8] = b"oxide-fscrypt-external-media-round-trip-7f4b";
static IMAGE_SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn formatted_disk() -> Arc<dyn BlockDevice> {
    let path = std::env::temp_dir().join(format!(
        "oxide-fscrypt-media-{}-{}.img", std::process::id(),
        IMAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed)));
    let file = std::fs::File::create_new(&path).expect("create owned fscrypt fixture");
    file.set_len(IMAGE_BYTES).expect("size fscrypt fixture");
    let output = std::process::Command::new("mke2fs").args([
        "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256", "-m", "0",
        "-O", "none,has_journal,extent,filetype,extra_isize,encrypt",
        "-E", "lazy_itable_init=0,lazy_journal_init=0",
    ]).arg(&path).output().expect("mke2fs required for fscrypt media qualification");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let image = std::fs::read(&path).expect("read formatted fscrypt fixture");
    std::fs::remove_file(&path).expect("remove owned fscrypt fixture");
    common::project_quota::disk_from(image)
}

fn mount(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    let fs = ext4::rootfs::Ext4Mount::open(disk).expect("open fscrypt ext4 image");
    let filesystem: Arc<dyn FileSystem> = fs.clone();
    let root = filesystem.root();
    let sb = common::realize_sb(filesystem, root, 0xE471_C001, String::from("ext4-fscrypt"));
    (fs, sb)
}

fn file(inode: &vfs::InodeRef) -> vfs::FileRef {
    File::new(inode.clone(), Dentry::new_root(inode.clone()), OpenFlags::O_RDWR)
}

fn caller() -> fscrypt_vfs::ioctl::Caller {
    fscrypt_vfs::ioctl::Caller { cap_sys_admin: true, cap_fowner: true,
        fsuid: 0, owner_or_capable: true }
}

fn execute(file: &vfs::FileRef, request: Request) -> fscrypt_vfs::ioctl::Reply {
    fscrypt_vfs::ioctl::execute(file, caller(), request,
        &fs::keyring::FSCRYPT_PROVISIONING_KEYS, &fs::keyring::FSCRYPT_CLAIM_QUOTA).unwrap()
}

fn add_key(file: &vfs::FileRef, id: [u8; fscrypt::uapi::KEY_IDENTIFIER_SIZE]) {
    let reply = execute(file, Request::AddKey { key: AddKey {
        spec: KeySpec::Identifier([0; fscrypt::uapi::KEY_IDENTIFIER_SIZE]), flags: 0,
        key_id: 0, raw_size: RAW_KEY.len() as u32,
    }, raw: RAW_KEY.to_vec() });
    assert_eq!(fscrypt::ioctl::arg::key_spec(&reply.payload,
        fscrypt::uapi::ADD_KEY_SPECIFIER).unwrap(), KeySpec::Identifier(id));
}

fn remove_key(file: &vfs::FileRef, id: [u8; fscrypt::uapi::KEY_IDENTIFIER_SIZE]) -> u32 {
    let reply = execute(file, Request::RemoveKey {
        spec: KeySpec::Identifier(id), all_users: false,
    });
    fscrypt::ioctl::arg::u32_at(&reply.payload,
        fscrypt::uapi::REMOVE_KEY_REMOVAL_STATUS).unwrap()
}

fn key_status(file: &vfs::FileRef, id: [u8; fscrypt::uapi::KEY_IDENTIFIER_SIZE]) -> u32 {
    let reply = execute(file, Request::GetKeyStatus { spec: KeySpec::Identifier(id) });
    fscrypt::ioctl::arg::u32_at(&reply.payload, fscrypt::uapi::KEY_STATUS_STATUS).unwrap()
}

fn policy(id: [u8; fscrypt::uapi::KEY_IDENTIFIER_SIZE]) -> fscrypt::Policy {
    fscrypt::Policy { version: fscrypt::uapi::POLICY_V2,
        contents_mode: fscrypt::uapi::MODE_AES_256_XTS,
        filenames_mode: fscrypt::uapi::MODE_AES_256_CTS,
        flags: fscrypt::uapi::FLAGS_PAD_4, log2_data_unit_size: 0,
        key: fscrypt::KeyId::Identifier(id) }
}

#[test]
fn removal_reports_busy_prunes_only_key_dentries_and_allows_readd() {
    common::boot_hosted_pmm();
    let disk = formatted_disk();
    let id = fscrypt::MasterKey::new(&RAW_KEY).unwrap().identifier();
    let (fs, sb) = mount(disk);
    let root = fs.root().expect("root inode");
    let root_file = file(&root);
    add_key(&root_file, id);
    let vault = root.mkdir("remove-vault", 0o700, &CreateCtx::root()).expect("mkdir vault");
    let vault_file = file(&vault);
    execute(&vault_file, Request::SetPolicy(fscrypt::ioctl::encode_policy(&policy(id))));
    vfs::file::fput_close_sync(vault_file);
    let note = vault.create_child("busy-note", 0o600, &CreateCtx::root())
        .expect("create encrypted file");
    assert_eq!(note.write(0, PLAIN).expect("write encrypted file"), PLAIN.len());

    let root_dentry = sb.s_root().expect("mounted root dentry");
    let vault_dentry = vfs::d_add(&root_dentry, "remove-vault", vfs::InodeHold::acquire(&vault));
    let note_dentry = vfs::d_add(&vault_dentry, "busy-note", vfs::InodeHold::acquire(&note));
    let busy = vfs::dget(&note_dentry);
    let first = remove_key(&root_file, id);
    assert_ne!(first & fscrypt::uapi::KEY_REMOVAL_STATUS_FLAG_FILES_BUSY, 0);
    assert_eq!(key_status(&root_file, id), fscrypt::uapi::KEY_STATUS_INCOMPLETELY_REMOVED);
    let mut plain = alloc::vec![0; PLAIN.len()];
    assert_eq!(note.read(0, &mut plain).expect("busy inode remains usable"), PLAIN.len());
    assert_eq!(plain, PLAIN);

    vfs::dput(busy);
    drop(note);
    drop(vault);
    drop(note_dentry);
    drop(vault_dentry);
    let retry = remove_key(&root_file, id);
    assert_eq!(retry & fscrypt::uapi::KEY_REMOVAL_STATUS_FLAG_FILES_BUSY, 0);
    assert_eq!(key_status(&root_file, id), fscrypt::uapi::KEY_STATUS_ABSENT);
    assert!(root_dentry.cached_child("remove-vault").is_none());

    add_key(&root_file, id);
    let reopened_vault = root.lookup("remove-vault").expect("lookup after key re-add");
    let reopened_note = reopened_vault.lookup("busy-note").expect("decrypt name after key re-add");
    let mut reopened = alloc::vec![0; PLAIN.len()];
    assert_eq!(reopened_note.read(0, &mut reopened).expect("decrypt after key re-add"), PLAIN.len());
    assert_eq!(reopened, PLAIN);
}

#[test]
fn ioctl_namespace_data_and_symlink_survive_remount_on_external_media() {
    common::boot_hosted_pmm();
    let disk = formatted_disk();
    let master = fscrypt::MasterKey::new(&RAW_KEY).unwrap();
    let id = master.identifier();
    let expected_policy = fscrypt::ioctl::encode_policy(&policy(id));
    let (salt, nonce) = {
        let (fs, sb) = mount(disk.clone());
        let root = fs.root().expect("root inode");
        let root_file = file(&root);
        add_key(&root_file, id);
        let vault = root.mkdir("vault", 0o700, &CreateCtx::root()).expect("mkdir vault");
        execute(&file(&vault), Request::SetPolicy(expected_policy.clone()));
        let got = execute(&file(&vault), Request::GetPolicyEx { capacity: 64 });
        assert_eq!(&got.payload[fscrypt::uapi::POLICY_EX_POLICY..], expected_policy.as_slice());
        let salt = execute(&root_file, Request::GetPwsalt).payload;
        let note = vault.create_child("note", 0o600, &CreateCtx::root()).expect("create encrypted file");
        assert_eq!(note.write(0, PLAIN).expect("write encrypted file"), PLAIN.len());
        file(&note).vfs_fsync(false).expect("persist encrypted file");
        vault.symlink_child("jump", b"note", &CreateCtx::root()).expect("encrypted symlink");
        let nonce = execute(&file(&note), Request::GetNonce).payload;
        sb.sync_filesystem().expect("sync encrypted filesystem");
        (salt, nonce)
    };

    let (fs, sb) = mount(disk.clone());
    let root = fs.root().expect("remounted root inode");
    let root_file = file(&root);
    add_key(&root_file, id);
    assert_eq!(execute(&root_file, Request::GetPwsalt).payload, salt);
    let vault = root.lookup("vault").expect("lookup encrypted directory");
    let got = execute(&file(&vault), Request::GetPolicyEx { capacity: 64 });
    assert_eq!(&got.payload[fscrypt::uapi::POLICY_EX_POLICY..], expected_policy.as_slice());
    let note = vault.lookup("note").expect("decrypt persisted filename");
    let mut plain = alloc::vec![0; PLAIN.len()];
    assert_eq!(note.read(0, &mut plain).expect("decrypt persisted contents"), PLAIN.len());
    assert_eq!(plain, PLAIN);
    assert_eq!(execute(&file(&note), Request::GetNonce).payload, nonce);
    assert_eq!(vault.lookup("jump").expect("lookup encrypted symlink").readlink().unwrap(),
               b"note".to_vec());
    let status = execute(&root_file, Request::GetKeyStatus {
        spec: KeySpec::Identifier(id),
    }).payload;
    assert_eq!(fscrypt::ioctl::arg::u32_at(&status, fscrypt::uapi::KEY_STATUS_STATUS).unwrap(),
               fscrypt::uapi::KEY_STATUS_PRESENT);
    assert_eq!(fscrypt::ioctl::arg::u32_at(&status, fscrypt::uapi::KEY_STATUS_USER_COUNT).unwrap(), 1);
    sb.sync_filesystem().expect("final fscrypt sync");
    let snapshot = common::project_quota::snapshot(&disk);
    assert!(!snapshot.windows(PLAIN.len()).any(|bytes| bytes == PLAIN),
            "plaintext must not appear on physical media");
    common::project_quota::check_image(&snapshot, "fscrypt-persistence");
}
