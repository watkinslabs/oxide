# Windows NT path translation

Status: FROZEN  
Frozen: 2026-08-31

The native NT file adapter translates absolute DOS paths into the Windows
namespace exposed by the kernel VFS.  The translation is deterministic and
does not search Linux host paths or load host DLLs.

`C:\\Games\\Example\\data.pak` becomes
`/windows/c/Games/Example/data.pak`.  The `\\??\\` and `\\DosDevices\\`
prefixes are accepted, backslashes become separators, and drive letters are
stored lower-case while the remainder of the name is preserved. Repeated
separators and `.`/`..` components are collapsed lexically; `..` clamps at
the drive root, and embedded NULs are rejected before VFS lookup.

Drive-relative names such as `C:foo` are rejected until the Windows runtime
owns per-drive current directories.  This prevents an incomplete path layer
from silently selecting the wrong file.

Each successful NT file open also claims its requested read, write, and delete
access against its three `FILE_SHARE_*` bits. A conflicting open returns
`STATUS_SHARING_VIOLATION`; the claim belongs to the NT file object and is
released when the final duplicated handle reference closes. Linux file
descriptors and their sharing behavior are unchanged.

`NtCreateFile` accepts all six NT create dispositions. `FILE_CREATE` rejects
an existing name with `STATUS_OBJECT_NAME_COLLISION`; `FILE_OPEN` and
`FILE_OVERWRITE` require an existing name; `FILE_OPEN_IF` and
`FILE_OVERWRITE_IF` create a missing name; overwrite and supersede forms
truncate an existing regular file before returning its handle.

`FILE_DELETE_ON_CLOSE` requires `DELETE` access and is retained by the NT file
object. Duplicated handles therefore share one final-close deletion; ordinary
Linux file descriptors never acquire this behavior.
`FileDispositionInformation` can arm or cancel the same pending deletion on a
handle with `DELETE` access.

`NtLockFile` and `NtUnlockFile` map the native absolute byte ranges onto the
canonical inode record-lock engine. Shared and exclusive locks, immediate
failure, blocking acquisition, conflict status, explicit unlock, and
open-description lifetime all remain owned by that engine; Linux POSIX lock
behavior is not changed.

The hosted syscall suite tests this translation directly; file I/O tests use
the same helper through the native NT adapter.

## 1 Profile tree

Drive C: is one system-wide tree; profiles follow the Windows layout and
ownership. Wine's names apply: `C:\users` is the profiles directory and the
account directory name is the account name the start publishes (`31e§5`)
(`WINEUSERNAME`, i.e. `GetUserNameW`).

| NT path | Unix path | Owner, mode | Created by, when |
|---|---|---|---|
| `C:\users` | `/windows/c/users` | root, 0755 | image staging |
| `C:\users\Public` | `/windows/c/users/Public` | root, 1777 | image staging |
| `C:\ProgramData` | `/windows/c/ProgramData` | root, 1777 | image staging |
| `C:\users\<account>` | `/windows/c/users/<account>` | account uid:gid, 0700 | `windows-profile <uid>` as root, before the account's user manager starts |
| `C:\users\<account>\...` (Desktop, Documents, AppData, ...) | below the profile | account | shell folder resolution with create, run by the account (`31ab§3`) |

- The privileged step mirrors the per-user runtime directory: template unit
  `oxide-windows-profile@<uid>.service` (oneshot, root) is required by and
  ordered before `user@<uid>.service` through a drop-in. No account process
  exists before its profile directory does.
- The creator opens `C:\users` without following links, requires it root-owned
  and unwritable by group/others, creates the entry with `mkdirat`, then
  `fchown`/`fchmod`s that descriptor; a failed hand-over removes the entry.
- An existing entry is accepted only as a directory owned by the account. A
  link, non-directory or foreign-owned entry is an error; nothing existing is
  re-owned or re-moded.
- Names must be one Windows file name (no `<>:"/\|?*`, controls, trailing dot
  or space, reserved device stem) and not a system entry (`Public`,
  `Default`, `Default User`, `All Users`, case-insensitive).
- `C:\users` is never writable by accounts and no profile is placed on another
  drive.
- `Public` and `ProgramData` are shared creation areas: any account creates
  entries and owns what it creates (sticky). Windows grants interactive users
  inherited modify rights on `Public` subtrees; Oxide's creator-owned subtrees
  are a recorded divergence.
- Hosted tests: creation mode/owner, idempotence, refusal of link,
  non-directory, foreign owner and insecure root, name validation; staging
  tables and unit ordering text.

## 2 Machine tree

Windows writes `C:\windows` and the machine hive at OS setup; its folders'
and the per-machine install folders' descriptors grant Administrators modify (full control inherited by every
folder below) while shipped files keep installer-only descriptors, so a
standard account only reads the tree and an administrator adds to it. Oxide
has one system drive shared by every account, so the same split applies
(`31ab§3`, `31ac§3`); the administrators group is `wheel` (gid 10, `31ad`).

| NT path | Unix path | Owner, mode | Created by, when |
|---|---|---|---|
| `C:\windows` | `/windows/c/windows` | root:wheel, 03775 | image staging; machine setup grants |
| `C:\windows\system32` | `/windows/c/windows/system32` | root:wheel, 03775, real directory | image staging, with a root-owned copy of every runtime module; machine setup refreshes and grants |
| `C:\windows\inf`, `Fonts`, `globalization\sorting`, `system32\drivers\etc`, `system32\spool\...`, `system32\winmetadata`, NLS tables, module placeholders | below `C:\windows` | root | machine setup (`wine.inf` install) |
| `C:\` (the folder itself; `users`, `ProgramData` keep their own owners) | `/windows/c` | root:wheel, 03775 | image staging; machine setup grants it alone: an administrative install's target folder sits there |
| `C:\Program Files`, `C:\Program Files (x86)` and every folder below | `/windows/c/Program Files`, `/windows/c/Program Files (x86)` | root:wheel, 03775 | machine setup (`wine.inf` install), then grants as `C:\windows`: an elevated installer adds its product folder |
| common shell folders | `/windows/c/...` | root | machine setup |
| machine configuration directory: install record `.update-timestamp`, machine hive | `/var/lib/oxide/windows` | root, 0755; record 0644 | machine setup |

- Machine setup: `oxide-windows-setup.service`, `Type=notify`, root, every boot,
  ordered before `systemd-user-sessions.service` and required by the
  `user@.service` drop-in. It runs the shipped `wineboot.exe --init` against
  the machine hive with the machine configuration directory as
  `WINECONFIGDIR`. The installer's own record decides the install: it runs
  when `.update-timestamp` differs from the `wine.inf` mtime (leading decimal,
  `disable` never reinstalls, absent always installs); volatile machine
  state (hardware, computer name, known DLLs, services start, pending
  renames, run keys) is rewritten every boot. The record is the only install
  decision; the `wine.inf` mtime therefore identifies the runtime build
  (ledger).
  `windows-setup` serves the setup account's (root's) HKCU at
  `/run/oxide/windows/setup/registry.sock` over `setup-user.db` in the
  configuration directory, execs the installer (`31ab§3`) with no
  desktop bridge when no display exists, and after a zero exit exports the
  Default user hive (`31ac§3`) and the Default profile template, then reports
  ready and keeps serving that HKCU: the machine services the install started
  (service control manager, Plug and Play, driver hosts) run as the setup
  account for the machine's lifetime, as Windows keeps the system account's
  hive loaded. A failed install leaves the previous hive and template and
  fails the unit. A stop commits the setup account's HKCU before exit.
- Image build (revision 2026-12-07): an image carrying the Windows layout
  ships set up, as a distribution image ships its first-boot configuration
  applied. After the kernel and ISO exist, `xtask` boots a scratch copy of
  the image headless to a capture target (machine setup, then a service that
  stops setup and the machine registry service, archives `C:` and the
  machine configuration directory onto a host share, lists every other path
  the boot changed, and powers off), recreates the archive's entries
  (owners, modes, links) in the image, and requires its record current.
  The set-up image is kept beside its finalized rootfs cache entry and
  reused for every build of that entry; the capture units never reach the
  shipped image. First boot of such an image runs only the per-boot work.
- Default profile template `C:\users\Default` (root, dirs 0755, files 0644):
  the setup account's profile as the install left it (shell folders created
  by shell32's registration), replaced whole after each completed install. A
  link (a shell folder pointed into the setup account's Unix home) becomes an
  empty folder; `AppData\Local\Temp` contents are left out.
- `windows-profile <uid>` copies every template entry the account's profile
  lacks into it, owned by the account, as the Windows profile service copies
  the Default profile at first logon: a new profile receives the whole tree,
  a later logon restores only missing entries, and nothing existing is
  replaced, followed or re-owned (every step is relative to a descriptor
  opened without following links). The profile top stays 0700.
- Application packages seed missing user settings through the same profile
  copy operation after Default. Their root-owned template lives under
  `/usr/local/share/oxide/windows-app-profile` so publishing a fresh Default
  leaves it intact. DOOM Retro's desktop entry keeps Program Files as
  its working directory for the IWAD. GNU `env -S` expands the session's
  `USER` in the `-config` and `-savedir` arguments. The game uses `oxide.cfg`
  and a `freedoom2` save directory under
  `C:/users/<account>/AppData/Local/doomretro/`. Only the template
  receives the initial frame counter setting. Later image updates leave
  the account's copy alone.
- Launches publish the runtime module directory (`31p§3`) as `WINEDLLDIR0`:
  the installer copies each module named in `wine.inf` from it, and without a
  source it truncates and deletes the staged `system32` copy.
- `system32` is a machine directory, not a link to the runtime module
  directory. The installer rewrites any existing file carrying the
  builtin-module signature, so an install through a link would truncate the
  shared runtime modules. A `system32` file carrying that signature loads the
  runtime module of the same name (`31p§3`); the installer never writes
  the runtime directory. A view of such a file maps and claims the runtime
  module, so the `system32` file is writable once its section closes and an
  install rewrites loaded modules without a sharing violation.
- Administrators grant: after every completed install, machine setup gives
  each directory of `C:\windows` group `wheel` and mode bits 03020 (group
  write, setgid so new entries keep the group, sticky so an administrator
  removes or replaces only entries it owns); files and links are untouched.
  An administrator account moves or creates files there as on Windows; a
  standard account cannot (`windows-runtime::machine_tree`).
- No account process writes the install record: an account session reads it
  but cannot open it for writing, which the installer treats as already
  installed (`31ab§3`).
- The account's `HKLM\...\ProfileList\<SID>` (`ProfileImagePath`, `Flags`)
  is machine state written by `windows-profile <uid>` (root) with the profile
  directory, as the Windows profile service records it at first logon; the
  account's own setup never writes it.
- Hosted tests: staged machine tree owners/modes, unit ordering text, the
  install-record decision for root and account authority, the record
  reading (`xtask` `windows_setup_image::record`), capture units and script
  order, archive-to-image recreation (GNU and POSIX archives, long names,
  links), a substituted image view's claim on the file it maps, a stop's
  registry commit, placeholder
  resolution to the catalog module, the setup launch, the profile list record,
  template publication (links, scratch, modes, replacement) and template copy
  (ownership, idempotence, no link following).
