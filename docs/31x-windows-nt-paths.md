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
account directory name is the account name the launcher publishes
(`WINEUSERNAME`, i.e. `GetUserNameW`).

| NT path | Unix path | Owner, mode | Created by, when |
|---|---|---|---|
| `C:\users` | `/windows/c/users` | root, 0755 | image staging |
| `C:\users\Public` | `/windows/c/users/Public` | root, 1777 | image staging |
| `C:\ProgramData` | `/windows/c/ProgramData` | root, 1777 | image staging |
| `C:\users\<account>` | `/windows/c/users/<account>` | account uid:gid, 0700 | `windows-profile <uid>` as root, before the account's user manager starts |
| `C:\users\<account>\...` (Desktop, Documents, AppData, ...) | below the profile | account | the account's prefix setup (`31ab§3`) |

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
