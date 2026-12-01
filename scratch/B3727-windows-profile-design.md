# B3727 Windows user profile + prefix setup

| Status | Branch | Item |
|---|---|---|
| IMPLEMENTED, boot-unverified | B3727-open-dialog-path-buffer | KI-1138, KI-1145 (setup run), KI-1144 (drive-rooted loader dirs) |

## 1 Model (Windows shape)

| Scope | Windows owner | Oxide owner | When |
|---|---|---|---|
| `C:\users` root 0755, `C:\users\Public` + `C:\ProgramData` root 1777 | OS setup | image staging (`xtask` `windows_notepad/profile.rs`) | image build |
| `C:\users\<account>` uid 0700 | User Profile Service, first logon | `windows-profile <uid>` via `oxide-windows-profile@<uid>.service`, required+ordered before `user@<uid>.service` (shape of `user-runtime-dir@`) | before any account process |
| profile folders, HKCU/HKLM values, Volatile Environment | wineboot `--init` + `wine.inf` install (shell32 DllRegisterServer creates shell folders) | shipped `wineboot.exe --init`, run by the launcher in the account's runtime before the app | once per session (lock+record beside registry socket); `wine.inf` install gated by wineboot's own `.update-timestamp` |

Spec: `31x§1` (layout/ownership), `31ab§3` (bootstrap), `31ac` (empty first-run database).

## 2 Reference facts used (read, Wine 11.16)

- Unix loader runs `wineboot --init` for every parentless process with `WINEBOOTSTRAPMODE=1`, waits (5 min bound) on the session event or process, then re-reads registry environment.
- `WINEDATADIR`/`WINEHOMEDIR`/`WINECONFIGDIR` are unix dirs converted by drive-root search (dev/ino, deepest ancestor, drives a..z) before any `\??\unix` fallback: with `Z:`→`/` no unix namespace is needed.
- `SHELL_RegisterShellFolders`: `.Default` (resolves to the current user's dir), user, common (`Public`, `ProgramData`), extra (HKCU `Environment` TEMP/TMP = LocalAppData\Temp), attributes, known folders; stops at first failure, so common areas must be creatable by the account.
- setupapi: `WineFakeDlls` errors ignored; copy errors default to `FILEOP_SKIP`; `UpdateInis` always succeeds; so an account-authority install skips system-drive file writes and still runs AddReg + RegisterDlls.

## 3 Open (rows filed)

- Machine-scope `wine.inf` file payload (inf/, system32\etc, nls, sorting, winmetadata, color) is skipped under account authority; machine hive is per-account (HKLM in each user db). Windows has one machine hive written by OS setup.
- `Public` subtrees are creator-owned (sticky) vs Windows inherited interactive-modify ACL.
- `oxide-wine` package must install `wine.inf` to `/usr/local/share/oxide/windows-<profile>/wine.inf` (`../packages`).
