# Windows Linux-personality launcher

FROZEN 2026-08-31. Dep:`01`,`02`,`29a`,`31a`,`31h`,`31p`,`31x`,`31y`,`52`,`53`. Provides: the runtime-owned launcher that submits a 64-bit PE image and DLL catalog.

## 1 Contract

- The launcher is an ELF userspace program and remains in the Linux personality while it reads the Windows image and DLL directory.
- It validates every supplied DLL as PE32+ and owns all buffers until the tagged handoff returns.
- Import binding has one owner, the process loader. When the admitted DLL directory holds the runtime module `ntdll.dll`, the launcher stages only it, the API-set schema module (`31p`§4) and the explicitly admitted components and binds no import: the runtime loader applies the image's manifest activation context (side-by-side redirection, e.g. Common-Controls 6.0), the application directory and the system search order in the process.
- Only a catalog without the runtime module, mapped by the kernel graph loader (`31p§1`), is walked from the root's imports and validated before handoff; an unresolved import names the launched image's Windows base name as importer.
- The schema module `apisetschema.dll` is staged first whenever the admitted directory holds it, under either binder; contract imports in the kernel-bound walk resolve through its namespace for their importer.
- The launcher supplies a Windows-format image path separately from the Linux filesystem path used to read the image.
- The launcher submits `ExecuteWithCatalog` through the shared NT ABI records; it never invokes a Linux syscall number to emulate a Windows call.
- A Linux host returns its native unsupported-syscall error for the Oxide-only selector; the launcher does not translate that into success.
- The kernel remains responsible for copying, revalidating, dependency discovery, mapping, and transactional personality transition.
- The launcher emits phase/operation/outcome diagnostics for preflight and the tagged handoff; `unavailable` is terminal when the Oxide selector returns `ENOSYS`, and only `committed` permits exit success.
- The Notepad smoke wrapper starts the canonical `registryd` owner before the
  PE handoff and supplies its socket/database locations through the launcher
  environment; registry state is not copied into the kernel.
- A Steam game launch uses one `oxide-steam-launch-v1` record containing the
  app id, image, Windows command line, compatibility-data root, and every
  owned Proton component path.
  The launcher rejects duplicate, unknown, missing, relative, or stale
  record-owned inputs before reading the PE image; it then uses the same
  `ProtonLaunchConfig` and NT handoff as other Windows launches, adding the
  record's app id as both `SteamAppId` and `SteamGameId` in that launch's
  environment block.
- `compat_data` is a canonical directory containing the canonical `pfx`
  prefix; the handoff rejects a prefix outside that root and exports the
  canonical data root as `STEAM_COMPAT_DATA_PATH`.

## 2 Tests

- a real installed 64-bit Wine Notepad image and DLL directory produce a complete owned request;
- request records preserve 64-bit pointer/length layout and stable buffer addresses;
- malformed or non-PE DLLs fail before a handoff can be attempted;
- a root importing a manifest-selected v6-only ordinal, or an application-local DLL, is staged with the runtime and schema modules alone and not refused;
- a kernel-bound catalog reports the launched image, not a fixed name, as the failing importer;
- Linux-host execution reports unsupported tagged-kernel entry honestly;
- the launcher compiles through the ordinary GNU userspace workspace.
- a complete Steam launch record parses into one owned configuration;
  duplicate, unknown, and missing fields fail closed; invalid paths fail
  before image/catalog reads; `--steam-launch` reaches the existing tagged
  handoff and reports Linux-host unavailability honestly.
- a valid compatibility root canonicalizes into one handoff, while a prefix
  outside that root fails before PE/catalog reads.
- `unix_to_nt_name` maps the data directory, home and prefix to their drive
  names; an unreachable directory withdraws its variable; a first-run
  database holds no setup value; a setup launch names `wineboot.exe --init`
  with the parentless launch's session inputs and `WINEBOOTSTRAPMODE=1`; one
  setup per session, concurrent launchers wait then skip; exit, timeout and
  spawn failure are reported distinctly.

## 3 Session bootstrap

- Loader directories enter the dynamic layer as NT names: `WINEDATADIR`
  (runtime data directory, parent of `nls/`, holding `wine.inf`),
  `WINEHOMEDIR` (`HOME`), `WINECONFIGDIR` (the machine configuration
  directory, the launch's configuration argument), `WINEDLLDIR0` (runtime
  module directory, `31p§3`); `WINEDLLDIR1` is removed, ending the list. The name is
  `\??\X:\rest` through the deepest ancestor whose device/inode equals a drive
  root `/windows/<x>` (`31x`), drives tried `a`..`z`; with `Z:` linked to `/`
  every absolute directory maps. No drive: the variable is removed.
- A parentless `--launch` runs the shipped `wineboot.exe --init` before its own
  handoff: the launcher re-executes itself with `--boot`, the setup image,
  Windows path `C:\windows\system32\wineboot.exe`, command line
  `"C:\windows\system32\wineboot.exe" --init`, the same session inputs and
  `WINEBOOTSTRAPMODE=1`, and waits up to 5 minutes. `--boot` itself runs no
  setup. A `--boot` with no `DISPLAY` runs without the desktop bridge
  (machine setup, `31x§2`); a `--launch` always binds it.
- Once per object-server generation: before setup the launcher creates
  `\KernelObjects\__wineboot_event` (notification event, `OBJ_OPENIF`). Created:
  it runs setup. Name exists: setup of this generation ran or is running, and
  the launcher waits on the event up to 5 minutes. Create failure: no setup.
  The launcher closes its handle before the handoff. Setup opens the event
  `OBJ_OPENIF|OBJ_INHERIT` and the service manager inherits it, so the name
  lives until that generation's service manager exits (`31fl§6` shutdown) and
  the next parentless launch runs setup again. The kernel admits exactly a
  named event create, a non-alertable single wait and a close from a launcher
  still in Linux personality; every other object service is NT-only.
  `\KernelObjects` is a seeded namespace directory.
- The application's environment is built after setup returns, so its registry
  layer reads what setup wrote: machine environment, `Volatile Environment`
  (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `HOMEDRIVE`, `HOMEPATH`,
  `USERNAME`), computer name, processor values, profile list.
- The `wine.inf` install is machine scope (`31x§2`): `WINECONFIGDIR` is the
  machine configuration directory `/var/lib/oxide/windows` for every launch,
  and only machine setup (root) can rewrite its `.update-timestamp`. An
  account's session setup fails the record's read-write open, which the
  installer treats as installed: the install never runs with account
  authority and the launcher holds no install decision of its own.
- Session setup still runs once per generation for per-account volatile state
  (`Volatile Environment`, `HKCU\Environment`). The launcher never writes
  registry values or profile folders itself.
- User scope: profile folders (Desktop, Documents, AppData, ...) are created
  under the account's 0700 profile by shell folder resolution with the create
  flag, run by the account, resolving `HKCU` `User Shell Folders`, then the
  machine value, then the `%USERPROFILE%` default. A lookup without the
  create flag (the desktop folder at shell start) finds the folder because
  the profile was created from the Default profile template (`31x§2`). `HKCU` defaults come from
  the Default user hive, copied when the account hive is first created, as
  the Windows profile service copies the Default profile.
- Installer directory ids of the shell-folder class resolve through the same
  lookup with create. A failed create (account authority over `C:\` for
  `Program Files`) yields the installer's `system32\unknown` substitute;
  that is an authority consequence closed by machine scope, not a resolver
  defect.
- A setup that fails to start or exits non-zero is reported
  (`phase=bootstrap`) and the application launch continues.

