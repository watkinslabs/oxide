# Windows Linux-personality launcher

FROZEN 2026-08-31. Dep:`01`,`02`,`29a`,`31a`,`31h`,`31p`,`31x`,`31y`,`52`,`53`. Provides: the runtime-owned launcher that submits a 64-bit PE image and DLL catalog.

## 1 Contract

- The launcher is an ELF userspace program and remains in the Linux personality while it reads the Windows image and DLL directory.
- It validates every supplied non-native DLL as PE32+ and owns all buffers until the tagged handoff returns; native `ntdll.dll` is supplied by the kernel runtime and cannot be shadowed.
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
  `WINEHOMEDIR` (`HOME`), `WINECONFIGDIR` (the prefix). The name is
  `\??\X:\rest` through the deepest ancestor whose device/inode equals a drive
  root `/windows/<x>` (`31x`), drives tried `a`..`z`; with `Z:` linked to `/`
  every absolute directory maps. No drive: the variable is removed.
- A parentless `--launch` runs the shipped `wineboot.exe --init` before its own
  handoff: the launcher re-executes itself with `--boot`, the setup image,
  Windows path `C:\windows\system32\wineboot.exe`, command line
  `"C:\windows\system32\wineboot.exe" --init`, the same session inputs and
  `WINEBOOTSTRAPMODE=1`, and waits up to 5 minutes. `--boot` itself runs no
  setup.
- Once per session: `wineboot.lock` beside the registry socket is held
  exclusively across check, run and record; `wineboot.done` records a setup
  that exited. Concurrent launchers block on the lock and then skip. A
  timed-out setup is left running and not recorded.
- The application's environment is built after setup returns, so its registry
  layer reads what setup wrote: machine environment, `Volatile Environment`
  (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `HOMEDRIVE`, `HOMEPATH`,
  `USERNAME`), computer name, processor values, profile list.
- Whether the prefix-wide install runs is `wineboot.exe`'s decision from
  `WINECONFIGDIR\.update-timestamp` against `wine.inf`; the launcher never
  writes registry values or profile folders itself. The install runs with the
  account's authority: system-drive files it cannot write are skipped by the
  installer, registry and per-account folder creation proceed.
- A setup that fails to start or exits non-zero is reported
  (`phase=bootstrap`) and the application launch continues.

