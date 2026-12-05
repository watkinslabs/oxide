# Windows session start

FROZEN 2026-12-05. Dep:`01`,`02`,`29a`,`31a`,`31e`,`31h`,`31p`,`31x`,`31y`,`52`,`53`. Provides: the account and machine scope of a parentless Windows start. The Linux-personality launcher, its wrapper and its catalog handoff are retired: every start is `31e`'s.

## 1

| Former launcher input | Native owner |
|---|---|
| image and DLL catalog bytes | the exec's file; runtime and schema modules from the system folder (`31e§5`) |
| Windows path, command line | DOS path of the exec's file; argv (`31e§5`) |
| environment block, Unix environment | kernel start (`31e§5`) |
| Unix library directories | `winlayout::UNIXLIB_DIR` and host library directories (`31y§1`) |
| native bootstrap image | `winlayout::NT_HOST` (`31e§6`) |
| registry connection | kernel connects the token user's endpoint (`31e§4`) |
| per-user registry service start | account units `oxide-windows-registry.{socket,service}` in the account's service manager |
| desktop bridge | native side, parentless start with `DISPLAY` (`31e§6`) |
| session setup, boot event | machine setup at boot; a start waits for a running generation (`31e§5`) |
| DXVK, VKD3D-Proton, FAudio, Steam record | DXVK in the system folder (`31e§4`); a Steam launch execs the game's `.exe` with Steam's environment |
| configuration file `/etc/oxide/windows-runtime.conf` | `winlayout` |

## 2

`31e§7`.

## 3

- Loader directories enter the dynamic layer as NT names (`31e§5`): `WINEDATADIR`, `WINEHOMEDIR` (`HOME`), `WINECONFIGDIR` (the machine configuration directory), `WINEDLLDIR0` (runtime module directory, `31p§3`); `WINEDLLDIR1` is removed. A directory no drive reaches withdraws its variable.
- Machine setup (root, `31x§2`) execs `C:\windows\system32\wineboot.exe --init` with `WINEBOOTSTRAPMODE=1` and its account name; it reaches the setup account's HKCU (`winlayout::SETUP_SOCKET`).
- `wineboot.exe` creates `\KernelObjects\__wineboot_event` (`OBJ_OPENIF|OBJ_INHERIT`) and the service manager inherits it, so the name lives while that generation's service manager runs. A parentless start that finds the name waits for it (`31e§5`).
- The `wine.inf` install is machine scope: `WINECONFIGDIR` is `/var/lib/oxide/windows` for every start and only root can rewrite its `.update-timestamp`.
- User scope: profile folders are created under the account's 0700 profile by shell folder resolution with the create flag; `HKCU` defaults come from the Default user hive, copied when the account hive is first created.
- Installer directory ids of the shell-folder class resolve through the same lookup with create; a failed create yields the installer's `system32\unknown` substitute (authority, not a resolver defect).
