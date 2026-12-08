# Windows PE execution

FROZEN 2026-12-05. Dep:`01`,`02`,`11`,`13`,`14`,`31`,`31a`,`31b`,`31c`,`31d`,`31p`,`31x`,`31y`,`31ac`,`52`,`53`. Provides: PE as a built-in exec format, the one process-build owner, the start image mapping, the Windows system layout, the inputs of a parentless start, the native side.

## 1

| Rule | Contract |
|---|---|
| Format | x86-64 PE: `MZ`, `e_lfanew` → `PE\0\0`, COFF machine `0x8664`, optional-header magic `0x20b` |
| Claim | tried first at every exec rewrite step, before binfmt_misc and `#!`; a registration cannot route it |
| Other PE | 32-bit or foreign-machine PE is not built in: binfmt_misc may claim it, else `ENOEXEC` |
| aarch64 | no built-in PE; the NT personality is x86-64 only |
| Permission | the image passes the ordinary exec open gate (`MAY_EXEC`, noexec mounts); a 0644 PE is `EACCES` |
| binfmt_misc | serves non-Windows formats only; the image registers no Windows rule |

## 2

`syscalls::nt_process_build` builds every Windows process; no other module prepares an NT image.

| Start | Shape | Runtime record |
|---|---|---|
| `execve(2)` of a PE (shell, desktop entry, setup) | in place: the calling task becomes the process (`exec`) | system layout (§5) |
| `NtCreateUserProcess` | new task (`child`) | creator's, own registry connection |
| desktop process (`31fl§6`) | new task (`child`) | creator's |

- Before the commit point every failure leaves the caller's Linux image unchanged; the exec door runs the execve commit steps (sibling threads, close-on-exec, credentials, signals, `exe`, ptrace exec event).
- `cmdline` is the NT command line; `comm` the image base name; `exe` the opened file.
- A file manager opens a `.exe` through the one handler for `application/x-ms-dos-executable` (`oxide-windows-executable.desktop`, `Exec=env %f`): `env` execs the file itself. The desktop library requires `Exec` to start with a program it can find, so a bare `%f` is refused. Staging rebuilds the image's desktop database after every entry is in place (`windows_notepad::desktop_db`): the MIME cache is regenerated and the distribution default lists name this handler first for the type.

## 3

- The executable and the runtime module map through the one image-view path NtMapViewOfSection uses (`elf_load::nt_image_section::map_view`).
- A process's own view shares the section's bytes; a start view takes a copy relocated to its base with the runtime's dispatcher slots (`31y`) filled.
- The kernel binds no import; the runtime's `LdrInitializeThunk` loads every other module through NtCreateSection/NtMapViewOfSection.

## 4

One definition: `crates/shared/winlayout`. Kernel, image staging, registry service and setup read it.

| Name | Path | Role |
|---|---|---|
| `SYSTEM32` | `/windows/c/windows/system32` | `C:\windows\system32` through the drive root (`31x`); runtime and schema modules are read here; programs are 0755 |
| `RUNTIME_ROOT` | `/usr/local/lib/oxide/windows` | Wine runtime (profile link) |
| `PE_MODULE_DIR` / `UNIXLIB_DIR` | `<runtime>/x86_64-windows` / `<runtime>/x86_64-unix` | Wine PE modules / Unix-side libraries |
| `NT_HOST` | `/usr/local/lib/oxide/nt-host` | native side (§6) |
| `DATA_DIR` | `/usr/local/share/oxide/windows` | `nls/`, `wine.inf` |
| `DLL_OVERRIDES` | `/usr/local/share/oxide/windows-dll-overrides` | `module=order` per line: load orders of the layers installed into the system folder |
| `MACHINE_CONFIG_DIR` | `/var/lib/oxide/windows` | machine hive, Default user hive, installer record |
| `SETUP_SOCKET` | `/run/oxide/windows/setup/registry.sock` | HKCU endpoint of uid 0 |
| account endpoint | `/run/user/<uid>/oxide/registry.sock` | HKCU endpoint of every other account (`31ac§3`) |

DXVK's x64 modules are installed into the system folder; the module's load order (`31p§3`) decides whether a process maps them or the builtin. Its installer's record, each module `native` in `HKCU\Software\Wine\DllOverrides`, is the image's `DLL_OVERRIDES` list: machine setup writes it into the setup account's HKCU before the installer runs, and the Default user hive carries it to every account (`31ac§3`).

## 5

| Input | Owner |
|---|---|
| image, DOS path | the exec's file; NT name over the drive roots, `\??\X:` prefix dropped, else `\\?\` |
| command line | argv with argv[0] replaced by the DOS path; first argument always quoted; quoting round-trips |
| current directory, standard handles | the task's cwd on its drive; fd 0/1/2 as inheritable NT file handles |
| runtime and schema modules | `SYSTEM32\ntdll.dll`, `SYSTEM32\apisetschema.dll` (section byte selection, `31p§3`) |
| Unix library search | `UNIXLIB_DIR`, then each existing host library directory (`31y§1`) |
| native side | `NT_HOST`, entered first |
| Unix environment | `envp` with `WINEPREFIX`=`MACHINE_CONFIG_DIR`, `WINEARCH`=`win64`, `LD_LIBRARY_PATH`=`UNIXLIB_DIR`; `DISPLAY`/`XAUTHORITY` removed from `envp` and replaced by the session desktop's published address (§6), none while no owner has bound; children inherit it |
| Windows environment | exec: host layer of the Unix environment, then `WINEDATADIR`/`WINEHOMEDIR`/`WINECONFIGDIR`/`WINEDLLDIR0` as drive names, `WINEUSERNAME` (`USER`, `LOGNAME`, `wine`), `SystemDrive`/`SystemRoot`; the exec does no registry I/O. Native side at init (§6): the registry layer (machine `Environment`, `USERPROFILE` from the token user's `ProfileList\<SID>` `ProfileImagePath`, account `Environment` and `Volatile Environment` created when absent, profile list, program files, computer name) through the process's own NT services, republished as `ProcessParameters.Environment` |
| registry | a connection to the token user's endpoint (§4); none listening → no registry (`31ac§3`) |
| boot generation | when `\KernelObjects\__wineboot_event` exists the start waits for it, at most 5 minutes, before its registry layer is read; a signal restarts the exec |
| station and desktop | the session desktop (§6) is joined, created on first use |
| setup | owned by machine setup at boot (`31x§2`): it execs `SYSTEM32\wineboot.exe --init`; a start runs no setup. As on Windows, the booted system performs setup, not a process start: the runtime's per-start setup trigger stands in for a boot an emulated prefix lacks. Every account session requires the setup unit, so its starts follow setup by unit ordering |

## 6

`nt-host` is the process's Unix half: native thread attachment, factories, text, the Unix library loader helper (`31y§2`). A parentless start's native side layers the registry environment (§5) before the runtime's first instruction. Startup variables the kernel publishes in its environment: `OXIDE_PE_ENTRY`, `OXIDE_PE_STACK`, `OXIDE_PE_ARG`, `OXIDE_NT_TEB`, `OXIDE_NT_PEB`, `OXIDE_WINE_UNIXLIB_PATH`, `OXIDE_NT_INITIAL_PROCESS`. The native side binds no display. It enters the runtime's initialization thunk through `START` (`31n§2`), never by a jump: the initial thread's native start ends there, a suspended initial thread stops before the thunk's first instruction with its startup record as its context, and `NtCreateUserProcess` completes once the child's native start ends (by `START` or exit), suspended or not.

The session desktop is the session's: `\Sessions\1\Windows\WindowStations\WinSta0\Default`. Every parentless start joins it by name, reading no environment; a child joins its creator's desktop. One display owner per graphical session, `windows-desktop` (user unit `oxide-windows-desktop.service`, `WantedBy=graphical-session.target`, `Type=notify`: active once bound), starts the compositor bridge (`31gd`); its bind joins it to the session desktop first, so its one connection serves every process the desktop holds (`nt_compositor::membership`). The bind also publishes the display's address on the session desktop: `DISPLAY` and `XAUTHORITY` from the owner's session environment (`syscall::nt_compositor::DISPLAY_VARIABLES`, at most `MAX_DISPLAY_ADDRESS` bytes); a later bind replaces it. A process's own native display connections (Vulkan client surfaces) reach the display through it.

## 7

- `elf-load` `format` and `binprm`: x86-64 PE claimed before a registered `MZ` handler and through a `#!` interpreter; i386, arm64, PE32 and bare `MZ` not built in.
- `elf-load` `nt_image_section` and `pe_runtime_loader`: a section view shares the section bytes; a start view is a fixed-up copy, one allocation; a slot outside the image leaves no view; the real runtime module's slots are filled.
- `syscalls` `nt_process_start`: environment layering, launch variables, account name, command-line quoting, DOS path.
- `winlayout`: endpoint per uid; system folder below the C: drive.
- `windows-runtime` `initial_environment`: registry layer after the exec layers in reference order, block round trip, SID spelling; `desktop_bridge` and `machine_setup`; `syscalls` `nt_session_desktop`: every start, however launched, is served by the session owner's connection and given the session display address, never its launcher's; a process off the session desktop has neither; `xtask` `windows_notepad`; `tools/windows-rootfs-payload-check.py`: no retired launcher, binfmt rule or wrapper; programs 0755; desktop entries name the program's own file.
