# 31 ELF loader + dynamic linker

FROZEN 2026-12-05. Dep:`01`,`02`,`11`,`12`,`16`,`18`,`27`,`29a`. Provides:`execve` syscall, format-handler rewrite loop, binfmt_misc exec dispatch, module loader (shares parser).

## 1 Purpose

Load ELF64 binaries into an `AddressSpace`. Support static + dynamic (PIE). Establish auxv. Hand off to `_start` or `ld.so` interp.

## 2 Invariants (frozen)

1. Only ELF64 `e_machine` matching HAL arch.
2. PIE only (`ET_DYN` with `INTERP`); also support `ET_EXEC` but emit warning (legacy).
3. PT_LOAD segments mapped with `mmap` (file-backed, MAP_PRIVATE), permissions per `p_flags`. W^X enforced (no segment both W and X).
4. PT_INTERP load: read interp string, recursively load ld.so.
5. Stack: 8 MiB initial, MAP_GROWSDOWN, MAP_STACK; argv/envp/auxv populated at top; SP aligned per ABI (16 on x86, 16 on arm).
6. Brk: `start_brk` at the image end, moved to `ELF_ET_DYN_BASE` for a PIE with no PT_INTERP, then randomized within 1 GiB when `randomize_va_space > 1` (Linux `load_elf_binary`'s brk-placement rule).

## 3 Public ifc

```rust
pub fn load_elf(file:&Arc<dyn Inode>, argv:&[&[u8]], envp:&[&[u8]]) -> KR<LoadedExe>;
pub struct LoadedExe { entry: UVA<u8>, sp: UVA<u8>, brk: UVA<u8>, interp: Option<UVA<u8>> }
```

## 4 Load flow (execve path)

1. Open + read first page; parse `ehdr`.
2. Verify magic, class=ELF64, data=little-endian, machine matches.
3. Walk PHDRs:
   - PT_LOAD → mmap into AS at `p_vaddr` (or `+ load_bias` for PIE).
   - PT_INTERP → read string.
   - PT_DYNAMIC → noted for ld.so.
   - PT_GNU_STACK → set stack exec bit (must be off; W^X).
   - PT_TLS → record `image_size`,`mem_size`,`p_align` for TLS template.
4. If PT_INTERP set:
   - Load interp ELF (recurse).
   - Final entry = interp's `e_entry`.
5. Build stack:
   - argv strings.
   - envp strings.
   - auxv pairs (AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_BASE, AT_FLAGS, AT_ENTRY, AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE, AT_RANDOM (16B), AT_HWCAP, AT_PLATFORM, AT_EXECFN, AT_SYSINFO_EHDR — vDSO).
   - argc + argv-pointers + NULL + envp-pointers + NULL + auxv + NULL.
6. Free old AS contents (per `11.fork`-inverse).
7. Set up new task state: entry, sp, fs/tpidr base zero (ld.so will set TLS).

## 5 Dynamic linker (ld.so)

Fedora `glibc` ships it: `/lib64/ld-linux-x86-64.so.2` (x86_64), `/lib/ld-linux-aarch64.so.1` (aarch64). Named by `PT_INTERP` (`29a§4`).

Responsibilities:
- Map dependent shared libs.
- Resolve symbols (lazy via PLT or eager).
- Run `.init_array`.
- Call program entry.

Not in kernel scope; userspace implementation. Only relevance to kernel: `PT_INTERP` chain + auxv contract.

## 6 Hardening

- ASLR: implemented (F771), owned by `crates/kernel/aslr` — one crate holds the entropy budgets, the `randomize_va_space` cell and the address math; `crng` is the only entropy source.
- Randomized per exec: PIE load bias (`ELF_ET_DYN_BASE + arch_mmap_rnd()`), `mmap_base`, stack top (`STACK_RND_MASK`), `brk` (`randomize_page`, mode 2 only), and `arch_align_stack` sub-page jitter. The PT_INTERP base and the vDSO are placed by `get_unmapped_area` off `mmap_base`, which is how Linux randomizes them — neither takes its own draw.
- Entropy budgets differ per arch and are Kconfig-derived: `mmap_rnd_bits` 28 (max 32) x86_64 vs 18 (max 30, the `ARM64_VA_BITS=47` row) aarch64; `STACK_RND_MASK` 22 bits vs 18. `vm.mmap_rnd_bits` is a live sysctl bounded by that pair.
- `personality(ADDR_NO_RANDOMIZE)` and `randomize_va_space=0` both pin the layout exactly; `PER_CLEAR_ON_SETID` is applied before the decision so a setuid exec cannot inherit the bit.
- `noexec` stack enforced.

## 7 Concurrency

ELF load runs in process context of the execving task. AS replacement is the only thread-affecting step; CLONE_VM peers must be killed first (Linux semantics: execve in multi-threaded process kills siblings).

## 8 Perf budget

| Op | wall |
|---|---|
| Load 1MB static binary | ≤ 5 ms |
| Load 1MB dyn + 5 deps via ld.so | ≤ 20 ms |

Mostly disk-bound; budget is non-disk overhead.

## 9 Test contract (frozen)

- Static binary loads + runs.
- Dyn binary + Fedora `ld-linux` loads + runs.
- Bad e_machine: ENOEXEC.
- Both W&X segment: ENOEXEC.
- PT_INTERP not found: ELIBBAD.
- argv/envp at limit (`E2BIG`): boundary tested.
- AT_RANDOM 16-byte field varies across exec.
- Coverage ≥90%.

## 10 Failure modes

- Bad ELF: ENOEXEC at execve before AS replaced (so old process survives).
- Mid-load mmap failure: rollback (free partial mappings, restore old AS — easy for execve since we built new AS in shadow first).

## 11 Debug

`debug-elf`: per-PHDR trace; auxv dump; reloc trace (in ld.so debug).

## 12 Cross-spec

`11` (mmap), `15` (execve), `18` (shares ELF parser), `23` (vDSO mapping into auxv).

## 13 Format handlers (rewrite loop)

Owner: `exec::binprm` (loop, ungated), `exec::shebang` (`#!` line), `fs::binfmt_misc` (handler list); kernel glue `syscalls::execve_common`. Both arches.

| Step | Rule |
|---|---|
| probe | first 256 bytes of the current file, zero-padded |
| order | binfmt_misc handlers, then `#!`, then the native ELF loader |
| decline | "not mine" tries the next handler; any other error ends the exec with it |
| bound | 5 rewrites succeed; a 6th is `ELOOP` |
| open-binary rewrite | a further rewrite after an `O`/`C` handler is `ENOEXEC` |
| inaccessible name | close-on-exec `/dev/fd/N` exec handed to any interpreter: `ENOENT` |
| task name | basename of the name the caller passed (the file's own name for an empty-path fd exec); `exe` = final image |
| `AT_EXECFN` | name the caller passed |

`#!` (`exec::shebang`): line ends at newline; without one inside the probe it is accepted only if a blank or NUL follows the interpreter inside the probe; interpreter ends at blank/NUL; one argument = rest after blanks, trailing blanks dropped, cut at byte 255. argv = `[interp, arg?, path, argv[1..]]`.

binfmt_misc registration (`register` write, one write per line, 11..=1920 bytes): `:name:type:offset:magic:mask:interpreter:flags`, first byte = delimiter.

| Field | Rule (`EINVAL` otherwise) |
|---|---|
| name | nonempty, not `.`/`..`, no `/`; taken name (incl. `status`,`register`) `EEXIST` |
| type | `M` magic or `E` extension, followed by the delimiter |
| offset (`M`) | decimal, sign allowed, ≥0, `offset + size ≤ 256` |
| magic/mask (`M`) | `\xHH` escapes (two hex digits in the raw field); magic nonempty; mask empty = exact, else same decoded length |
| extension (`E`) | nonempty, no `/`; offset and mask fields ignored |
| interpreter | nonempty, closing delimiter required |
| flags | any of `P` `O` `C` `F` (`C` implies `O`), then one optional newline, then end |

A NUL inside any field refuses the line. Error order: length, parse, `F` interpreter open (its error), name collision.

| Flag | Exec effect |
|---|---|
| none | argv[0] dropped; argv = `[interpreter, path, argv[1..]]` |
| `P` | argv[0] kept after the path; `AT_FLAGS` = `AT_FLAGS_PRESERVE_ARGV0` |
| `O` | binary opened read-only before commit, installed after close-on-exec at the lowest fd (no close-on-exec), `AT_EXECFD` |
| `C` | `O`, and credentials/LSM domain computed from the binary, not the interpreter |
| `F` | interpreter resolved and gated at registration with the `register` opener's credentials; exec reuses that file |

Match: newest registration first; magic compares `(head ^ magic) & mask == 0`; extension compares the text after the last `.` of the name being loaded. Disabled entry or instance claims nothing.

Files: `status` 0644 (`enabled\n`/`disabled\n`; write `0`/`1`/`-1` = disable/enable/remove all), `register` 0200 (read `EINVAL`), entry 0644 (text: state, `interpreter X`, `flags: …`, `offset N`/`magic hex`/`mask hex` or `extension .ext`; write `0`/`1`/`-1`; removing an unlinked entry is a no-op). Commands: ≤3 bytes, one trailing newline; empty write returns 0.

Instances: one per user namespace, created by its first mount (`FS_USERNS_MOUNT`); every mount in that namespace shares one superblock; mounting re-enables it; last unmount unlinks every entry. Exec uses the caller's namespace's instance, else the nearest ancestor's, else the initial one. A held entry outlives a concurrent removal.

Tests: `fs` `binfmt_misc::tests::{parse,search,fs}`, `elf-load` `binprm::tests`, `shebang::tests`.

