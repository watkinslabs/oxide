# NT VMA protection, placeholders, kernel-half faults, private section views (B3995)

Rows: KI-1910, KI-1911, KI-1912, KI-1913, KI-1386. User-approved mm scope 2026-12-06 (items 1-5 only).

| Status | Item | Branch |
|---|---|---|
| DONE (guest-verified; residuals KI-1919, KI-1930) | per-VMA NT protection words (KI-1910, KI-1911) | B3995-nt-vma-protection-placeholders |
| DONE (guest-verified; residuals KI-1919, KI-1930) | placeholder regions (KI-1912) | B3995-nt-vma-protection-placeholders |
| DONE (guest-verified; residuals KI-1919, KI-1930) | x86 user fault at kernel-half address (KI-1913) | B3995-nt-vma-protection-placeholders |
| DONE (guest-verified; residuals KI-1919, KI-1930) | write-copy pagefile view = private COW over KernelPages (KI-1386) | B3995-nt-vma-protection-placeholders |

## 1 Field

`Vma::nt_protect: NtProtect { page: u8, alloc: u8 }` (mm-vmm). Windows base protection words (0x01..0x80); 0 = not recorded (every Linux VMA, and NT VMAs created by paths that record none, which keep the rwx-derived answer).

| Writer | page | alloc |
|---|---|---|
| `mmap_nt_region` (private allocation, placeholder) | request word | request word (placeholder: NOACCESS) |
| `commit_reserved` / `mprotect_region` (commit, NtProtectVirtualMemory) | new word | unchanged |
| `set_mapping_origin(va, nt)` (section view) | view word | view word |
| replace-placeholder placement | request word | request word |
| preserve-placeholder | NOACCESS | NOACCESS |

Readers: exec `nt_memory::query` (MEMORY_BASIC_INFORMATION Protect/AllocationProtect), `protect_virtual` old word, view admission check (requested access ⊆ alloc word access, write-copy counted as read), private admission (write-copy refused).

`may_prot` of a private allocation = R|W|X (Linux anonymous VM_MAY*); the NT allocation protection never narrows it. Section views keep `may_prot` = view rwx (Linux VM_MAY* of the mapping).

## 2 Lifetime / VMA ops

| Op | Rule |
|---|---|
| split (`clone_subrange`) | copies `nt_protect` |
| fork (`Clone`) | copies `nt_protect` |
| merge (`mergeable_with_next`) | refused unless `nt_protect` equal |
| mremap relocation | clones VMA, keeps field |
| mprotect (Linux path) | leaves field; NT VMAs are reprotected through `mprotect_region` only |

## 3 Placeholders

Flags `NT_PLACEHOLDER` (allocation came from / may return to a placeholder) and `NT_FREE_PLACEHOLDER` (free placeholder: reserved, no pages, refuses commit). A free placeholder region = VMAs sharing one origin, all `NT_FREE_PLACEHOLDER|NT_RESERVED`.

| Service | Rule |
|---|---|
| reserve + RESERVE_PLACEHOLDER | NOACCESS region, flags set |
| reserve + REPLACE_PLACEHOLDER | `MmapPlacement::ReplacePlaceholder(base)`: exact free placeholder region else ConflictingAddresses; none at base InvalidParameter; not free InvalidParameter; replaced under one VMA write guard (no PTEs exist under a free placeholder) |
| commit inside free placeholder | ConflictingAddresses |
| free RELEASE\|PRESERVE_PLACEHOLDER | size 0 InvalidParameter3; not placeholder ConflictingAddresses; whole free placeholder ConflictingAddresses; else range becomes its own free placeholder (tail re-based) and frames are discarded |
| free RELEASE\|COALESCE_PLACEHOLDERS | base = region base; walk >=2 abutting free placeholders summing exactly to size, else ConflictingAddresses; retag to one origin |
| map view + REPLACE_PLACEHOLDER | same placement mode, view flags + NT_PLACEHOLDER |
| unmap view Ex + PRESERVE_PLACEHOLDER | view not placeholder ConflictingAddresses; else unmap then free placeholder at the extent |

## 4 Kernel-half user fault (x86)

`classify_x86_pf` returns None for cr2 >= USER_VA_END; the entry returned unhandled and the boot fallback killed the task with SIGSEGV outside the NT exception path. Linux: user-mode fault on kernel address -> `bad_area_nosemaphore` -> SIGSEGV/SEGV_MAPERR. Route: user-mode + kernel-half -> `force_user_fault_x86(BadArea)` with MAPERR classification (`fault_class::x86_64::page_fault_at`). aarch64 already routes EL0 None to `force_user_fault_arm`.

## 5 Private views of pagefile sections

Linux MAP_PRIVATE of shmem: read fault maps the shared page read-only; write copies into an anon page. `view_source` maps PRIVATE when the view word is write-copy; `map_kernel_pages` strips WRITE from the leaf for a PRIVATE VMA; write fault takes the existing private COW arm; fork COW-shares private KernelPages VMAs (shared source pages + private copies W-stripped) instead of re-faulting from the section.
