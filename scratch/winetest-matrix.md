## B652 GDI DC_ATTR code page — 2026-12-15

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| gdi32:font | 97/119 | 0/107 | 111,271 / 116,640 |

The CP1252 projection for `GdiGetCodePage` is live after #8448. The focused
run reduced failures 99→97; the two prior code-page assertions now pass. The
remaining failures are concentrated in font-resource installation, font
enumeration, file-info, and outline/resource APIs. The 6 GiB guest completed
the unit without a crash or timeout; one background OOM kill and one Windows
PE fault were logged during the run. Raw evidence:
`/home/nd/oxide/lane-scratch/B652-gdi-codepage-6g`.

## B646 GDI empty-outline ABC width — 2026-12-15

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| gdi32:font | 109/119 | 0/107 | 111,271 / 116,640 |

Focused post-#8445 Wine 11.16 run. The empty-outline ABC fix removed 8
failures (117→109). The next failure was `font.c:1087`, RTL advanced
`GetCharABCWidthsI`; #8446 fixes that transform-owner admission path and is
merged, but its differential re-run is still pending. Raw evidence:
`/home/nd/oxide/lane-scratch/B646-gdi-abc-empty-glyph`.

## B4251 NT case-insensitive hardlink replacement — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 89/2 | 54/2 | 2,942 / 2,940 |

NT hardlink replacement now removes a case-insensitively resolved target by
its stored spelling and invalidates the query-name dentry alias before link
creation. The focused lane reduced failures 91→89; the previous hardlink
case-variant failures at `file.c:2545-2546` now pass. This is an NT/VFS
namespace fix; no ext4 implementation files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4251-nt-link-casefold-replace-v2` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4248 NT mailslot file-name query — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 91/2 | 54/2 | 2,942 / 2,940 |

Mailslot `FileNameInformation` probes now admit the fixed record header and
return `STATUS_INFO_LENGTH_MISMATCH` for zero-length buffers. The focused
lane reduced failures 92→91. This is an NT mailslot object-contract fix; no
ext4 implementation files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4248-nt-mailslot-name-query` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4247 NT reparse buffer contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 92/2 | 54/2 | 2,942 / 2,940 |

`FSCTL_GET_REPARSE_POINT` now requires the complete 28-byte GUID-buffer
header before accepting a partial payload. The focused lane reduced failures
96→92. This is an NT FSCTL buffer-contract fix; no ext4 implementation files
changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4247-nt-reparse-buffer-contract` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4246 NT reparse tag information — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 96/2 | 54/2 | 2,942 / 2,940 |

`FileAttributeTagInformation` now returns the inode's reparse tag alongside
the reparse attribute bit. The focused lane reduced failures 100→96.
This is an NT information-record encoding fix; no ext4 implementation files
changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4246-nt-reparse-tag-info` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4245 NT reparse delete contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 100/2 | 54/2 | 2,942 / 2,940 |

`FSCTL_DELETE_REPARSE_POINT` now validates the input buffer, tag, tag
mismatch, and no-reparse-point cases before clearing the inode payload.
The focused lane reduced failures 107→100. Raw evidence:
`/home/nd/oxide/lane-scratch/B4245-nt-reparse-delete-contract` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4240 NT reparse volume/lifecycle status — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 107/2 | 54/2 | 2,942 / 2,940 |

NTFS volume attributes now advertise `FILE_SUPPORTS_REPARSE_POINTS`, and
non-empty directory SET requests consult the filesystem directory-empty hook.
The focused lane reduced failures 108→107. Raw evidence:
`/home/nd/oxide/lane-scratch/B4240-nt-reparse-volume-lifecycle` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4239 NT reparse payload round-trip — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 108/2 | 54/2 | 2,942 / 2,940 |

`FSCTL_SET_REPARSE_POINT` now retains the raw control buffer on the inode and
`FSCTL_GET_REPARSE_POINT` implements the native minimum-header, partial-copy,
and I/O-information contract. The focused lane reduced failures 172→108.
Raw evidence: `/home/nd/oxide/lane-scratch/B4239-nt-reparse-payload` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4238 NT reparse GET admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 172/2 | 54/2 | 2,942 / 2,940 |

`FSCTL_GET_REPARSE_POINT` now reaches the file-control owner and reports the
native invalid-user-buffer and not-a-reparse-point statuses for the volume and
empty-output forms. The focused lane reduced failures 180→172. Raw evidence:
`/home/nd/oxide/lane-scratch/B4238-nt-reparse-get-admission` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4229 NT EA query sentinel admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 180/2 | 54/2 | 2,942 / 2,940 |

`NtQueryEaFile` and `NtSetEaFile` are now published through the NT service
catalog. Empty-EA queries validate the file handle, preserve the I/O status
block, return `STATUS_NO_EAS_ON_FILE`, and zero the requested output buffer;
the `INVALID_HANDLE_VALUE` sentinel now reports the native object-type
mismatch. The focused lane reduced failures 188→180. Raw evidence:
`/home/nd/oxide/lane-scratch/B4229-nt-ea-sentinel` and
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4207 NT delete-file service admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 217/2 | 54/2 | 2,942 / 2,940 |

`NtDeleteFile` is now published through the NT service catalog and dispatches
to the shared VFS unlink/rmdir owners. Empty directories are removed;
non-empty directories return success as a pending-delete operation. The lane
removed the failures at `file.c:595`, `597`, and `605`, reducing failures
275→271 and excess over Wine `+221`→`+217`. The next hard cluster begins at
`file.c:811` in synchronous file writes.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4207-nt-delete-file` and
`/home/nd/oxide/lane-scratch/B4207-nt-delete-file/report.md`.

## B4206 NT empty rooted-file open — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 221/2 | 54/2 | 2,942 / 2,940 |

An empty `UNICODE_STRING` with a regular-file `RootDirectory` now opens the
root file itself, including the null buffer form used by Wine. Non-empty
children of a regular-file root retain `STATUS_OBJECT_PATH_NOT_FOUND`. The
focused lane removed the rooted-file open/read/offset cluster at
`file.c:532–549`, reducing failures 283→275 and excess over Wine `+229`→`+221`.
The next hard difference is the directory-delete contract at `file.c:595`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4206-nt-root-file-empty` and
`/home/nd/oxide/lane-scratch/B4206-nt-root-file-empty/report.md`.

## B4203 NT non-directory root status — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 229/2 | 54/2 | 2,942 / 2,940 |

Root-relative child opens against a regular-file `RootDirectory` now report
`STATUS_OBJECT_PATH_NOT_FOUND`, matching Wine at `file.c:523`. The focused
lane reduced Oxide failures from 284 to 283 and excess over Wine from `+230`
to `+229`. The subsequent empty-root-file open remains a separate gap at
`file.c:532`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4203-nt-root-file-status` and
`/home/nd/oxide/lane-scratch/B4203-nt-root-file-status/report.md`.

## B4202 NT volume file-ID open — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 230/2 | 54/2 | 2,942 / 2,940 |

`FILE_OPEN_BY_FILE_ID` now decodes the binary file ID, resolves it through
the owning volume's inode cache and live dentry alias, and reuses the normal
open policy. The focused lane removed the file-ID cluster at `file.c:467`
and reduced the excess over Wine from `+233` to `+230`. The next hard
difference is `file.c:523`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4202-nt-open-by-file-id` and
`/home/nd/oxide/lane-scratch/B4202-nt-open-by-file-id/report.md`.

## B4200 NT rooted empty-name admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 233/2 | 54/2 | 2,935 / 2,940 |

Root-relative empty `UNICODE_STRING` names now resolve to the supplied
`RootDirectory`, matching native `NtOpenFile`. The focused lane removed the
empty-name failure at `file.c:391` and reduced the excess over Wine from
`+235` to `+233`. The next hard difference is the `.` / `..` root-relative
open cluster at `file.c:467`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4200-nt-root-relative-empty` and
`/home/nd/oxide/lane-scratch/B4200-nt-root-relative-empty/report.md`.

## B4196 NT extended-prefix syntax admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 235/2 | 54/2 | 2,934 / 2,940 |

The malformed Win32 extended-length spelling `\\\\?\\` now returns
`STATUS_OBJECT_NAME_INVALID` at the native file-name boundary. The focused
lane removed the create and full-attributes failures at `file.c:292` and
`file.c:296`; excess over Wine dropped from `+237` to `+235`. The next
remaining difference is a `todo_wine` success at `file.c:365`, not a hard
failure.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4196-nt-extended-prefix` and
`/home/nd/oxide/lane-scratch/B4196-nt-extended-prefix/report.md`.

## B4194 NT directory disposition admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 237/2 | 54/2 | 2,934 / 2,940 |

Existing directories opened with `FILE_DIRECTORY_FILE` now reject
`FILE_SUPERSEDE`, `FILE_OVERWRITE`, and `FILE_OVERWRITE_IF` with
`STATUS_INVALID_PARAMETER`, matching Wine. The focused lane removed the three
failures at `file.c:206`, `file.c:210`, and `file.c:214`; the excess over Wine
dropped from `+240` to `+237`. B4196 follows this row and closes the
extended-prefix path-syntax gap at `file.c:292` and `file.c:296`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4194-nt-directory-disposition` and
`/home/nd/oxide/lane-scratch/B4194-nt-directory-disposition/report.md`.

## B4189 NT trailing-separator create admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 240/2 | 54/2 | 2,934 / 2,940 |

Missing-name creation now validates a trailing separator before creating the
final node. A plain create of `name\\` returns `STATUS_OBJECT_NAME_INVALID`
without leaving a regular file behind for the following directory create. The
focused lane dropped the Oxide/Wine excess from `+241` to `+240`; the prior
collision at `file.c:5021` is gone. B4194 follows this row and closes the
directory-disposition status gap at `file.c:206`, `file.c:210`, and `file.c:214`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4189-nt-delete-close-trace/final` and
`/home/nd/oxide/lane-scratch/B4189-nt-delete-close-trace/final-report.md`.

## B4187 NT file create/open disposition writeback — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 241/2 | 54/2 | 2,934 / 2,940 |

`NtCreateFile` now writes the native `IO_STATUS_BLOCK.Information` disposition
result (`FILE_OPENED`, `FILE_CREATED`, `FILE_OVERWRITTEN`, or
`FILE_SUPERSEDED`), rejects overwrite of an existing read-only file unless the
caller supplies the read-only attribute, and uses the correct native value
`FILE_SUPERSEDED = 0`. The focused lane removed the create/disposition cluster
from the first 255 excess failures. B4189 follows this row and closes the
trailing-separator collision that was previously at `file.c:5021`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4187-nt-file-io-contract/rerun5` and
`/home/nd/oxide/lane-scratch/B4187-nt-file-io-contract/rerun5-report.md`.

## B4186 NT directory reparse-control and file-ID contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:directory | 0/3 | 0/3 | 8,177 / 7,860 |

Filesystem reparse controls now accept and persist the custom reparse tag on
the inode, expose it through directory information and NT attributes, and
answer `FileIdInformation`. The read/write policy also uses the native
`FILE_SYNCHRONOUS_IO_ALERT` (`0x10`) and `NONALERT` (`0x20`) bits, so
`FILE_NON_DIRECTORY_FILE` (`0x40`) is not misclassified as synchronous I/O.
Authoritative raw evidence:
`/home/nd/oxide/lane-scratch/B4186-nt-directory-reparse-control/rerun3` and
`/home/nd/oxide/lane-scratch/B4186-nt-directory-reparse-control/rerun3-report.md`.

## B4185 NT registry object-attribute length contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:reg | 72/8 | 0/8 | unit-specific |

`OBJECT_ATTRIBUTES.Length` now requires the exact 48-byte x64 native record;
extended lengths are rejected as `STATUS_INVALID_PARAMETER` just like short
records. The two corresponding failures at `reg.c:411` and `250` are gone.
The remaining registry failures are separate license-value, key-path, and
value-query contracts. Raw evidence:
`/home/nd/oxide/lane-scratch/B4185-nt-reg-current-contract/run`.

## B4184 NT thread skip-attach TLS state — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:thread | 0/3 | 0/3 | unit-specific |

Threads created with `THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH` now retain a
null TEB TLS-vector pointer until loader initialization, matching suspended
creation and both direct/native thread owners. The `thread.c:451` failure is
gone. Raw evidence:
`/home/nd/oxide/lane-scratch/B4184-nt-thread-basic-status/run`.

## B4183 NT atom information bounded-copy contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:atom | 0/3 | 0/3 | 164064 / 164064 |

`NtQueryInformationAtom(AtomBasicInformation)` now reports the copied name
length, writes the terminator when the exact buffer has the aligned trailing
WCHAR slot, and supports the reference's bounded four-WCHAR query. The row's
seven failures are gone. Raw evidence:
`/home/nd/oxide/lane-scratch/B4183-nt-atom-string-compat/run4`.

## B4182 NT current full-module audit and environment capacity — 2026-12-13

The fresh post-B4180 `ntdll` lane covered all 27 units. The environment
capacity correction was then rerun in isolation.

| scope | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll (27 units, before env correction) | 739/21 | 60/22 | 5,422,744 / 5,425,881 |
| ntdll:env (after env correction) | 0/3 | 0/2 | unit-specific |

The current-directory `UNICODE_STRING.MaximumLength` now uses the Win32
`MAX_PATH` WCHAR capacity (520 bytes), removing `env.c:450`. The full audit's
largest actionable rows are `ntdll:file` (255 failures), `ntdll:wow64` (137),
`ntdll:om` (84), `ntdll:reg` (74), and `ntdll:threadpool` (32). The
`ntdll:virtual` crash and the known `info.c:686` TEB gap remain separate.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4182-nt-dll-full-current-lane/run` and
`/home/nd/oxide/lane-scratch/B4182-nt-dll-full-current-lane/env-rerun`.

## B4180 NT instrumentation-callback status contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 6/6 | 0/1 | 2581 / 3684 |

`ProcessInstrumentationCallback` now admits the native minimum record size,
returns the reference length mismatch for the zero-length probe, and accepts
the longer native forms. The callback is not installed yet; this change only
owns the validated status contract. The two instrumentation failures at
`info.c:4191` and `4195` are gone. The remaining failure is the known TEB
lookup at `info.c:686`. Raw evidence:
`/home/nd/oxide/lane-scratch/B4180-nt-instrumentation-callback-support/run`.

## B4179 NT process-parameter image-key flag — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 8/5 | 0/1 | 2592 / 3701 |

The process-parameter `PROCESS_PARAMS_IMAGE_KEY_MISSING` bit now comes from
the canonical parameter owner. Normal launches set it, explicit debug-object
launches clear it, and the creation path checks the creator's registry for the
Image File Execution Options key. The six process-parameter failures at
`info.c:4588`, `4591`, `4613`, `4628`, `4636`, and `4641` are gone. Remaining
failures are the known TEB lookup and instrumentation-callback cases at
`info.c:686`, `4191`, and `4195`. Raw evidence:
`/home/nd/oxide/lane-scratch/B4179-nt-process-parameter-image-flag/run2`.

## B4178 NT idle-cycle null-output contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 16/6 | 0/2 | 2588 / 3695 |

`SystemProcessorIdleCycleTimeInformation` now uses the no-report null
contract: the zero-length sizing probe still reports its required size, while
a nonzero null output leaves `ReturnLength` untouched. The `info.c:4542`
failure is gone. The first sample timed out after 12 checks and was discarded;
the second completed and is authoritative. Remaining failures are TEB,
instrumentation callback, and process-parameter flags. Raw evidence:
`/home/nd/oxide/lane-scratch/B4178-nt-idle-cycle-null-contract/run2`.

## B4177 NT process-ID nested writeback order — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 17/6 | 0/2 | 2585 / 3695 |

`SystemProcessIdInformation` now rejects a null outer output before touching
`ReturnLength`, publishes the nested string length before attempting its
buffer, and preserves the required invalid-buffer status. The `info.c:4439`
failure is gone. `info.c:4542` belongs to the separate processor-idle-time
producer and remains open. Raw evidence:
`/home/nd/oxide/lane-scratch/B4177-nt-process-id-writeback-order/run`.

## B4176 NT module-list alignment — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 18/6 | 0/2 | 2581 / 3695 |

`SystemModuleInformation` now reserves the eight-byte-aligned header before
the fixed module array. The module index and image-size failures at
`info.c:844` and `846` are gone; remaining failures are TEB, instrumentation
callback, and process-parameter/child-flag contracts. Raw evidence:
`/home/nd/oxide/lane-scratch/B4176-nt-module-record-alignment/run`.

## B4175 NT debug-object null-output contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 18/6 | 0/2 | 2584 / 3695 |

The central information contract now distinguishes a null-output fault that
must leave `ReturnLength` untouched. `ProcessDebugObjectHandle` still reports
the eight-byte length for valid transfers. The two target failures at
`info.c:2508` and `2524` are gone. The first verification sample hit the
known runqueue race `KI-0736`; the second stopped at the pre-existing TEB
failure at `info.c:686`; the third completed and is the measured result.
Raw evidence: `/home/nd/oxide/lane-scratch/B4175-nt-debug-object-null-contract/run3/`.

## B4174 NT process-owned affinity — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 20/6 | 0/2 | 2587 / 3695 |

`ProcessAffinityMask` now has one owner on `ThreadGroup`; process queries read
that owner, process updates publish it after every member accepts the mask,
and thread updates are constrained by it. Linux fork and native NT child
creation copy the owner. The affinity failures from B4172/B4173 are gone:
`info.c:3290`, `3300`, `3311`, `3344`, and `3638`/`3644`. Remaining failures
are unrelated TEB, module-info, debug-object-length, instrumentation-callback,
and process-parameter contracts. Raw evidence:
`/home/nd/oxide/lane-scratch/B4174-process-affinity/run/`.

## B4166 Current NT info baseline — 2026-12-13

| unit | oxide result | baseline result | checks |
|---|---|---|---:|
| ntdll:info | timeout after 12 checks | pass | 12 / 3693 |

The clean post-merge rerun rebuilt the guest from `main` and reached the known
TEB failure at `info.c:686`; the unit then timed out before emitting a parent
summary. This is a measurement of the current harness/guest lifecycle, not a
claim that the ThreadIsTerminated fix has been validated in the full unit.
Raw evidence: `/home/nd/oxide/lane-scratch/B4166-current-baseline/`.

## B4165 NT power-information records — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| ntdll:info | 28/1 | 0/1 | 2587 |

`NtPowerInformation` now answers the absent-battery query successfully with
`BatteryPresent=0` and publishes one fixed processor-power record per
PE-visible CPU, including correct short-buffer statuses. The four power
failures from B4164 are gone. Raw evidence:
`/home/nd/oxide/lane-scratch/B4165-power-information-contract/`.

## B4164 NT NUMA reserved-field copyout — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| ntdll:info | 32/1 | 0/1 | 2588 |

`SystemNumaProcessorMap` now copies only the defined node header and group
affinity, preserving the reserved bytes in the caller's buffer as Windows
does. All four NUMA reserved-field failures disappeared. Raw evidence:
`/home/nd/oxide/lane-scratch/B4164-numa-reserved-copyout/`.

## B4163 NT processor topology and leap-second records — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| ntdll:info | 36/1 | 0/1 | 2588 |

The variable logical-processor sizing probe now reports its required length,
the extended topology producer emits a cache relation record, and the leap
second record reports the enabled bit expected by Wine. The completed run
removes seven related failures from B4162. Raw evidence:
`/home/nd/oxide/lane-scratch/B4163-logical-processor-topology/`.

## B4162 NT registry quota information — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| ntdll:info | 43/1 | 0/1 | 2581 |

`SystemRegistryQuotaInformation` now has the 16-byte Windows record and
Wine-compatible bounded values instead of returning `STATUS_INVALID_INFO_CLASS`.
The completed rerun removes the five registry-quota status/length failures
from the prior 48-failure result. Raw evidence:
`/home/nd/oxide/lane-scratch/B4162-system-registry-quota-rerun/`.

## B4161 NT system-debug-control inactive contract — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| ntdll:info | 48/1 | 0/1 | 2581 |

The raw ordinal route now publishes `NtSystemDebugControl` end-to-end and
returns `STATUS_DEBUGGER_INACTIVE` when no debugger endpoint exists. This
removes the 39 debugger-control status failures from the prior 87-failure
run; the remaining failures are unrelated NT information classes. Raw
evidence: `/home/nd/oxide/lane-scratch/B4161-system-debug-control/`.

## B4160 NT mapped-filename contract — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| ntdll:info | 87/1 | 0/1 | 2581 |

The mapped-image filename query now matches Wine for invalid/non-image
addresses and reports the required length before the undersized-header status.
The focused run dropped one failure from the prior 88-failure result; the
remaining failures are in unrelated NT information classes. Raw evidence:
`/home/nd/oxide/lane-scratch/B4160-mapped-filename-contract/`.

## B4208 GDI metafile path-routing trace — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 3/5 | 0/5 | 33862 |

The bounded ordinal trace confirms `StrokeAndFillPath` reaches the enhanced
metafile DC, but the owner reports no consumable closed path after `GetPath`
and the deliberately failing second `EndPath`. This identifies the remaining
failure as client-page/path-state synchronization, not missing ordinal routing.
Raw evidence: /home/nd/oxide/lane-scratch/B4208-gdi-metafile-trace/{baseline,oxide}/results.tsv.

## B4219 GDI metafile pending-path fix — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 2/5 | 0/5 | 33862 |

The canonical GDI owner now retains one-shot EMF path readiness separately
from the path-vector shadow. This fixes the EMF `StrokeAndFillPath` failure;
the remaining failures are outline-font `GetPath` and the EMF path count.
Raw evidence: /home/nd/oxide/lane-scratch/B4219-gdi-metafile-pending-path/{baseline,oxide}/results.tsv.

## B4217 GDI metafile raw-state opcode trace — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 3/5 | 0/5 | 33862 |

A trace of raw `SaveDC`/`RestoreDC` calls found no hidden state opcode on the
target HDC between `GetPath` and `StrokeAndFillPath`; the probe was discarded.
Raw evidence: /home/nd/oxide/lane-scratch/B4217-gdi-metafile-state-norm/{baseline,oxide}/results.tsv.

## B4215 GDI metafile closed-path shadow experiment — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 3/5 | 0/5 | 33862 |

Adding a one-shot closed-path shadow marker did not change the result and was
discarded. The remaining failures are still outline-font `GetPath`, the EMF
path count, and `StrokeAndFillPath`. Raw evidence:
/home/nd/oxide/lane-scratch/B4215-gdi-metafile-closed-ready/{baseline,oxide}/results.tsv.

## B4207 GDI pen priority validation rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:pen | 0/0 | 0/0 | 907 |

The pen priority row is fully green against the Wine baseline. Raw evidence:
/home/nd/oxide/lane-scratch/B4207-gdi-pen-rerun/{baseline,oxide}/results.tsv.

## B4206 GDI metafile owner-routing validation rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 3/5 | 0/5 | 33862 |

Moving the EMF decision into the canonical owner transaction did not change
the result. The remaining failures are still outline-font `GetPath` and EMF
path `StrokeAndFillPath`; that routing experiment was discarded. Raw evidence:
/home/nd/oxide/lane-scratch/B4206-gdi-metafile-owner-path/{baseline,oxide}/results.tsv.

## B4205 GDI metafile closed-path consume rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 3/5 | 0/5 | 33862 |

The closed EMF path is consumed without flattening before the client-side
stroke/fill record. The count is unchanged, leaving the outline-font `GetPath`
case and the EMF path `StrokeAndFillPath` case. Raw evidence:
/home/nd/oxide/lane-scratch/B4205-gdi-metafile-path-consume/{baseline,oxide}/results.tsv.

## B4204 GDI metafile parallelogram-blit rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 3/5 | 0/5 | 33862 |

`PlgBlt` now admits non-axis-aligned geometry on an enhanced-metafile DC for
client-side EMF recording. Raw evidence:
/home/nd/oxide/lane-scratch/B4204-gdi-metafile-plg/{baseline,oxide}/results.tsv.

## B4203 GDI metafile path-owner rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 4/5 | 0/5 | 33862 |

The EMF text admission fix remains effective. The remaining failures are the
outline-font `GetPath` case, the EMF path `StrokeAndFillPath` case, and
`PlgBlt`; the path-owner bypass is covered by the hosted GDI regression test.
Raw evidence: /home/nd/oxide/lane-scratch/B4203-gdi-metafile-path/{baseline,oxide}/results.tsv.

## B4202 GDI metafile text-admission rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 4/5 | 0/5 | 33862 |

Metafile `ExtTextOutW` now admits client-side EMF records instead of entering
the raster font backend. The six repeated text failures are gone. Raw
evidence: /home/nd/oxide/lane-scratch/B4202-gdi-metafile-text/{baseline,oxide}/results.tsv.

## B4201 GDI metafile priority rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 10/5 | 0/5 | 33862 |

Ten real failures remain: six `ExtTextOutW` recording calls, one EMF path
size/readback case, one `StrokeAndFillPath`, one `PlgBlt`, and one related
conversion check. The repeated first failure is `metafile.c:420`; this is now
the next actionable GDI drawing cluster. Raw evidence:
/home/nd/oxide/lane-scratch/B4201-gdi-metafile-rerun/{baseline,oxide}/results.tsv.

## B4200 GDI object validation rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:gdiobj | 2/0 | 0/2 | 170 |

Both Oxide failures are Wine `todo_wine` cases whose values now succeed:
the process id is reported correctly. No non-todo object failure remains.
Raw evidence: /home/nd/oxide/lane-scratch/B4200-gdi-gdiobj-rerun/{baseline,oxide}/results.tsv.

## B4198 GDI device-context priority rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:dc | 4/4 | 0/6 | 1658/1657 |

The four real failures are `DescribePixelFormat` on a memory DC. The kernel
`NtGdiDescribePixelFormat` ordinal is intentionally a zero-return stub in the
reference; the passing host result comes from Wine's OpenGL pixel-format
provider, which is absent in the Oxide image. The remaining differences are
TODO-only behavior. Raw evidence: /home/nd/oxide/lane-scratch/B4198-gdi-dc-rerun/{baseline,oxide}/results.tsv.

## B4197 GDI clipping validation rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:clipping | 3/0 | 0/3 | 129 |

All three Oxide failures are Wine `todo_wine` cases that now succeed: the
short RGNDATA buffer is rejected with `ERROR_INVALID_PARAMETER`, and the
truncated two-rectangle buffer is rejected while preserving `LastError`.
There are no non-todo clipping failures. Raw evidence:
/home/nd/oxide/lane-scratch/B4197-gdi-clipping-rerun/{baseline,oxide}/results.tsv.

## B4196 GDI path full-function cursor ownership rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 0/0 | 0/0 | 2152 |

The complete Wine path unit now matches baseline. Path recording preserves
native arc cubics, explicit PolylineTo/PolyBezier stroke boundaries, and the
recorded-path cursor across PolyPolygon followed by PolyBezierTo.
Raw evidence: /home/nd/oxide/lane-scratch/B4196-gdi-path-cursor-split/{baseline,oxide}/results.tsv.

## B4186 GDI path quadrant-split arc and AngleArc cursor rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 114/3 | 0/0 | 2052 |

The path recorder now follows the reference arc construction: one cubic per
ellipse quadrant, with ArcTo and AngleArc cursor updates kept out of the path
move state. `arcto_path` and `anglearc_path` pass; the remaining failures are
in `all_funcs_path`, primarily mixed PolyBezier/PolyPolygon path ordering.
Raw evidence: /home/nd/oxide/lane-scratch/B4186-gdi-path-anglearc-cursor/{baseline,oxide}/results.tsv.

## B4180 GDI generic polyline path-recording experiment — reverted — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 176/4 | 0/0 | 2013 |

Recording every internal pen polyline changed ArcTo and AngleArc flattened
samples into hundreds of line entries. The wiring was replaced with entry-point
path capture and the regression is retained only as negative evidence.
Raw evidence: /home/nd/oxide/lane-scratch/B4180-gdi-path-polyline-widen/{baseline,oxide}/results.tsv.

## B4178 GDI empty closed-path error rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 56/3 | 0/0 | 1855 |

Empty closed paths now preserve LastError on conversion refusal, while missing/open paths report `ERROR_CAN_NOT_COMPLETE`. The four B4177 wrong-error failures are gone. Raw evidence: /home/nd/oxide/lane-scratch/B4178-gdi-path-empty-errors/{baseline,oxide}/results.tsv.

## B4177 GDI path error-state and empty-path rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 60/3 | 0/0 | 1855 |

Path failures now report `ERROR_CAN_NOT_COMPLETE`, and empty closed FillPath/StrokeAndFillPath consume successfully. Raw evidence: /home/nd/oxide/lane-scratch/B4177-gdi-path-error-state/{baseline,oxide}/results.tsv.

## B4176 GDI PolyDraw consecutive-moveto rerun — 2026-12-13

Focused result from the full runner before its unrelated guest allocator fault:

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 76/15 | 0/0 | 1855 |

The consecutive-moveto PolyDraw mismatch is gone: the prior 79 failures included a path-size mismatch and two final-entry mismatches; this rerun has neither. The run reached 120/233 units, then the guest halted on a 13,474,656-byte allocation failure while starting a later user32 test, so it is not a complete-suite acceptance result. Raw evidence: /home/nd/oxide/lane-scratch/winetest/run/share/out/results-gdi32.tsv and /home/nd/oxide/lane-scratch/winetest/run/boot/uart.log.

## B4175 GDI PolyDraw rollback-cursor rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 79/12 | 0/0 | 1854 |

Invalid PolyDraw prefixes now retain admitted path points while restoring the DC cursor on failure. Raw evidence: /home/nd/oxide/lane-scratch/B4175-gdi-path-polydraw-rollback-cursor/{baseline,oxide}/results.tsv.

## B4174 GDI PolyDraw partial-prefix rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 92/12 | 0/0 | 1842 |

## B4173 GDI MoveToEx owner-projection rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 100/12 | 0/0 | 1839 |

## B4172 GDI close/restart cursor rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 107/12 | 0/0 | 1834 |

## B4171 GDI projected Begin/End path rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 109/12 | 0/0 | 1849 |

## B4170 GDI text projection import/export rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 110/12 | 0/0 | 1849 |

## B4169 GDI typed PolyDraw first recording rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 119/12 | 0/0 | 1849 |

## B4168 GDI advanced-mode degenerate-figure rerun — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---|---:|---:|
| gdi32:path | 88/12 | 0/0 | 1790 |

## Current full matrix snapshot

Warning: truncated output (original token count: 30731)
Total output lines: 1709

## B4167 GDI rectangle constructor experiment — 2026-12-13

Focused Wine 11.16 result (Oxide vs baseline):

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 296/12 | 0/1 | 1609 |

Allowing degenerate rectangles to record four points regressed the focused result from B4166's 228 failures to 296, so that experiment is reverted. Raw evidence: /home/nd/oxide/lane-scratch/B4167-gdi-path-rectangle-constructors/{baseline,oxide}/results.tsv.

## B4166 GDI path page-state sync — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:path | 228/12 | 0/1 | 1577 |

The page-state synchronization reduced the prior B4164 result from 298 failures to 228 by keeping the path arc direction aligned with the active DC attributes. Raw evidence: /home/nd/oxide/lane-scratch/B4166-gdi-path-page-sync/{baseline,oxide}/results.tsv.

## B4165 GDI PolyDraw recording branch — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo |
|---|---:|---:|
| gdi32:path | 319/4 | 0/1 |

The typed PolyDraw recording attempt regressed the focused path result and was reverted.

## B4164 GDI curve direction sync — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo |
|---|---:|---:|
| gdi32:path | 298/13 | 0/1 |

Arc-direction synchronization reduced the B4163 result; raw evidence: /home/nd/oxide/lane-scratch/B4164-gdi-path-arc-direction/{baseline,oxide}/results.tsv.

## B4163 GDI curve constructors — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo |
|---|---:|---:|
| gdi32:path | 423/4 | 0/1 |

Device-space curve constructor work reduced the earlier B4161 result; raw evidence: /home/nd/oxide/lane-scratch/B4163-gdi-path-curves/{baseline,oxide}/results.tsv.

## B4162 GDI path recording branch — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo |
|---|---:|---:|
| gdi32:path | 984/12 | 0/1 |

The explicit device-space recording attempt regressed the path suite and was reverted; raw evidence: /home/nd/oxide/lane-scratch/B4162-gdi-path-device-recording/{baseline,oxide}/results.tsv.

## Current full matrix snapshot

# B663 GDI realization-cache invalidation — 2026-12-15

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| gdi32:font | 28/76 | 0/107 | 112,971 / 116,640 |

After #8454, font-resource add/remove invalidates cached logical
realizations. The VDMX mutation sequence now passes; the focused lane dropped
270→28 failed checks. The next failure is the simulation-flags assertion at
`font.c:4422`. The 6 GiB guest completed the unit without a crash or timeout;
one OOM kill and one invalid Windows PE diagnostic remain. Raw evidence:
`/home/nd/oxide/lane-scratch/B663-gdi-font-cache-invalidation-6g`.

## B661 GDI canonical font-resource path — 2026-12-15

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| gdi32:font | 270/76 | 0/107 | 112,971 / 116,640 |

The canonical-path change was merged as #8453. It enabled temporary-font
coverage but did not change the VDMX failures, confirming that the remaining
problem was realization-cache lifetime rather than path spelling. The 6 GiB
guest completed the unit without a crash or timeout; one OOM kill and one
invalid Windows PE diagnostic were logged. Raw evidence:
`/home/nd/oxide/lane-scratch/B661-gdi-font-resource-canonical-6g`.

# Wine conformance matrix

Status: MEASURED 2026-12-13. Suite: Wine conformance tests (Wine version 11.16), x86_64 PE, per-unit timeout 180s, 1 modules in parallel. oxide = one headless gnome boot, native PE start; baseline = same build on host Linux (Xvfb). Raw logs: /home/nd/oxide/lane-scratch/B4166-gdi-path-page-sync.

## 1

Per module. Outcome per unit: pass = exit 0 + summary; fail = failed checks; crash = no parent summary or abnormal exit; timeout = per-unit deadline; not-run = never reached.

| Module | Units | oxide pass | fail | crash | timeout | not-run | oxide failed checks | base pass | fail | crash | timeout | base failed checks | oxide pass % | base pass % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| gdi32 | 1 | 0 | 1 | 0 | 0 | 0 | 228 | 1 | 0 | 0 | 0 | 0 | 0% | 100% |
| **total** | 1 | 0 | 1 | 0 | 0 | 0 | 228 | 1 | 0 | 0 | 0 | 0 | 0% | 100% |

Checks executed: oxide 1577 / baseline 2152.

Oxide reported 0 skips and 0 successful exits with zero checks.

Baseline reported 0 skips and 0 successful exits with zero checks.

## 2

Oxide-only failures, ranked (1 units; lost units first, then by excess failed checks; top 60).

| # | Unit | oxide | base | +failed checks | files (+fails) | first oxide failure |
|---|---|---|---|---|---|---|
| 1 | gdi32:path | fail | pass | 228 | path.c:228 | path.c:74: Test failed: WidenPath failed error 203 |

## 3

Oxide-only units per module.

| Module | lost (crash/timeout/not-run) | failing | units |
|---|---|---|---|
| gdi32 | 0 | 1 | path(fail) |

## Acceptance failures

Includes failures shared with stock Wine and empty runtime tests. Generated packing tests use compile-time assertions and must return clean summaries on both systems.

| Unit | Oxide | Stock Wine | Oxide checks | Skipped |
|---|---|---|---|---|
| gdi32:path | fail | pass | 1577 | 0 |
## B4161 GDI path device-space investigation — 2026-12-13

Focused Wine 11.16 result (Oxide vs baseline):

| unit | oxide failed/todo | baseline failed/todo |
|---|---:|---:|
| gdi32:path | 202/4 | 0/1 |

The attempted path-recording coordinate conversion passed 36/36 IPC path tests but did not reduce the Wine failure count; the conversion was reverted pending a complete fix for mixed logical/device callers. Raw evidence: /home/nd/oxide/lane-scratch/B4161-gdi-path-device-map/{baseline,oxide}/results.tsv.

## B4160 GDI priority rerun — 2026-12-13

Focused Wine 11.16 result (Oxide vs baseline):

| unit | oxide failed/todo | baseline failed/todo |
|---|---:|---:|
| gdi32:clipping | 3/12 | 0/1 |
| gdi32:dc | 4/5 | 0/0 |
| gdi32:gdiobj | 2/2 | 0/0 |
| gdi32:mapping | 0/3 | 0/0 |
| gdi32:metafile | 13/4 | 0/0 |
| gdi32:path | 202/3 | 0/0 |
| gdi32:pen | 0/2 | 0/0 |

Raw evidence: /home/nd/oxide/lane-scratch/B4160-gdi-priority/{baseline,oxide}/results.tsv.

# B4159 GDI DCE resize follow-up — 2026-12-13

Focused Wine 11.16 result: the active private/class DC resize case now reports the new 200x200 client clip (the prior dce.c:482 stale 50x50 failure is gone). The transformed ScrollWindow case remains failing at dce.c:603; Oxide reports 2 failed checks / 6 todo checks in user32:dce versus baseline 0 failed / 1 todo. Raw evidence: /home/nd/oxide/lane-scratch/B4159-dce-final4/{baseline,oxide}/results.tsv and oxide/logs/user32/dce.log.

## B4158 MUI resource rerun, 2026-12-13

The focused `kernel32:resource` rerun now passes the previously blocking MUI path. Stock Wine passed the matched unit (`0` failures, `1` todo); Oxide passed with `0` failures and `12` todos in `mui-rerun11`, exiting normally with `0x00000000`. The root cause was the generated resource PE declaring a `SizeOfHeaders` shorter than its present section table; PE admission now maps the actual header extent through that table. The request-69 private server gate and image-resource policy remain covered for the separate private route.

Raw evidence: `/home/nd/oxide/lane-scratch/B4158/mui-rerun11/{baseline,oxide}/results.tsv` and `oxide/logs/kernel32/resource.log`.

# KI-1874 loader admission probe, 2026-12-12

The focused `loader_admission` PE probe passed on both sides: Oxide 12/12 and
stock Wine 12/12. A valid generated AMD64 DLL succeeded through both
`NtCreateSection(SEC_IMAGE)` and `LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES)`,
including the reference test's move-to-long-name, `GetShortPathNameA`, and
`LoadLibraryA(short_path)` sequence. The malformed-file case returned Win32
error 193 on both sides; stock returned `STATUS_INVALID_IMAGE_NOT_MZ` and
Oxide returned `STATUS_INVALID_IMAGE_FORMAT`, which are distinct NT statuses
with the same DOS error. An empty `LOAD_LIBRARY_AS_DATAFILE` also returned
`ERROR_FILE_INVALID` (1006) on both. The recorded KI-1874 valid-image
`kernel32:loader` failure therefore is not generic image admission,
short-name resolution, or the empty-datafile path; it remains a
runtime-loader/test-fixture issue requiring isolation from the other loader
cases.

Raw logs: ../lane-scratch/B4158/ki1874-empty-datafile/{baseline,oxide}/logs/probe/loader_admission.log.

## B4158 PE resource-directory extent, 2026-12-12

The shared PE directory reader previously rejected a resource directory whose
declared extent exactly filled its mapped section. The reference resource
writer emits that valid layout. `pe` now admits the full-span case; the
positive-control test fails with the old strict boundary, and the complete
hosted PE suite passes 138/138. Both kernel target checks pass. This repairs
resource discovery input without claiming the full `kernel32:resource` unit,
which still needs a matched guest run.

The retained B4119 `msi_profile` comparison independently passed the generic
version-resource rewrite on both sides: `BeginUpdateResource`, `UpdateResource`
for `RT_VERSION`, `EndUpdateResource`, raw file-byte verification, and the
version-info reread all reported zero failures. Raw logs:
`../lane-scratch/B4119/boot3/{baseline,oxide}/logs/probe/msi_profile.log`.

Evidence: `cargo test -p pe --lib` (138 passed),
`cargo run -q -p xtask -- kernel --arch x86_64 --check`, and the same command
for `aarch64`.

## B4158 foreign-machine resource views, 2026-12-12

The retained B4139 `kernel32:resource` run shows the core resource rewrite
checks passing before the late MUI cases; the remaining Oxide failures are
`GetFileMUIInfo` returning Win32 error 193 and then the unit crashing. Wine's
MUI implementation loads its generated I386 PE with
`LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE`, which maps it as
`PAGE_READONLY | SEC_IMAGE`. Oxide previously applied the executable-image
machine-mismatch status to that read-only view, so the resource module could
not be opened. The NT image-view policy now permits foreign-machine,
non-executable resource views while retaining the mismatch for executable
views. The hosted syscall policy test passes 14/14, and both kernel target

checks pass.

This narrows the next guest priority to rerunning the MUI tail and then
isolating the independent `kernel32:module` and `kernel32:loader` failures;
it does not close KI-1874 yet. Raw retained logs:
`../lane-scratch/B4139/wine/{baseline,oxide}/logs/kernel32/resource.log`.

# Wine conformance matrix

## B4158 NT module information, 2026-12-12

The focused module_info PE probe ran through the existing stock-Wine/Oxide
comparison harness with one serial x86_64 guest. Both sides passed all
portable checks: Oxide 22/22 and stock Wine 32/32 for
SystemModuleInformation (11) and SystemModuleInformationEx (77). The probe
checked size queries, short-buffer STATUS_INFO_LENGTH_MISMATCH, exact
buffers, fixed-record bounds, extended links and the zero-offset terminator.
The broader ntdll:info unit still crashed before reaching this class at
info.c:686 (TebBaseAddress for winedevice.exe), so KI-1170 is validated by
the focused probe rather than that unit.

Raw logs: ../lane-scratch/B4158/{module-info2,ntdll-info}.

## B4157 Metafile clipping and pattern brushes, 2026-12-12

Oxide x64 GNOME KVM at 9cbb5f987 passed 24/30 selected units across
3,970,363 checks. Stock Wine 11.16 passed 30/30 across 3,970,365 checks.
Both finished without crashes or timeouts. Both passed all 29 clip_map
and 66 brush_info checks. The other 26 units outside those probes,
clipping and metafile matched B4156 on check, skip and failure counts.

The first launcher exited early. The guest completed all 29 units before
manual QMP shutdown. The final 30-unit run shut down automatically.
Metafile failures fell from 31 to 24 after region import and to 13 after
brush export. KI-2058 tracks text, path and PlgBlt. Across all units Wine
reported 17 ordinary failures and 14 unexpected successes in todo_wine
blocks. The only new location was a successful short-header error check
at clipping.c:231 (KI-2383). No ordinary failure locations were added.

See `../lane-scratch/B4157/vm2.md`, `summary.txt` and `vm2/oxide/logs`.
Next isolate ntdll:info and the loader failures under the P0 foundation
plan before resuming graphics work.

## B4156 DC restoration and enhanced metafile bounds, 2026-12-12

Oxide x64 GNOME KVM at a2ae7fc5c passed 23/29 selected units across
3,970,269 checks. Stock Wine 11.16 passed 29/29 across 3,970,288 checks.
Both finished without crashes or timeouts and passed all 87 dc_restore
checks for nested saves and the final EMF header. The other 27 existing
units matched B4155 on check, skip and failure counts. No new failing

locations appeared.

The first boot cleared two shared state failures. The final boot also
recorded line, rectangle and pixel bounds, bringing metafile from 62 to 31
ordinary failures. Of the 48 reports, 13 are successful todo_wine checks.
The remaining 35 ordinary failures are 31 metafile (KI-2058), two user32
dce (KI-2398) and two dc pixel formats (KI-2395).

Next check text and path capture, then clip playback. GetPath after text
returns zero points (metafile.c line 8761) and the mixed path has 12 of
112 expected points. Pattern brushes and PlgBlt also need work.
Evidence in `../lane-scratch/B4156/{vm,vm2,vm2.md,final.sha256,verify.py,summary.txt}`.
Hosted checks passed across IPC (2,031), syscalls (3,729) and six related
lease, paint, pen, output and Windows surface suites (193).

## B4155 Shared GDI objects, 2026-12-12

Oxide x64 passed 22/28 selected units across 3,970,182 checks. Stock Wine
11.16 passed all 28 across 3,970,201 checks. Neither crashed or timed out.
Both passed all 419 checks in the new gdi_lifetime PE probe. All 26
unchanged units matched B4154 on check, skip and failure counts.

KI-2396 cleared 17 ordinary gdiobj failures. Two process ID checks now
succeed inside todo_wine at gdiobj.c lines 434 and 446. The harness still
counts these. Across the suite 13 of 79 reports are unexpected successes.
Of the 66 ordinary failures, 62 are in metafile (KI-2058), two in user32
dce (KI-2398) and two in dc pixel formats (KI-2395, depends on KI-1478).
Start with EMF background and polygon fill state at metafile.c lines 754–755.

The kernel checks live slots directly when filtering a handle snapshot.
At 4,096 pens the median removed-set calculation fell from 360,665 ns to
3,620 ns over 17 runs. This measures only that calculation. The existing
seven-bit generation can repeat after 127 reuses of a slot for the same type.
See `../lane-scratch/B4155/{vm2,result2.md,verify.py,compare.rs,compare.log,apps}`.

## B4154 Device contexts and class DC lifetime, 2026-12-12

The final Oxide x64 GNOME KVM run completed 3,969,763 checks with 21/27
units passing. Stock Wine 11.16 passed 27/27 across 3,969,782 checks.
Both finished without crashes or timeouts. The third boot reused the second
boot's stock results for the same 15 upstream units and 12 PE probes.
See `../lane-scratch/B4154/{vm,vm2,vm3,result3.md,verify.py,summary.txt}`.

| Unit | Ordinary failures | Successful todo_wine assertions | Remaining work |
|---|---:|---:|---|
| gdi32:dc | 2 | 2 | WGL pixel formats, KI-2395 and KI-1478 |
| user32:dce | 2 | 0 | Resize during paint and ScrollWindow viewport, KI-2398 |
| gdi32:metafile | 62 | 0 | EMF recording and state restoration, KI-2058 |
| gdi32:gdiobj | 17 | 1 | Object records and UnrealizeObject, KI-2396 |
| gdi32:bitmap | 0 | 7 | Fixed D3DKMT selection |

| gdi32:clipping | 0 | 2 | Verify short-header last error, KI-2383 |
| Total | 83 | 12 | 95 raw Wine failures |

Ordinary gdi32:dc failures fell from 14 to 3 to 2. The 23 other F1691
units retained their check, skip and failure counts and failure locations.
The second boot added user32:dce, gdi32:metafile and display_dc. The
third boot cleared 21 of 23 DCE failures with the other 26 units unchanged.
The new display_dc probe passed 27/27 on both systems, including class
reuse, unregistration and gamma readback. Hosted checks covered actual
frame bytes. Gamma is applied to the process's virtual GDI output only.
Hardware and other processes' displays are outside this implementation.
No games or Office applications were launched in this run.

## F1691 Memory-backed device contexts, 2026-12-12

Stock Wine 11.16 passed 24/24 units across 3,935,681 checks. Oxide x64
GNOME KVM passed 20/24 across 3,935,677. Both finished without crashes
or timeouts. The new memory_dc PE probe passed 26/26 on both, including
cross-page rows, padding, direct access, indexed color and lifetime.
See `../lane-scratch/F1691/{vm,result.md,verify.py,groups.py}`.

KI-2397 cleared all 108 ordinary bitmap failures. Oxide reached 1,549,035
bitmap checks. Wine still reports seven failures at bitmap.c:6008 because
the Windows assertion that a replacement bitmap must be rejected succeeds
inside todo_wine. The original 22 other units matched B4153 on totals,
skips and failure locations. The remaining 34 reports are 14 DC failures
(KI-2395), 18 object failures (KI-2396) and two unexpected successes
in clipping (KI-2383). Check clipping last-error behavior independently.

The current path pins writable base pages. Fragmented buffers use the
kernel page-list allocator, which unmaps pages without recycling the VA
range. Repeated large mappings, huge pages and concurrent access need
further validation before making performance or scaling claims.

## B4153 Readback, alpha, stretches and gradients, 2026-12-12

Repeated B4152 with all 13 Wine units and 10 PE probes unchanged. Stock
Wine 11.16 passed 23/23 units across 3,935,655 parent checks. Oxide x64
GNOME passed 19/23 across 3,933,006. Both finished without crashes or
timeouts. See `../lane-scratch/B4153/{vm2,result2.md,verify.py,groups.py}`.
The final boot reused the stock run from the first B4153 build.

| gdi32:bitmap failures | B4152 | B4153 first boot | B4153 final |
|---|---:|---:|---:|
| GetDIBits and selected DDBs | 37 | 0 | 0 |
| AlphaBlend | 21 | 2 | 0 |
| StretchBlt and StretchDIBits | 9 | 0 | 0 |
| GradientFill | 8 | 2 | 0 |
| Creation and metadata | 3 | 0 | 0 |
| D3DKMTCreateDCFromMemory | 108 | 108 | 108 |

| Total | 186 | 112 | 108 |

KI-2394 cleared. The final build distinguishes reversed viewports from
negative caller sizes and reports visible degenerate triangles while
drawing the other shapes. The only remaining bitmap failures are KI-2397.
Oxide reached 1,546,390 bitmap checks versus 1,549,034 on stock. Confirm
coverage again once the missing DC creation path succeeds. The other
22 units kept their previous check, skip and failure counts. No new
failing locations appeared. The remaining units with differences are dc
(14), gdiobj (18) and clipping (2 unexpected successes).

Hosted checks passed 2,017 IPC, 1,879 NT, 102 pen and call surface, and
27 editor paint and GDI output tests. The first B4153 build's hosted
`alpha_cost.rs` compared a full source snapshot allocation of 8,294,400
bytes with 1,152 total allocated by AlphaBlend for a 16 by 16 rectangle
from a 1920 by 1080 DC. All 256 pixels matched. This measures allocation
for an opaque copy, with no frame-rate claim.

## B4152 Bitmap headers, compressed writes and partial rows, 2026-12-12

Combined both B4151 runs with the new 37-check `dib_transfer` probe.
Oxide x64 GNOME passed 19 of 23 units across 3,933,006 parent checks.
Stock Wine 11.16 passed 23 of 23 across 3,935,655. Both completed.
See `../lane-scratch/B4152/{vm2,result2.md,verify.py,groups.py}`.
Both runs used the same stock baseline and probes. During the final run
the host runner exited. The same guest finished all 23 units, wrote DONE
and powered off after reconnect. Serial capture has a gap. The per-unit
logs and results were complete.

| gdi32:bitmap failures | B4151 | B4152 first boot | B4152 final |
|---|---:|---:|---:|
| Core header and format checks | 787 | 3 | 0 |
| GetDIBits scan lines | 323 | 0 | 0 |
| SetDIBitsToDevice partial rows | 1,540 | 0 | 0 |
| RLE4 and RLE8 transfer cases | 74 | 2 | 0 |
| D3DKMTCreateDCFromMemory | 108 | 108 | 108 |
| Other bitmap operations | 78 | 78 | 78 |
| Total | 2,910 | 191 | 186 |

The first boot exposed a new failure at bitmap.c:5730. The final build
reports ERROR_INVALID_PARAMETER on invalid compressed writes at both
5105 and 5730. No new failure locations or increases by line remained.
Oxide ran 1,546,390 bitmap checks versus 1,549,034 on stock. Differences in
branch coverage remain. The other 21 prior units kept their exact counts,
including clipping (2 unexpected successes), dc (14 failures) and gdiobj
(18 failures). All ten probes passed.

KI-2394 still covers GetDIBits and selected DDBs (37), alpha blend (21),
stretch (9), gradient (8) and bitmap creation or metadata (3). KI-2397
tracks the 108 memory DC failures separately. Check storage ownership

and destruction before adding D3DKMT entry points.

Hosted checks passed 2,012 IPC, 1,879 NT, 102 pen and call surface, and
27 editor paint and GDI output tests. The hosted `band_cost.rs` checked
matching bytes with full and band-sized buffers for 1, 8, 64 and 1,080
rows of a 1920 by 1080 32-bit image. One row requires 7,680 bytes of
output storage versus 8,294,400 for the full image.

## B4151 Monochrome transfers and brush conversion, 2026-12-12

Repeat B4150 with `gdi32:brush` and probes `mono_copy,brush_convert`.
Oxide x64 GNOME and stock Wine 11.16 each ran 2,384,757 parent checks
across ten unchanged Wine units and nine probes. Oxide passed 18/19 units
and stock passed 19/19. Neither crashed or timed out. See
`../lane-scratch/B4151/{vm2,result2.md}`.

| DIB failures by operation | B4150 | B4151 vm | B4151 vm2 |
|---|---:|---:|---:|
| BitBlt to a monochrome DDB | 12 | 0 | 0 |
| BitBlt from a monochrome DDB | 3 | 0 | 0 |
| StretchDIBits to a monochrome DDB | 2 | 0 | 0 |
| DIB pattern brushes | 5 | 5 | 0 |
| 1-bit Colors | 1 | 1 | 0 |
| Total failures in 2,369,703 checks | 23 | 6 | 0 |

KI-2167 cleared with no new failures in the compared units. The DIB
summary still has 44 Wine TODOs. All 699 brush checks passed. Clipping
still reports two unexpected successes for rejecting short buffers at
lines 229 and 271. Check last error separately under KI-2383.

The 27 monochrome and 37 brush checks read back raw storage on both
systems. Key on the source background for BitBlt and default white for
StretchDIBits. Preserve DIB indices and matching RGB555 words. Map direct
patterns through the same RGB555 palette cells as direct bitmap copies.
A one-bit section compares the original foreground and background tags
after checking for an exact table color.

Hosted allocation check in `../lane-scratch/B4151/copy_cost.rs` compared
the full source raster plus blt_raster with BitBlt for 16×16 pixels from
a 512×512 32-bit bitmap into a monochrome bitmap. The same output needed
1,152 allocated bytes per call versus 1,048,704 across two 20-call runs.
This measures allocations in the hosted copy path only.

A separate boot of the same build ran three more units. See
`../lane-scratch/B4151/{vm3,result3.md}`. Stock passed all three.
All three finished on Oxide. The different parent counts need follow-up.

| GDI32 unit | Oxide checks | Failures | Stock checks | Issues |
|---|---:|---:|---:|---|
| bitmap | 1,545,381 | 2,910 | 1,549,034 | KI-2392 through KI-2394 |

| dc | 1,652 | 14 | 1,657 | KI-2395 |
| gdiobj | 170 | 18 | 170 | KI-2396 |

At bitmap.c line 964, 260 zero-line GetDIBits calls with zero depth and
JPEG or PNG compression succeeded. Lines 1042 and 1047 each account for
260 rejected RLE4 and RLE8 writes with an image size supplied. Start
with header validation, then separately test decoding and coverage.
The dc unit skipped four printer checks on each system.

## B4150 Geometric pen brushes, 2026-12-12

Repeat B4149 with `pen_brush` added to the probes. One x64 GNOME VM and
stock Wine 11.16 each ran 2,383,994 parent checks across nine unchanged
Wine units and seven probes. Oxide passed 14/16 units and stock passed
16/16. Neither crashed or timed out. See `../lane-scratch/B4150/{vm3,result3.md}`.

| DIB failures by operation | B4149 | B4150 |
|---|---:|---:|
| Wide brushed pens | 13 | 0 |
| Dashed wide brushed pens | 13 | 0 |
| BitBlt to a monochrome DDB | 12 | 12 |
| BitBlt from a monochrome DDB | 3 | 3 |
| DIB pattern brushes | 5 | 5 |
| StretchDIBits to a monochrome DDB | 2 | 2 |
| 1-bit Colors | 1 | 1 |
| Total failures in 2,369,703 checks | 49 | 23 |

No new failures by unit, operation and format. Clipping still reports two
unexpected successes. KI-2140 progressed from 49 DIB failures with brush
ownership alone to 36 with one-pixel dash spacing and transparent dash
gaps. Reading the same client DC snapshot for Polyline and LineTo cleared
the other 13. The 116-check probe compares strokes against PatBlt after
bitmap deletion, color and origin changes, and a background mode change.
Both runs pass. After changing a selected diagonal hatch to transparent,
Oxide painted 43 of 168 pixels and preserved the gaps. Wine painted all
168 in both the pen and fill. Check that difference on Windows before
claiming exact parity. Performance has no measured baseline here.

## B4149 Gradient spans and indexed bitmap conversion, 2026-12-12

Repeat B4148 with `WINETEST_PROBES=gradient_draw,text_coverage,palette_draw,draw_map,clip_map,blit_map`.
One x64 GNOME VM and stock Wine 11.16 each ran 2,383,878 parent checks
across nine unchanged Wine units and six probes. Logs and report live in
`../lane-scratch/B4149/{vm,result.md}`. Oxide passed 13/15 units and
stock passed 15/15. Both passed the 32 new raw pixel checks and the
93 text checks. The two unexpected clipping successes remain at 229 and
271. No crashes or timeouts.

| DIB failures by operation | B4148 | B4149 |
|---|---:|---:|

| GradientFill, eight direct-color formats | 16 | 0 |
| AlphaBlend to 4/8-bit palettes | 19 | 0 |
| BitBlt from direct color to 8-bit palettes | 16 | 0 |
| Wide brushed pens, solid and dashed | 26 | 26 |
| BitBlt to a monochrome DDB | 12 | 12 |
| BitBlt from a monochrome DDB | 3 | 3 |
| DIB pattern brushes | 5 | 5 |
| StretchDIBits to a monochrome DDB | 2 | 2 |
| 1-bit Colors | 1 | 1 |
| Total failures in 2,369,703 checks | 100 | 49 |

Compared by operation and destination format against B4148 vm3, no
new failures. KI-2390 covers full-width interpolation, clipped half-open
spans, dithering and alpha storage. KI-2391 covers RGB555 cell lookup for
bulk conversions and cache lifetime. The two existing hosted triangle
assertions on excluded right and bottom endpoints now check exclusion
and neighboring interior values. Six vertex permutations agree with the
independent area calculation. Next address KI-2140 and KI-2167.

Hosted tests passed 1,993 IPC, 1,879 NT syscall, 9 pen and 93 Windows
call surface checks. No timing benchmark, ARM boot, Office or game run.

## B4148 Native glyph coverage and font argument widths, 2026-12-12

Repeat B4147 with `WINETEST_PROBES=text_coverage,palette_draw,draw_map,clip_map,blit_map`.
The same nine Wine units and five probes ran on x64 Oxide GNOME and
stock Wine 11.16 under Xvfb. Logs live in `../lane-scratch/B4148/{vm,vm2,vm3}`
with `result.md`, `result2.md` and `result3.md` in their parent.

The first boot passed all 49 single-glyph checks with 150 DIB failures.
The second also passed overlapping monochrome glyphs. Its first ANSI
outline size query returned GDI_ERROR. Stock Wine reproduced the probe's
incorrect assumption that a run width equals the sum of rounded glyph
advances (42 versus 43 pixels). The final probe compares ANSI and Unicode
measurements and separately checks every pixel against the glyph records.
No Wine test changed.

The x64 caller writes four bytes for the fifth argument of
`NtGdiGetGlyphOutline`. Checking eight bytes rejected valid calls before
the font callback. Hosted tests reproduced the rejection with nonzero
upper bits and still reject oversized DWORD and SIZE_T inputs.
The native renderer combines binary outlines before overprinting, clips
a byte mask in place and passes a 24-byte paint header. The previous
transparent tile used four bytes per pixel. No throughput benchmark.

Final VM and stock each executed 2,383,846 parent checks. Oxide passed
12/14 units and stock passed 14/14. Both passed 93/93 text probe checks.
The 2,369,703-check DIB unit dropped from 150 to 100 failures. Only the
two text comparisons changed, each from 25 to zero (KI-2386). The 100
graphics hashes and two clipping successes inside todo remain. The probe

checks internal glyph consistency. Its sample run measured 43 pixels on
Oxide and 42 on stock, so exact cross-system font metrics remain open
(KI-2364).

Hosted checks passed 1,985 IPC, 1,879 NT syscall, 40 client ABI, 9 pen,
91 Windows call surface, 30 raster and 162 runtime tests, including the
source-built ntdll thread test. No Office or gameplay run in this change.

## B4147 Palette colors and bitmap storage, 2026-12-12

Repeat B4146 with `WINETEST_PROBES=palette_draw,draw_map,clip_map,blit_map`
and the same nine Wine units. Logs and reports live in
`../lane-scratch/B4147/{vm,vm2,result.md,result2.md}`. Both x64 GNOME boots
passed 11/13 units. Stock Wine passed 13/13. The final run executed
2,383,769 checks on Oxide and 2,383,770 on stock Wine. The table uses
parent summaries. The cursoricon child counted 8 versus 9 checks (KI-2389).

| Unit | B4146 failures | First failures | Final failures | Stock failures | Final Oxide checks |
|---|---:|---:|---:|---:|---:|
| windowscodecs:bitmap | 0 | 0 | 0 | 0 | 659 |
| user32:cursoricon | 0 | 0 | 0 | 0 | 5225 |
| user32:dialog | 0 | 0 | 0 | 0 | 1006 |
| oleaut32:olepicture | 0 | 0 | 0 | 0 | 3907 |
| gdi32:clipping | 2 | 2 | 2 | 0 | 129 |
| gdi32:dib | 266 | 236 | 150 | 0 | 2369703 |
| gdi32:mapping | 0 | 0 | 0 | 0 | 477 |
| gdi32:palette | 0 | 0 | 0 | 0 | 1618 |
| gdi32:pen | 0 | 0 | 0 | 0 | 907 |
| probe:palette_draw | unrun | 0 | 0 | 0 | 35 |
| probe:draw_map | 0 | 0 | 0 | 0 | 45 |
| probe:clip_map | 0 | 0 | 0 | 0 | 18 |
| probe:blit_map | 0 | 0 | 0 | 0 | 24 |

The first boot verified 23 palette checks. The second added 12 for
SetPixel with XOR and hatched brushes. Selected pens and brushes follow
palette changes, including DC stock objects (KI-2169). All five flood fill
return failures and two unexpected DDB successes cleared (KI-2387).
The packed 10-bit channel encoding fix (KI-2388) aligned the stored byte
to the high end of the mask. Across both changes r10g10b10 hash failures
fell from 64 to 5. No new failing format and operation pair appeared.

DIB failures fell from 266 to 236 to 150 with the same 2,369,703 checks.
SetPixel (16), PALETTEINDEX (13), flood fill (12) and RTL (1) hashes
all cleared. Colors fell from 14 to one on the 1-bit DIB. The remaining
100 drawing hashes include 26 wide brushed pen cases (KI-2140), 16
gradients and 12 monochrome destination blits (KI-2167). Check gradient
channel precision before quantization and alpha handling. The other 50
failures compare text pixels (KI-2386). Clipping still reports two
unexpected successes. Track the short header last error under KI-2383.


Hosted runs passed 1,979 IPC tests, 1,877 syscall tests filtered by
`nt_`, 40 client ABI tests, 9 pen integration checks and 91 Windows
call surface tests. No Office or gameplay run in this change.

## B4146 Mapped drawing and extended pens, 2026-12-12

The second x64 GNOME boot passed 10 of 12 units. Both runtimes ran
2,383,735 checks. Stock Wine passed all 12 units. The first boot covered
11 units and 41 drawing checks. The second added gdi32:dib, excluded
invalid pixel reads from glyph detection and checked mirrored PaintRgn.

Repeat B4145 with `WINETEST_PROBES=draw_map,clip_map,blit_map` and append
`gdi32:pen,gdi32:dib` to the unit list. Reports and logs are in
`../lane-scratch/B4146/{result.md,result2.md,vm,guest2}`.

| Unit | First failures | Final failures | Stock failures | Final Oxide checks |
|---|---:|---:|---:|---:|
| windowscodecs:bitmap | 0 | 0 | 0 | 659 |
| user32:cursoricon | 0 | 0 | 0 | 5225 |
| user32:dialog | 0 | 0 | 0 | 1006 |
| oleaut32:olepicture | 0 | 0 | 0 | 3907 |
| gdi32:clipping | 2 | 2 | 0 | 129 |
| gdi32:dib | unrun | 266 | 0 | 2369703 |
| gdi32:mapping | 0 | 0 | 0 | 477 |
| gdi32:palette | 0 | 0 | 0 | 1618 |
| gdi32:pen | 69 | 0 | 0 | 907 |
| probe:draw_map | 0 | 0 | 0 | 45 |
| probe:clip_map | 0 | 0 | 0 | 18 |
| probe:blit_map | 0 | 0 | 0 | 24 |

The pen failures were invalid request handling and undefined brush styles
(KI-2384). The drawing probe checks scaled fills, strokes, current position,
glyph presence, opaque backgrounds, mirrored regions and world transforms
(KI-2004, KI-2168). Advanced glyph transforms remain in KI-2385.

Compared with B4083 boot 1, dib.c:1426 bounds failures fell from 16 to
zero. RTL hash failures fell from 14 to one on r10g10b10. That case is
among 209 remaining drawing hashes at line 1462 (KI-2167). There are
50 text comparisons (KI-2386), five flood fill failures and two unexpected
successes in flood fill todo blocks (KI-2387). The two clipping counts
are unchanged unexpected successes at clipping.c:229 and 271. The short
header last error remains open in KI-2383.

Hosted tests passed for 621 GDI, 39 client ABI, 82 syscall and 91
Windows call surface checks. This run did not launch Office or games.

## B4145 GDI clipping and region transforms, 2026-12-12

The x64 GNOME guest ran native Wine 11.16 PE units and probes. Stock Wine
ran the same binaries under Xvfb. The report and raw logs are under

`../lane-scratch/B4145/{result.md,vm}`. Repeat B4144 with
`WINETEST_PROBES=clip_map,blit_map` and the same seven Wine units.

| Unit | B4144 failures | Final failures | Stock failures | Final Oxide checks |
|---|---:|---:|---:|---:|
| gdi32:mapping | 8 | 0 | 0 | 477 |
| gdi32:clipping | 5 | 2 | 0 | 129 |
| probe:clip_map | unrun | 0 | 0 | 18 |
| probe:blit_map | 0 | 0 | 0 | 24 |
| gdi32:palette | 0 | 0 | 0 | 1618 |
| oleaut32:olepicture | 0 | 0 | 0 | 3907 |
| user32:cursoricon | 0 | 0 | 0 | 5225 |
| user32:dialog | 0 | 0 | 0 | 1006 |
| windowscodecs:bitmap | 0 | 0 | 0 | 659 |

The clipping unit exited 2. Both counted failures were successful assertions
in Wine todo blocks at clipping.c lines 229 and 271. Oxide rejected a short
header and a short rectangle array. Keep those bounds checks. The header
case at line 231 still leaves last error unchanged (KI-2383). The transformed
region now runs the seven additional checks that stock Wine runs. All main
summaries reported zero skips. Hosted runs passed 615 GDI and 53 syscall
tests. KI-2381, KI-2382 and KI-0494 are fixed by 2bd07537f.

## B4144 GDI raster mapping, 2026-12-12

Two native x64 GNOME boots compared Wine 11.16 PE tests with stock Wine
under Xvfb. See `../lane-scratch/B4144/{vm,vm2,result.md,result2.md}`.
The final run used `WINETEST_PROBES=blit_map` and
`WINETEST_UNITS=windowscodecs:bitmap,user32:cursoricon,user32:dialog,oleaut32:olepicture,gdi32:palette,gdi32:mapping,gdi32:clipping`.

| Unit | First failures | Final failures | Final stock failures | Final Oxide checks |
|---|---:|---:|---:|---:|
| oleaut32:olepicture | 1 | 0 | 0 | 3907 |
| probe:blit_map | 10* | 0 | 0 | 24 |
| user32:cursoricon | 0 | 0 | 0 | 5225 |
| user32:dialog | 0 | 0 | 0 | 1006 |
| windowscodecs:bitmap | 0 | 0 | 0 | 659 |
| gdi32:palette | 0 | 0 | 0 | 1618 |
| gdi32:mapping | unrun | 8 | 0 | 477 |
| gdi32:clipping | unrun | 5 | 0 | 122 |

The initial probe reversed red and blue in one expected untouched pixel.
Both systems failed that assertion. The other nine failures were specific
to Oxide. Both systems passed the corrected probe. The unchanged upstream
OLE test now renders the icon at (5,5), closing KI-2056. The cursor unit
retains six extra bitmap color todos (KI-2380).

All eight mapping failures concern RTL clip state (KI-2381). Clipping
includes two unexpected successes inside Wine todos, two failed region
checks around ExtCreateRegion (KI-0494), and incorrect default memory DC

bounds (KI-2382). Stock clipping executed 129 checks. All final main
summaries reported zero skips. Hosted checks passed for 613 GDI cases,
22 client cases including pinned C headers, and 30 syscall cases.

## B4143 USER32 thread cursors, 2026-12-12

Two native x64 GNOME guest runs used Wine 11.16 PE tests and the matching
stock Wine Xvfb baseline. The second boot includes the foreground cursor
change and the palette test. Reports and logs are under
`../lane-scratch/B4143/{result.md,result2.md,vm,vm2}`.

| Unit | Prior failures | Final failures | Stock failures | Final main checks |
|---|---:|---:|---:|---:|
| user32:cursoricon | 21 | 0 | 0 | 5225 |
| user32:dialog | 0 | 0 | 0 | 1006 |
| windowscodecs:bitmap | 0 | 0 | 0 | 659 |
| gdi32:palette | 0 | 0 | 0 | 1618 |
| oleaut32:olepicture | 1 | 1 | 0 | 3907 |

The main cursoricon summary has 31 Wine todos on Oxide and 25 on stock
Wine. KI-2380 tracks the six extra bitmap scaling differences. KI-1800
remains open for keyboard state and caret sharing. The OLE pixel at (5,5)
is unchanged at olepicture.c line 991 (KI-2056). Check the source DC
transform in KI-2004 before changing icon objects. All five main summaries
report zero skips. Hosted tests passed for 800 window cases and 19 cursor
and input syscall cases.

## B4142 USER32 icon and window handles, 2026-12-12

Run `make winetest-x86 WINETEST_MODULES=windowscodecs,user32,oleaut32 WINETEST_UNITS=windowscodecs:bitmap,user32:cursoricon,user32:dialog,oleaut32:olepicture WINETEST_PROBES=icon_error,hwnd_error WINETEST_PARALLEL=1 WINETEST_REPORT=/tmp/oxide-user32.md`.
Both boots used a 6 GiB x64 GNOME guest with 4 vCPUs and an active desktop.
See `../lane-scratch/B4142/{result.md,result3.md}` and `vm` and `vm3`
for traces and exit codes. The intermediate build stopped before boot.
The broader B4140 comparison remains the last complete core run.

| Unit | Failures before | Failures after | Stock failures |
|---|---:|---:|---:|
| windowscodecs:bitmap | 1 | 0 | 0 |
| user32:dialog | 1 | 0 | 0 |
| user32:cursoricon | 24 | 21 | 0 |
| oleaut32:olepicture | 2 (B4139) | 1 | 0 |
| probe:icon_error | 4 | 0 | 0 |
| probe:hwnd_error | 14 | 0 | 0 |

- KI-2174. The previous probe ran before creating an icon. After icon
  creation, even NtUserGetIconInfo(NULL) succeeded. A new process scope
  allocated handle zero. Initializing its cursor table through the same
  constructor as the desktop reserved NULL. Both direct queries now fail
  with error 1402 and WIC returns 0x8007057a with no image.
- KI-2379. Invalid window information, geometry and thread queries now

  return zero with error 1400. IsWindow(NULL) preserves last error.
  All 16 checks passed on live, null, unknown and destroyed handles as
  applicable. The long user32:win test was not rerun.
- KI-2056. Icon loading now succeeds. Pixel (5,5) after OLE rendering
  remains 0x223344. Keep the issue open. Investigate cursor sharing and
  visibility across attached and detached thread inputs under KI-1800.

## B4141 indexed bitmap and palette retest, 2026-12-12

Two focused x64 GNOME boots used 4 vCPUs, 6 GiB guest memory and one
desktop worker. Both powered off via ACPI. See
`../lane-scratch/B4141/{result.md,result2.md}` and the corresponding
`vm` and `vm2` directories. Reproduce the second run with
`make winetest-x86 WINETEST_MODULES=windowscodecs,gdi32 WINETEST_UNITS=windowscodecs:bitmap,gdi32:palette WINETEST_PROBES=icon_error WINETEST_PARALLEL=1 WINETEST_REPORT=/tmp/oxide-bitmap.md`.

| Unit | B4140 failures | First boot | Second boot | Stock failures |
|---|---:|---:|---:|---:|
| windowscodecs:bitmap (659 checks) | 10 | 1 | 1 | 0 |
| gdi32:palette (1618 checks) | 5 | 5 | 0 | 0 |
| probe:icon_error (2 checks) | unmeasured | unmeasured | 0 | 0 |

KI-2180 and KI-2378 are fixed. The remaining failure is KI-2174.
Both GetIconInfo and NtUserGetIconInfo directly return FALSE and error 1402
for a null icon. In the imaging test CreateBitmapFromHICON still returns
success. Compare the TEB self pointer and inline last-error read in the
same process after icon creation. Keep the 262-unit baseline below until
a fresh comparison runs.

## B4140 Wine 11.16 x64, 2026-12-12

**Acceptance failed.** The B4139 guest ran all 233 default units plus 29
from msxml3, windowscodecs and urlmon. KI-1878 tracked missing measurements.
All 262 keys have exactly one result on both systems. Run `make winetest-x86`
with `WINETEST_MODULES=ole32,oleaut32,rpcrt4,msxml3,windowscodecs,comdlg32,urlmon,shlwapi,shell32,comctl32,ntdll,kernel32,kernelbase,advapi32,user32,gdi32,msvcrt,ucrtbase,version`,
`WINETEST_BASELINE_DLLOVERRIDES=`, `WINETEST_PARALLEL=2`, `WINETEST_MEM=12G`
and a separate `WINETEST_REPORT`. The guest used GNOME, four vCPUs and
native PE startup on 6502d4ea81. The stock run used Xvfb. Raw results are in
`../lane-scratch/B4139/wine/{oxide,baseline}`. The guest powered off via ACPI.
Host memory pressure during the later units and shared desktop state
(KI-2059) warrant isolated reruns of timeouts and input failures.

| Module | Units | oxide pass | fail | crash | timeout | not-run | oxide failed checks | base pass | fail | crash | timeout | base failed checks | oxide pass % | base pass % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ole32 | 14 | 12 | 1 | 0 | 1 | 0 | 2 | 14 | 0 | 0 | 0 | 0 | 86% | 100% |
| oleaut32 | 10 | 9 | 1 | 0 | 0 | 0 | 2 | 10 | 0 | 0 | 0 | 0 | 90% | 100% |
| rpcrt4 | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 6 | 0 | 0 | 0 | 0 | 100% | 100% |
| msxml3 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 100% | 100% |
| windowscodecs | 15 | 14 | 1 | 0 | 0 | 0 | 10 | 15 | 0 | 0 | 0 | 0 | 93% | 100% |
| comdlg32 | 5 | 4 | 1 | 0 | 0 | 0 | 2 | 5 | 0 | 0 | 0 | 0 | 80% | 100% |
| urlmon | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 100% | 100% |

| shlwapi | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 100% | 100% |
| shell32 | 19 | 12 | 6 | 0 | 1 | 0 | 13 | 16 | 3 | 0 | 0 | 62 | 63% | 84% |
| comctl32 | 29 | 15 | 12 | 1 | 1 | 0 | 244 | 29 | 0 | 0 | 0 | 0 | 52% | 100% |
| ntdll | 27 | 13 | 11 | 3 | 0 | 0 | 737 | 22 | 4 | 1 | 0 | 60 | 48% | 81% |
| kernel32 | 33 | 14 | 14 | 4 | 1 | 0 | 2961 | 28 | 5 | 0 | 0 | 74 | 42% | 85% |
| kernelbase | 6 | 5 | 1 | 0 | 0 | 0 | 7 | 6 | 0 | 0 | 0 | 0 | 83% | 100% |
| advapi32 | 12 | 10 | 2 | 0 | 0 | 0 | 20 | 11 | 1 | 0 | 0 | 18 | 83% | 92% |
| user32 | 24 | 6 | 8 | 2 | 8 | 0 | 978 | 20 | 4 | 0 | 0 | 78 | 25% | 83% |
| gdi32 | 14 | 3 | 6 | 0 | 5 | 0 | 122 | 14 | 0 | 0 | 0 | 0 | 21% | 100% |
| msvcrt | 13 | 11 | 0 | 0 | 2 | 0 | 0 | 13 | 0 | 0 | 0 | 0 | 85% | 100% |
| ucrtbase | 8 | 5 | 0 | 0 | 3 | 0 | 1 | 8 | 0 | 0 | 0 | 0 | 62% | 100% |
| version | 2 | 1 | 1 | 0 | 0 | 0 | 3 | 2 | 0 | 0 | 0 | 0 | 50% | 100% |
| **total** | 262 | 165 | 65 | 10 | 22 | 0 | 5102 | 244 | 17 | 1 | 0 | 292 | 63% | 93% |

Checks executed: oxide 17182152 / baseline 21226203.

Oxide reported 129 skips and 8 successful exits with zero checks.

Baseline reported 268 skips and 8 successful exits with zero checks.

The eight zero-count units on each side were generated structure packing
checks. The Office-related subset passed 97/123 on Oxide and 120/123 on
stock Wine. All RPC and MSXML units passed. The separate VBScript COM
activation failure remains open (KI-2375). No Microsoft Office application
was tested. The advapi32 service unit passed 749 checks and skipped WoW64.

### Full acceptance attempt

`make winetest-acceptance-x86` discovered 886 units in 344 modules.
The initial guest copy failed (KI-2376). A new guest staged all executables
in batches. Concurrent runs exhausted host memory and the host comparison
was interrupted. The second guest was stopped by ACPI during testing.
Its partial files in `../lane-scratch/B4140/retry` include shutdown activity
and are excluded above. The llvmpipe D3D10 logs contain DXVK submission
timeouts even with passing test summaries (KI-2377). The cryptext unit
requires user interaction. Follow `scratch/native-windows-plan.md` for
the sequential runner and remaining work.

### Core and Office units blocking acceptance

| Unit | Oxide | Stock Wine | Oxide checks | Skipped |
|---|---|---|---|---|
| advapi32:registry | fail | fail | 7390 | 3 |
| advapi32:security | fail | pass | 3633 | 28 |
| comctl32:button | fail | pass | 11626 | 0 |
| comctl32:combo | fail | pass | 916 | 0 |
| comctl32:datetime | fail | pass | 959 | 0 |
| comctl32:edit | timeout | pass | 0 | 0 |
| comctl32:header | fail | pass | 1053 | 0 |
| comctl32:imagelist | fail | pass | 11030 | 0 |

| comctl32:listview | fail | pass | 10997 | 0 |
| comctl32:propsheet | fail | pass | 1217 | 0 |
| comctl32:rebar | fail | pass | 1378 | 1 |
| comctl32:static | fail | pass | 500 | 0 |
| comctl32:status | fail | pass | 3217 | 0 |
| comctl32:syslink | crash | pass | 0 | 0 |
| comctl32:treeview | fail | pass | 4967 | 0 |
| comctl32:updown | fail | pass | 1379 | 0 |
| comdlg32:filedlg | fail | pass | 295 | 1 |
| gdi32:bitmap | timeout | pass | 0 | 0 |
| gdi32:clipping | fail | pass | 122 | 0 |
| gdi32:dc | fail | pass | 1652 | 4 |
| gdi32:dib | timeout | pass | 0 | 0 |
| gdi32:font | timeout | pass | 0 | 0 |
| gdi32:gdiobj | fail | pass | 170 | 0 |
| gdi32:mapping | fail | pass | 477 | 0 |
| gdi32:metafile | timeout | pass | 0 | 0 |
| gdi32:palette | fail | pass | 1618 | 0 |
| gdi32:path | timeout | pass | 0 | 0 |
| gdi32:pen | fail | pass | 917 | 0 |
| kernel32:atom | fail | pass | 1049715 | 0 |
| kernel32:comm | fail | pass | 10922 | 1 |
| kernel32:console | fail | pass | 5 | 0 |
| kernel32:debugger | fail | pass | 1189 | 3 |
| kernel32:drive | fail | pass | 130 | 0 |
| kernel32:file | timeout | fail | 0 | 0 |
| kernel32:heap | fail | pass | 301573 | 2 |
| kernel32:loader | crash | pass | 0 | 0 |
| kernel32:locale | fail | pass | 2306992 | 0 |
| kernel32:module | crash | fail | 0 | 0 |
| kernel32:power | fail | pass | 1 | 1 |
| kernel32:process | fail | pass | 3634 | 0 |
| kernel32:profile | fail | pass | 578 | 0 |
| kernel32:resource | crash | pass | 0 | 0 |
| kernel32:sync | fail | fail | 1725838 | 0 |
| kernel32:thread | fail | fail | 927 | 0 |
| kernel32:time | fail | pass | 2358 | 0 |
| kernel32:virtual | crash | pass | 13 | 0 |
| kernel32:volume | fail | pass | 433 | 2 |
| kernelbase:process | fail | pass | 159 | 0 |
| msvcrt:environ | timeout | pass | 104 | 2 |
| msvcrt:misc | timeout | pass | 833 | 0 |
| ntdll:atom | fail | pass | 164064 | 0 |
| ntdll:directory | fail | pass | 8177 | 1 |
| ntdll:env | fail | pass | 605 | 0 |
| ntdll:exception | crash | crash | 0 | 0 |
| ntdll:file | fail | fail | 2835 | 2 |
| ntdll:info | crash | pass | 0 | 0 |
| ntdll:om | fail | pass | 7742 | 1 |
| ntdll:pipe | fail | pass | 2378 | 0 |

| ntdll:reg | fail | pass | 4150 | 0 |
| ntdll:thread | fail | pass | 49 | 0 |
| ntdll:threadpool | fail | fail | 4721 | 0 |
| ntdll:time | fail | fail | 10657 | 0 |
| ntdll:virtual | crash | pass | 0 | 0 |
| ntdll:wow64 | fail | fail | 1065 | 0 |
| ole32:clipboard | fail | pass | 589 | 0 |
| ole32:storage32 | timeout | pass | 0 | 0 |
| oleaut32:olepicture | fail | pass | 3907 | 0 |
| shell32:brsfolder | fail | fail | 28 | 0 |
| shell32:recyclebin | fail | pass | 10 | 0 |
| shell32:shelldispatch | fail | pass | 445 | 0 |
| shell32:shlexec | timeout | pass | 0 | 0 |
| shell32:shlfileop | fail | fail | 1715 | 0 |
| shell32:shlfolder | fail | pass | 2344 | 0 |
| shell32:systray | fail | pass | 10 | 0 |
| ucrtbase:environ | timeout | pass | 123 | 0 |
| ucrtbase:file | timeout | pass | 4 | 0 |
| ucrtbase:misc | timeout | pass | 199034 | 0 |
| user32:class | fail | pass | 2448 | 1 |
| user32:clipboard | fail | pass | 55130 | 0 |
| user32:combo | fail | pass | 493 | 0 |
| user32:cursoricon | fail | pass | 5224 | 0 |
| user32:dce | fail | pass | 212 | 0 |
| user32:dde | crash | pass | 0 | 0 |
| user32:dialog | fail | pass | 1014 | 0 |
| user32:edit | timeout | pass | 0 | 0 |
| user32:input | timeout | pass | 56304 | 1 |
| user32:menu | timeout | pass | 0 | 0 |
| user32:monitor | timeout | fail | 20 | 0 |
| user32:msg | crash | fail | 323 | 0 |
| user32:scroll | timeout | pass | 296 | 0 |
| user32:static | fail | pass | 508 | 0 |
| user32:sysparams | timeout | fail | 300 | 0 |
| user32:text | fail | pass | 903 | 0 |
| user32:win | timeout | fail | 29 | 0 |
| user32:winstation | timeout | pass | 0 | 0 |
| version:install | fail | pass | 43 | 0 |
| windowscodecs:bitmap | fail | pass | 659 | 0 |

## Historical measurements

Status: PARTIAL 2026-12-09 (latest: B4126 section, Office core COM/shell DLLs, all 123 units measured). First run 2026-12-06. Suite: Wine conformance tests (Wine 11.16), x86_64 PE, per-unit timeout 120s, 4 modules in parallel. oxide = one headless gnome boot (SMP 4, 6G), native PE start, image gnome-x86_64 with oxide-wine 11.16 release; baseline = the same Wine 11.16 build on host Linux 6.19 (Xvfb). Harness: `make winetest-x86`. Raw logs: /home/nd/oxide/lane-scratch/F1687/run/{oxide,baseline,measured,boot}.

## 0

Coverage of this run. The boot was cut early by operator decision; 93 of 233 units have full oxide output.

| Module | Units | oxide data | baseline pass |
|---|---|---|---|

| ntdll, kernel32, kernelbase, advapi32 | 78 | full output, every unit | see §1 |
| user32 | 4 of 24 | full output for 4 units; rest not measured | 19/24 |
| gdi32 | 4 of 14 | full output for 4 units; rest not measured | 14/14 |
| ole32 | 7 of 14 | full output for 7 units; rest not measured | 14/14 |
| oleaut32, shell32, comctl32, comdlg32, rpcrt4, shlwapi | 0 | NOT MEASURED: ran under `cmd.exe /c` redirection, which exited 6 on oxide (partial std-handle triplet refused, KI-1877, fixed B3988); not re-run | 10/10, 13/19, 29/29, 5/5, 6/6, 10/11 |
| msvcrt, ucrtbase, version | 23 | MEASURED in §5 (B3988 run; KI-1877 fixed) | 13/13, 8/8, 2/2 |

Why output capture needed a runner: a PE started directly from a Unix shell has no standard handles bound to the shell's descriptors (KI-1419), so a Unix redirect captures nothing. `tools/winetest/wtrun.c` starts each unit with a log file as its standard output/error (parent-supplied handles) and enforces the deadline; that path works on oxide. Exit-code-only data from the first pass is not usable (cmd exit 6 / runner exit 125 for every unit) and is excluded.

## 1

Per module, measured units only (baseline restricted to the same units). Outcome per unit: pass = exit 0 + summary; fail = failed checks; crash = no parent summary or abnormal exit; timeout = per-unit deadline; not-run = never reached.

| Module | Units | oxide pass | fail | crash | timeout | not-run | oxide failed checks | base pass | fail | crash | timeout | base failed checks | oxide pass % | base pass % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ntdll | 27 | 8 | 9 | 7 | 3 | 0 | 1411 | 22 | 4 | 1 | 0 | 60 | 30% | 81% |
| kernel32 | 33 | 7 | 13 | 8 | 5 | 0 | 3031 | 26 | 7 | 0 | 0 | 130 | 21% | 79% |
| kernelbase | 6 | 4 | 2 | 0 | 0 | 0 | 70 | 6 | 0 | 0 | 0 | 0 | 67% | 100% |
| advapi32 | 12 | 8 | 1 | 3 | 0 | 0 | 123 | 11 | 1 | 0 | 0 | 18 | 67% | 92% |
| user32 | 4 | 1 | 2 | 1 | 0 | 0 | 183 | 4 | 0 | 0 | 0 | 0 | 25% | 100% |
| gdi32 | 4 | 0 | 3 | 0 | 1 | 0 | 1711 | 4 | 0 | 0 | 0 | 0 | 0% | 100% |
| ole32 | 7 | 3 | 2 | 2 | 0 | 0 | 64 | 7 | 0 | 0 | 0 | 0 | 43% | 100% |
| **total** | 93 | 31 | 32 | 21 | 9 | 0 | 6593 | 80 | 12 | 1 | 0 | 208 | 33% | 86% |

Checks executed: oxide 8846109 / baseline 12407814.

## 2

Oxide-only failures, ranked (61 units; lost units first, then by excess failed checks; top 60).

| # | Unit | oxide | base | +failed checks | files (+fails) | first oxide failure |
|---|---|---|---|---|---|---|
| 1 | advapi32:crypt | crash | pass | 0 |  |  |
| 2 | advapi32:registry | crash | fail | 0 |  | registry.c:1500: Test failed: Could not create key, got 5 |
| 3 | advapi32:service | crash | pass | 0 |  |  |
| 4 | gdi32:bitmap | timeout | pass | 0 | bitmap.c:19443 | bitmap.c:561: Test failed: GetDIBits didn't fill in the BITMAPCOREHEADER structure properly |
| 5 | kernel32:change | crash | pass | 0 | change.c:7 | change.c:81: Test failed: Missed notification |
| 6 | kernel32:debugger | timeout | pass | 0 | debugger.c:21 | debugger.c:1461: Test failed: dwDebugEventCode = -1 |
| 7 | kernel32:fiber | crash | pass | 0 |  |  |
| 8 | kernel32:file | timeout | fail | 0 | file.c:4052 | file.c:346: Test failed: couldn't change attributes on file |
| 9 | kernel32:heap | crash | pass | 0 |  |  |
| 10 | kernel32:loader | timeout | fail | 0 |  | loader.c:1503: Test failed: loading failed err 193 |
| 11 | kernel32:module | crash | fail | 0 | module.c:64 | module.c:425: Test failed: Expected ERROR_FILE_INVALID, got 6 |
| 12 | kernel32:pipe | crash | pass | 0 |  |  |
| 13 | kernel32:process | timeout | pass | 0 | process.c:663 | process.c:694: Test failed: StartupInfoA:dwFlags expected 1, but got 0 |
| 14 | kernel32:resource | crash | pass | 0 | resource.c:64 | resource.c:442: Test failed: MajorVersion wrong |
| 15 | kernel32:sync | crash | fail | 0 |  | sync.c:3042: Test failed: got 0xc000000d |
| 16 | kernel32:thread | timeout | fail | 0 | thread.c:2 | thread.c:2377: Test succeeded inside todo block: for info 16 expected STATUS_ACCESS_DENIED, got c0000022 (ret_len 0) |
| 17 | kernel32:virtual | crash | pass | 0 | virtual.c:3810 | virtual.c:4567: Test failed: *p = deadbeef, expected 0 |
| 18 | ntdll:alpc | crash | pass | 0 | alpc.c:12 | alpc.c:389: Test failed: Got unexpected status 0xc000001c. |

| 19 | ntdll:file | crash | fail | 0 | file.c:248 | file.c:5051: Test failed: expected STATUS_OBJECT_TYPE_MISMATCH, got 0xc000000d |
| 20 | ntdll:info | crash | pass | 0 | info.c:694 | info.c:667: Test failed: extended 1: i 0 (L"services.exe"): Unexpected TID low bits: 0000000000001139 |
| 21 | ntdll:pipe | crash | pass | 0 | pipe.c:1 | pipe.c:291: Test failed: NtQueryInformationFile returned 0 |
| 22 | ntdll:rtl | crash | pass | 0 | rtl.c:1 | rtl.c:237: Test failed: RtlQueryProcessDebugInformation returned 0 |
| 23 | ntdll:sync | timeout | pass | 0 | sync.c:3 | sync.c:161: Test failed: NtSetEventBoostPriority failed: c000001c |
| 24 | ntdll:thread | timeout | pass | 0 | thread.c:1 | thread.c:122: Test failed: Got unexpected dbg_hidden 0. |
| 25 | ntdll:threadpool | timeout | fail | 0 | threadpool.c:174 | threadpool.c:243: Test failed: WaitForSingleObject returned 258 |
| 26 | ntdll:virtual | crash | pass | 0 | virtual.c:27 | virtual.c:154: Test failed: NtAllocateVirtualMemory returned address: 00007F901CCD0000 |
| 27 | ole32:compobj | crash | pass | 0 | compobj.c:12 | compobj.c:1527: Test failed: RegCreateKeyEx returned 5 |
| 28 | ole32:marshal | crash | pass | 0 | marshal.c:1 | marshal.c:160: Test failed: CoCreateInstance failed with error 0x8000ffff |
| 29 | user32:class | crash | pass | 0 | class.c:158 | class.c:1162: Test failed: expected 0, got 80 |
| 30 | kernel32:locale | fail | pass | 2826 | locale.c:2826 | locale.c:2298: Test failed: 12: got CSTR_LESS_THAN, expected CSTR_GREATER_THAN |
| 31 | gdi32:dc | fail | pass | 1102 | dc.c:1102 | dc.c:48: Test failed: wrong color 00345678 |
| 32 | ntdll:om | fail | pass | 897 | om.c:897 | om.c:124: Test failed: NtOpenMutant should have failed with STATUS_OBJECT_TYPE_MISMATCH got(00000000) |
| 33 | gdi32:brush | fail | pass | 591 | brush.c:591 | brush.c:64: Test failed: GetObject on solid white brush failed, error=203 |
| 34 | user32:clipboard | fail | pass | 174 | clipboard.c:160 | clipboard.c:441: Test failed: wrong format name "" |
| 35 | ntdll:directory | fail | pass | 144 | directory.c:144 | directory.c:324: Test failed: wrong result 22 L"wbem" L"atl.dll" |
| 36 | ntdll:wow64 | fail | fail | 137 | wow64.c:137 | wow64.c:318: Test failed: current: wrong win32 entry 0000000000000000 / 00000001401EE430 |
| 37 | ntdll:reg | fail | pass | 129 | reg.c:129 | reg.c:390: Test failed: Expected STATUS_ACCESS_VIOLATION, got: 0xc000000d |
| 38 | advapi32:security | fail | pass | 123 | security.c:119 | security.c:5761: Test failed: 1: expected 0x120089, got 0x20003 |
| 39 | kernel32:mailslot | fail | pass | 82 | mailslot.c:82 | mailslot.c:59: Test failed: error should be ERROR_INVALID_NAME |
| 40 | kernelbase:process | fail | pass | 67 | process.c:67 | process.c:82: Test failed: CreateFile failed (32) |
| 41 | ole32:dragdrop | fail | pass | 56 | dragdrop.c:56 | dragdrop.c:414: Test failed: unexpected call DS_GiveFeedback instead of DT_DragEnter |
| 42 | ntdll:time | fail | fail | 51 | time.c:51 | time.c:127: Test failed: expected STATUS_ACCESS_VIOLATION, got c000000d |
| 43 | ntdll:path | fail | pass | 36 | path.c:36 | path.c:736: Test failed: 3: got 0 / c0000033 for (null) + L"\\??\\C:\\\\\\windows\\system32\\kernel32.dll" |
| 44 | kernel32:actctx | fail | pass | 34 | actctx.c:34 | actctx.c:4354: Test failed: tests[0] (0000000000000001 0x0000): expected error 0, got 14001 |
| 45 | kernel32:time | fail | pass | 32 | time.c:32 | time.c:262: Test failed: GetTimeZoneInformation failed |
| 46 | kernel32:volume | fail | pass | 22 | volume.c:22 | volume.c:186: Test succeeded inside todo block: got error 3 |
| 47 | gdi32:clipping | fail | pass | 18 | clipping.c:18 | clipping.c:36: Test failed: CreateWindow failed |
| 48 | kernel32:directory | fail | pass | 10 | directory.c:10 | directory.c:234: Test failed: CreateDirectoryA(C:\users\root\AppData\Local\Temp\Please Remove Me?): ret=1 err=183 |
| 49 | kernel32:path | fail | fail | 9 | path.c:9 | path.c:233: Test failed: GetShortPathNAmeA did not return an 8.3 path |
| 50 | user32:combo | fail | pass | 9 | combo.c:9 | combo.c:798: Test failed: Test 2, expected list height to be 0, got 16 |
| 51 | ole32:clipboard | fail | pass | 8 | clipboard.c:8 | clipboard.c:912: Test failed: IDataObject_GetData failed with error 0x80040064 |
| 52 | ntdll:atom | fail | pass | 7 | atom.c:7 | atom.c:474: Test failed: ok strings |
| 53 | kernel32:profile | fail | pass | 4 | profile.c:4 | profile.c:559: Test failed: Expected FALSE, got 1 |
| 54 | ntdll:change | fail | pass | 4 | change.c:4 | change.c:118: Test failed: information wrong |
| 55 | kernel32:console | fail | pass | 3 | console.c:3 | console.c:6230: Test failed: Opening ConIn |
| 56 | kernelbase:sync | fail | pass | 3 | sync.c:3 | sync.c:198: Test failed: NtQueryTimerResolution() failed (c000001c) |
| 57 | kernel32:atom | fail | pass | 2 | atom.c:2 | atom.c:198: Test failed: wrong error conditions 6 for 0 |
| 58 | kernel32:drive | fail | pass | 2 | drive.c:2 | drive.c:166: Test failed: GetDiskFreeSpaceA error 2 |
| 59 | kernel32:environ | fail | pass | 2 | environ.c:2 | environ.c:78: Test failed: Failed to retrieve environment variable USERPROFILE, error 203 |
| 60 | kernel32:power | fail | pass | 1 | power.c:1 | power.c:34: Test failed: expected TRUE |

## 3

Oxide-only units per module.

| Module | lost (crash/timeout/not-run) | failing | units |
|---|---|---|---|
| kernel32 | 13 | 13 | change(crash) debugger(timeout) fiber(crash) file(timeout) heap(crash) loader(timeout) module(crash) pipe(crash) process(timeout) resource(crash) sync(crash) thread(timeout) virtual(crash) locale(fail) mailslot(fail) actctx(fail) time(fail) volume(fail) directory(fail) path(fail) profile(fail) console(fail) atom(fail) drive(fail) environ(fail) power(fail) |

| ntdll | 9 | 9 | alpc(crash) file(crash) info(crash) pipe(crash) rtl(crash) sync(timeout) thread(timeout) threadpool(timeout) virtual(crash) om(fail) directory(fail) wow64(fail) reg(fail) time(fail) path(fail) atom(fail) change(fail) env(fail) |
| advapi32 | 3 | 1 | crypt(crash) registry(crash) service(crash) security(fail) |
| gdi32 | 1 | 3 | bitmap(timeout) dc(fail) brush(fail) clipping(fail) |
| ole32 | 2 | 2 | compobj(crash) marshal(crash) dragdrop(fail) clipboard(fail) |
| user32 | 1 | 2 | class(crash) clipboard(fail) combo(fail) |
| kernelbase | 0 | 2 | process(fail) sync(fail) |

## 4

Oxide-only failure groups (ledger), ranked by lost units then excess failed checks.

| Rank | KI | Group | Lost units | Main evidence |
|---|---|---|---|---|
| 1 | KI-1871 | process/thread/debug | 7 | kernel32 process/debugger/thread, ntdll thread/threadpool timeouts; ntdll info/rtl crash |
| 2 | KI-1870 | virtual memory/heap/fiber | 4 | ntdll+kernel32 virtual, heap, fiber crash |
| 3 | KI-1873 | registry/security/COM activation | 5 | advapi32 registry/service/crypt, ole32 compobj/marshal crash; key create error 5 |
| 4 | KI-1872 | pipes/mailslots/change notification | 3 | ntdll+kernel32 pipe, kernel32 change crash |
| 5 | KI-1868 | NT status ladder | 1 | om +897, reg +129, directory +144, time +51 |
| 6 | KI-1869 | unimplemented NT services | 2 | NtSetEventBoostPriority, NtQueryTimerResolution, ALPC (c000001c) |
| 7 | KI-1874 | loader/module/resource/actctx | 3 | loader timeout err 193, module/resource crash |
| 8 | KI-1876 | GDI/USER | 2 | gdi32 dc +1102, brush +591, bitmap timeout; user32 class crash |
| 9 | KI-1875 | locale/time/env/volume | 0 | locale +2826, GetTimeZoneInformation fails, USERPROFILE unset |
| 10 | KI-1877 | process start std handles, cmd /c | harness | CreateProcess stdin=INVALID_HANDLE_VALUE -> 87; cmd /c exit 6 |
| — | KI-1878 | coverage | 140 units | modules not measured this boot (§0) |

## 5

B3988 re-run 2026-…731 tokens truncated…t measured | 7/10, 4/6, 8/19 pass | partial | first measurement |
| comctl32 / comdlg32 / shlwapi | not measured | 2/29 reached | not reached | KI-1888 |

## 7

F1688 NT client-id table (KI-1880 fixed; KI-1867 view) 2026-12-06. Two boots, baseline reused. run1 (ntdll, kernel32, kernelbase; 4 parallel) halted on KI-1888 at 75 s after 4 units; run2 (ntdll only, 1 at a time, fresh rootfs) completed 27/27. Raw logs: /home/nd/oxide/lane-scratch/F1688/run/{boot1,out-boot1,oxide,boot}. kernel32/kernelbase not re-measured (KI-1888).

| Unit | before (§2) | after (run2) | note |
|---|---|---|---|
| ntdll:info | crash at info.c:632/667 "Unexpected PID/TID low bits" | 0 low-bit failures; crash later at info.c:831 (SystemModuleInformation 0xc0000003 -> AV) | process/thread enumeration ids pass; remaining crash KI-1170 (KI-1896) |
| ntdll:rtl | crash at rtl.c:237 RtlQueryProcessDebugInformation(tid) returned 0 | rtl.c:237/240 pass; runs to rtl.c:3111, then breakpoint exit 0x80000003 | residual KI-1895 |
| other ntdll units | §2 | alpc exit 5, atom 7, change 4, directory 144, env 1, error/exception/generated/large_int/port/string/rtlbitmap/rtlstr/unwind pass, file 5, om 255, path 36, pipe 5, reg 125, sync/thread timeout, threadpool 5, time 52, virtual 5, wow64 141 | exit codes; not compared unit-by-unit to §2 |

## 8

B3990 re-run 2026-12-06 (same eight modules as §6; one boot; baseline reused from B3989 run1). First complete run of these modules: 106/106 units reached, no kernel fault (KI-1888 fixed). Raw logs: /home/nd/oxide/lane-scratch/B3990/run1.

| Module | Units | oxide pass | fail | crash | timeout | not-run | oxide failed checks | base pass | fail | crash | timeout | base failed checks | oxide pass % | base pass % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| advapi32 | 12 | 8 | 2 | 2 | 0 | 0 | 48 | 11 | 1 | 0 | 0 | 18 | 67% | 92% |
| ole32 | 14 | 10 | 2 | 2 | 0 | 0 | 19 | 14 | 0 | 0 | 0 | 0 | 71% | 100% |
| oleaut32 | 10 | 7 | 1 | 2 | 0 | 0 | 14 | 10 | 0 | 0 | 0 | 0 | 70% | 100% |
| rpcrt4 | 6 | 3 | 2 | 1 | 0 | 0 | 4 | 6 | 0 | 0 | 0 | 0 | 50% | 100% |
| shell32 | 19 | 10 | 8 | 0 | 1 | 0 | 84 | 13 | 6 | 0 | 0 | 68 | 53% | 68% |
| comctl32 | 29 | 8 | 16 | 3 | 2 | 0 | 2852 | 29 | 0 | 0 | 0 | 0 | 28% | 100% |
| comdlg32 | 5 | 2 | 2 | 0 | 1 | 0 | 15 | 5 | 0 | 0 | 0 | 0 | 40% | 100% |
| shlwapi | 11 | 9 | 2 | 0 | 0 | 0 | 2162 | 10 | 1 | 0 | 0 | 1 | 82% | 91% |
| **total** | 106 | 57 | 35 | 10 | 4 | 0 | 5198 | 98 | 8 | 0 | 0 | 87 | 54% | 92% |

Checks executed: oxide 3940402 / baseline 4262434.

Oxide-only failures, ranked (lost units first, then excess failed checks; top 20):

| # | Unit | oxide | base | +failed checks | files (+fails) | first oxide failure |
|---|---|---|---|---|---|---|
| 1 | advapi32:crypt | crash | pass | 0 |  |  |
| 2 | advapi32:service | crash | pass | 0 |  |  |
| 3 | comctl32:edit | timeout | pass | 0 | edit.c:5 | edit.c:81: Test failed: no win event hook support |

| 4 | comctl32:listbox | crash | pass | 0 | listbox.c:16 | listbox.c:73: Test failed: no win event hook support |
| 5 | comctl32:misc | crash | pass | 0 | misc.c:50 | misc.c:453: Test failed: System class SysAnimate32 has hInstance 00007FD089990000 |
| 6 | comctl32:static | timeout | pass | 0 | static.c:14056 | static.c:130: Test failed: expected 2, got 0 |
| 7 | comctl32:tab | crash | pass | 0 | tab.c:10 | tab.c:126: Test failed: no win event hook support |
| 8 | comdlg32:filedlg | timeout | pass | 0 | filedlg.c:2 | filedlg.c:769: Test failed: Wrong height of dialog 287, expected more than 287 |
| 9 | ole32:compobj | crash | pass | 0 | compobj.c:3 | compobj.c:3225: Test failed: expected RPC_S_CALLPENDING, got 0x00000000 |
| 10 | ole32:usrmarshal | crash | pass | 0 |  |  |
| 11 | oleaut32:olepicture | crash | pass | 0 | olepicture.c:7 | olepicture.c:741: Test failed: 3: got 0 |
| 12 | oleaut32:typelib | crash | pass | 0 | typelib.c:2 | typelib.c:6884: Test failed: got 80028ca2 |
| 13 | rpcrt4:server | crash | pass | 0 | server.c:1 | server.c:2308: Test failed: RpcServerUseProtseqEp(ncacn_ip_tcp) failed with status 1720 |
| 14 | shell32:shlexec | timeout | fail | 0 |  |  |
| 15 | comctl32:listview | fail | pass | 2258 | listview.c:2258 | listview.c:135: Test failed: no win event hook support |
| 16 | shlwapi:istream | fail | pass | 2160 | istream.c:2160 | istream.c:54: Test failed: expected S_OK, got 0x00000001 |
| 17 | comctl32:monthcal | fail | pass | 226 | monthcal.c:226 | monthcal.c:630: Test failed: failed to create parent wnd |
| 18 | comctl32:updown | fail | pass | 203 | updown.c:203 | updown.c:1130: Test failed: Failed to create parent window! |
| 19 | comctl32:propsheet | fail | pass | 69 | propsheet.c:69 | propsheet.c:1242: Test failed: bad window handle 0xffffffffffffffff |
| 20 | advapi32:security | fail | pass | 42 | security.c:42 | security.c:5761: Test failed: 1: expected 0x120089, got 0x20003 |

## 9

B3991 (KI-1868/1869) before/after: `make winetest-x86` WINETEST_MODULES=ntdll,kernel32,kernelbase, one boot, 2026-12-06; before = F1687 measured run. Logs `/home/nd/oxide/lane-scratch/B3991/run/share/out/logs`.

| Unit | Before failed / exit | After failed / exit | Row |
|---|---|---|---|
| ntdll:om | 897 / 0xff | 209 / 0xd1 | KI-1868; rest KI-1899, KI-1900 |
| ntdll:reg | 129 / 0x81 | 115 / 0x73 | KI-1904 |
| ntdll:time | 52 / 0x34 | 6 / 0x06 (tz indirect names) | KI-1869 |
| ntdll:alpc | 12 / crash | 0 / pass | KI-1869 |
| kernelbase:sync | 3 / 0x03 | 0 / pass | KI-1869 |
| ntdll:sync | 3 / timeout | 0 / timeout | KI-1902 |
| ntdll:path | 36 | 36 | KI-1901 |
| ntdll:directory | 144 | 144 | KI-1903 |
| ntdll:file | 300 / crash | 300 / crash (mailslot) | KI-1900 |
| ntdll:pipe, kernel32:pipe | crash | crash | KI-1872 |
| ntdll:change, kernel32:change | 4 / 7 | 4 / 6 | KI-1872 |
| kernel32:mailslot | 82 | 82 | KI-1900 |

## 10

B3994 (KI-1870) before/after: `make winetest-x86` WINETEST_MODULES=ntdll,kernel32, two boots, 2026-12-06; before = B3991 run. Logs `/home/nd/oxide/lane-scratch/B3994/run/oxide/logs` (boot 2), `/home/nd/oxide/lane-scratch/B3994/run-boot1/oxide/logs` (boot 1). Every other ntdll/kernel32 unit exit code unchanged.

| Unit | Before failed / exit | After failed / exit | Row |
|---|---|---|---|
| ntdll:virtual | 27 / crash | 3 / crash (placeholders, then memset on the unallocated region) | KI-1912 |
| kernel32:virtual | 3146 / crash | 3088 / crash at virtual.c:431 (NOACCESS commit cannot be reprotected) | KI-1910, KI-1911, KI-1914, KI-1386 |
| kernel32:fiber | 0 / crash | 0 / pass (32985 checks) | KI-1870 |
| kernel32:heap | 0 / exit 0 at heap.c:1655 | unchanged | KI-1913 |

## 11


B3992 (KI-1872/1890/1900) before/after: `make winetest-x86` WINETEST_MODULES=ntdll,kernel32, 2026-12-06; before = B3991 run (§9), run1 = after the APC, change-record, mailslot and pipe-information fixes, run2 = final (2cea92b10). Logs `/home/nd/oxide/lane-scratch/B3992/run{1,2}/oxide/logs`. Two boots.

| Unit | Before failed / exit | Run1 | Run2 failed / exit | Row |
|---|---|---|---|---|
| ntdll:pipe | 1 / crash | 47 | 7 / 0x07 | KI-1872; rest KI-1910 |
| kernel32:pipe | 0 / crash | 173 | 12 / 0x0c | KI-1872; rest KI-1910 |
| ntdll:change | 4 | 0 / pass | 0 / pass | KI-1872 |
| kernel32:change | 6 / crash | 2 | 1 | KI-1872; rest KI-1910 |
| kernel32:mailslot | 82 | 0 / pass | 0 / pass | KI-1900 |
| ntdll:om | 209 | 193 | 109 | KI-1900, KI-1890; rest other rows |
| ntdll:file | 300 / crash | 741 / ran to end | 578 / ran to end | KI-1900 (mailslot); rest file-I/O rows |
| kernel32:sync | 5 / crash | 93776 / ran to end | 34442 / ran to end | KI-1907 (cross-process VM) |

Root cause of every crash: the user-APC continuation loaded its saved slots past 0x7f with sign-extended 8-bit displacements, so any APC (QueueUserAPC, I/O completion APCs, ReadFileEx/ReadDirectoryChangesW routines) resumed at a garbage RIP. Fixed in b2c8cab93.

## 12

B3996 (KI-1876) before/after: `make winetest-x86`, 2026-12-06; before = WINETEST_MODULES=gdi32,user32 on the branch base (first full gdi32/user32 measurement: 14/14 and 24/24 units), after = gdi32,user32,ole32 at 81d953495 (dcba7809c + b31d680d5). Logs `/home/nd/oxide/lane-scratch/B3996/{before,after}/share/out/logs`. Two boots. 2da93efff (bitmap selection sets the visible rectangle, which clamps the read-back bounds to 1x1 in the after run: `Got (98,98)-(1,1)`) is hosted-tested only, not in either boot. Units not listed: failed count and exit unchanged.

| Unit | Before failed / exit | After failed / exit | Fix / row |
|---|---|---|---|
| gdi32:pen | 676 / 0xff | 69 / 0x45 | LOGPEN/EXTLOGPEN records, extended pen type |
| gdi32:bitmap | 33539 / crash | 26815 / crash | selected-surface query; crash KI-1928 |
| gdi32:brush | 591 / 0xff | 513 / 0xff | LOGBRUSH records; pattern pixels KI-1928 |
| gdi32:clipping | 16 / 0x12 | 6 / 0x08 | polygon regions; desktop parent KI-1924, xform KI-0494 |
| gdi32:dc | 1102 / 0xff | 1097 / 0xff | line bounds (left/top now correct; right/bottom need 2da93efff); KI-1922, KI-1925, KI-1926 |
| gdi32:dib | 221 / crash | 209 / crash | KI-1928 |
| gdi32:gdiobj | 9 / assert at 255 | 21 / ran to end | GetObject/GetCurrentObject; rest is the handle table's Object pointer, always NULL by design |
| user32:class | 329 / crash 0xc0000008 | 187 / timeout (child processes ran) | clipboard-format-name buffer; KI-1927 |
| user32:clipboard | 142 / 0x85 | 141 / 0x84 | KI-1924 |
| user32:msg | 566 / timeout | 582 / timeout | timeout point moved |
| ole32 (before = F1687 run) | clipboard 8, compobj 12 crash, dragdrop 56 | 6, 4, 0 | other lanes' changes included; not attributed |

## 13

B3995 (KI-1386, KI-1910..1913, KI-1923) before/after: `make winetest-x86` WINETEST_MODULES=ntdll,kernel32, 2026-12-06; before = B3994 boot 2. Boots 1 and 2 halted on a PMM double free during kernel32:virtual (KI-1923, a pagefile view outliving its section); one debug-pmm evidence boot named it; the final run (93355ac7c) completed with no kernel fault. Logs `/home/nd/oxide/lane-scratch/B3995/run/oxide/logs` (final), `share1`, `share2`, `evidence` beside it.

| Unit | Before failed / exit | After failed / exit | Row |
|---|---|---|---|
| ntdll:virtual | 3 / crash at the placeholder memset | 739 / crash after virtual.c:2831; placeholder block passes except MemoryRegionInformation (684-702) and 722; rest are stack-commit and cross-process checks now reached | KI-1912 |
| kernel32:virtual | 3088 / crash at virtual.c:431 | 1569 / crash after virtual.c:4833; 417-431, 3936, 4272, 4279 and shared_memory_ro (4565/4567) pass; left: 4320/4326 write-copy on read-only views (KI-1919), 4346/4355 commit on anonymous views (KI-1930), cross-process (KI-1914) | KI-1910, KI-1911, KI-1386 |
| kernel32:heap | 0 / exit 0 at heap.c:1655 | 9 / completes (300928 checks) | KI-1913 |
| kernel32:fiber | 0 / pass | 0 / pass | - |

## 13

B3998 (KI-1899/1901/1903/1818) before/after: `make winetest-x86` WINETEST_MODULES=ntdll,kernel32, 2026-12-06; before = B3992 run2 (§11), after = 6e6720861 merged state. Logs `/home/nd/oxide/lane-scratch/B3998/run/oxide/logs` (final), `run1` (before the alias lookup). Two boots. Units not listed: unchanged or changed by other merged lanes (virtual, fiber, pipe, threadpool); kernel32:sync varies run to run (34442 / 93776 / 96138), KI-1907.

| Unit | Before failed / exit | After failed / exit | Fix / row |
|---|---|---|---|

| ntdll:path | 36 / 0x24 | 0 / pass | NT name element syntax (a48a53e62), KI-1901 |
| ntdll:directory | 144 / 0x90 | 12 / 0x0c | search snapshot, 8.3 aliases, records, reparse tags (1c038a77c); rest KI-1932 |
| ntdll:file | 578 / 0xff | 384 / 0xff | read/write offsets and reporting (e288606fe); rest KI-1933 |
| ntdll:om | 109 / 0x6d | 105 / 0x69 | KI-1899 no-file-info fixed; `nul` share KI-1931 |
| kernel32:directory | 10 | 0 / pass | 1c038a77c |
| kernel32:path | 6 / 0x0b | 0 / pass | 8.3 aliases + alias lookup (6e6720861); run1 without lookup: 13 |
| kernel32:change | 1 | 0 / pass | |

## 14

B4001 (KI-1907, KI-1914) before/after: `make winetest-x86` WINETEST_MODULES=ntdll,kernel32, 2026-12-06; before = B3998 run (§13 second table; kernel32:virtual and ntdll:virtual before = B3995 final, §13 first table), after = 06afa5224 (run1 = 03e16d34f, cross-process resolver only). Logs `/home/nd/oxide/lane-scratch/B4001/run/oxide/logs` (final), `run1` beside it. Two boots. Units not listed: unchanged; kernel32:change 0 -> 2 (change.c:81 missed notification) and ntdll:threadpool 8 -> 12 (timing waits; 14 in the B3995 run) are not attributed to this lane.

| Unit | Before failed / exit | After failed / exit | Fix / row |
|---|---|---|---|
| kernel32:sync | 59186-96138 / 0xff | 3 / 0x03 | remote allocate/free in apc_deadlock (03e16d34f); rest KI-1938 |
| kernel32:virtual | 1569 / crash after 4833 | 1514 / crash after 4833 | virtual.c:100-357 (VirtualAllocEx/FreeEx/ProtectEx/QueryEx, Read/WriteProcessMemory on a child) all pass; 161-238 needed 06afa5224 (moved-byte count, protection operation bits) |
| ntdll:virtual | 739 / crash after 2831 | 741 / runs to completion (exit 0) | cross-process checks reached; remaining failures are stack commit, zero_bits placement, MemoryRegionInformation |
| kernel32:process | 112 / timeout | 106 / timeout | |

## 15

B4004 (KI-1889, KI-1891, KI-1894) before/after: `make winetest-x86` WINETEST_MODULES=advapi32,ole32,oleaut32,rpcrt4, WINETEST_REPORT_SUCCESS=advapi32:crypt,advapi32:service,ole32:compobj, 2026-12-06, baseline reused from B3989 run2. Before = branch base 217166096 (deadline floor 30 s; registry, compobj, storage32, olefont, olepicture hit that budget while another lane booted). After = 985b67cfa+fe89c11ae (deadline floor 120 s). Totals: before 30/42 pass, after 32/42 (baseline 41/42). Logs `/home/nd/oxide/lane-scratch/B4004/{before,after}`.

| Unit | Before | After | Fix / row |
|---|---|---|---|
| advapi32:crypt | crash after crypt.c:156 (AV probe inside __TRY ended the process) | pass, 0 failures | exception frame may span adjacent writable stack VMAs (985b67cfa); KI-1889 fixed |
| advapi32:service | pass (749 checks, 0 failures) | pass | already fixed before this lane; KI-1889 fixed |
| advapi32:registry | timeout (budget) | fail: 1605/1629 (same as B3989), 4540-4551 | KI-1891: hive loads, reply lost to a signal-interrupted exchange |
| ole32:compobj | timeout (budget; B3989 crashed after 3228) | crash after 4306; 3225-3228 pass | MWMO_WAITALL/ALERTABLE (353db4837); 3059 fixed after the boot (dbec281d1, hosted only); rest KI-1894 |
| rpcrt4:cstub | crash (1353 CALLPENDING, 1394 0x800706be) | pass | follows the message-wait fix (server's CoWaitForMultipleHandles) |
| ole32:storage32 | timeout (budget) | pass | budget only |
| oleaut32:olefont | timeout (budget) | fail 14 | KI-1946 |
| oleaut32:olepicture | timeout (budget) | crash after 741 | KI-1946 |
| rpcrt4:rpc / server | fail / crash: RpcServerUseProtseqEp(ncacn_ip_tcp) 1720 | unchanged | KI-1943 (no AFD socket server) |
| ole32:ole2 / clipboard / usrmarshal | fail (EMF) | unchanged | KI-1945 |

Verification boot (B4004 3rd boot, ee5ad3e32 = with dbec281d1): WINETEST_UNITS=ole32:compobj,user32:msg,user32:input,user32:win vs B3996 after-run. compobj 3059 passes (6 failed checks remain, crash after 4306). user32:msg 582 → 575 failed (timeout in both, same last line 12900); user32:win 47 → 47; user32:input 1302 → 1313 (new: 6365-6432 cursor positions (0,0), 4338/4501/4514/5993/6005). Notepad acceptance: A1-A3, R1, R2 PASS; R3 FAIL (About-vacated area not repainted). dbec281d1 reverted (9ffb22fc6); KI-1894. Logs `/home/nd/oxide/lane-scratch/B4004/{verify,notepad}`.

## F1689 Windows socket server (KI-1943), 2026-12-07

`make winetest-x86` WINETEST_MODULES=ws2_32,rpcrt4, unit timeout 300 s, deadline floor 120 s, kernel a517dd99b + 2a02e3ac1 (conntrack RST fix). Baseline = same Wine 11.16 build on host. The first boot (a517dd99b alone) panicked in conntrack before any unit ran (KI-1960, fixed); figures are from the second. Logs `/home/nd/oxide/lane-scratch/F1689/after2`.

| unit | before (B4004, no socket server) | after | baseline | note |
|---|---|---|---|---|
| rpcrt4:rpc | fail, 3 failed checks (1720 at rpc.c:242/1015/1046) | pass, 0 failed (16501 checks) | pass | ncacn_ip_tcp endpoint now created |
| rpcrt4:server | crash (server.c:2308 1720) | crash: children pass (169, 12 checks, 0 failed); one child raises 1722 at server.c:2828, parent times out (server.c:1335) | pass | KI-1964 |
| ws2_32:protocol | not measured | pass, 0 failed (8131 checks) | pass | |
| ws2_32:afd | not measured (every AFD ioctl failed) | crash, 23 failed checks | pass | KI-1961 (sub-name open), KI-1962 |
| ws2_32:sock | not measured (socket() failed) | timeout, 160 failed checks | pass | KI-1962, KI-1963 (re-bind EADDRINUSE loop to the deadline) |
| rpcrt4 cstub/generated/ndr_marshall/rpc_async | pass | pass | pass | |


## B4012 Windows socket follow-ups (KI-1961..1964), 2026-12-07

Same knobs as F1689; baseline reused from F1689 after2. Boot 1 `after1` = 790302b01 + 9732ebe57 (KI-1961, KI-1962); boot 2 `after2b` = + 3cf8066bc (KI-1968 handoff). Logs `/home/nd/oxide/lane-scratch/B4012/after1`, `/home/nd/oxide/lane-scratch/B4012/after2b`.

| unit | F1689 | after1 | after2b | baseline | note |
|---|---|---|---|---|---|
| ws2_32:afd | crash, 23 failed | timeout, 90 failed | crash (0xc0000005 after afd.c:1784), 50 failed, 8 s | pass | afd.c:136/142/219 sub-name opens pass (KI-1961); afd.c:280/325/364 pass (KI-1968); rest KI-1966 |
| ws2_32:sock | timeout, 160 failed | timeout, 30 failed | timeout, 30 failed | pass | sock.c:1083 x128 gone (KI-1962); do_test 0 short stream (KI-1965) then port held (KI-1963); sock.c:2608 KI-1967 |
| rpcrt4:server | crash (1722 at server.c:2828) | crash, unchanged | crash, unchanged | pass | KI-1964 |
| ws2_32:protocol, rpcrt4 rpc/cstub/generated/ndr_marshall/rpc_async | pass | pass | pass | pass | |

## B4014 Windows socket stream loss and AFD follow-ups (KI-1965, KI-1966, KI-1964), 2026-12-07

Same knobs as B4012, WINETEST_MODULES=ws2_32,rpcrt4; before = B4012 after2b. Boot 1 `after1` = 1b8a1ad31 (FIN behind unsent tail) + 7fc7dd85d (poll issue scan state flags) + b1a97c46f (NtCancelIoFile reaches sockets); boot 2 `after2` = + ee18a5bd0 (normal read steps over out-of-line urgent byte) + 745615c48 (CLOSE-WAIT processes ACKs) + 8095a5cbb (held poll completes on first entry), with WINETEST_REPORT_SUCCESS=rpcrt4:server. Logs `/home/nd/oxide/lane-scratch/B4014/after1`, `/home/nd/oxide/lane-scratch/B4014/after2`.

| unit | B4012 after2b | after1 | after2 | baseline | note |
|---|---|---|---|---|---|
| ws2_32:afd | crash (0xc0000005 after afd.c:1784), 50 failed | fail, 49 failed, runs to end (1325 checks) | fail, 34 failed, runs to end | pass | crash gone; 385/444/871/944/1041-1287/1607-1616/1775-1784 pass; rest KI-1966 |
| ws2_32:sock | timeout, 30 failed | timeout, 10 failed | timeout, 12 failed | pass | sock.c:498/501 short stream gone (KI-1965 fixed); after1 still held the port after sock.c:1169; after2 runs on to oob/mixed tests (577/853), one do_test 0..2 still times out (KI-1973); 1596/1712/2608 unchanged |
| rpcrt4:server | crash (1722 at server.c:2828) | timeout | timeout | pass | tcp_basic child now fails its first connect (1722) and the parent hangs; not attributed (KI-1964) |
| ws2_32:protocol, rpcrt4 rpc/cstub/generated/ndr_marshall/rpc_async | pass | pass | pass | pass | |

## B4015 TCP close states (KI-1971, KI-1973, KI-1964), 2026-12-07

Same knobs as B4014 (WINETEST_MODULES=ws2_32,rpcrt4, unit timeout 300 s, deadline floor 120 s, baseline reused), WINETEST_REPORT_SUCCESS=ws2_32:sock,rpcrt4:server; before = B4014 after2. Boot 1 `run1` = a2dcb4331 (close-side state machine, RFC 5961 resets, orphan close, tcp_poll readiness); boot 2 `run2` = + 5288bd238 (reset for segments reaching no socket, KI-1982). Logs `/home/nd/oxide/lane-scratch/B4015/run1`, `/home/nd/oxide/lane-scratch/B4015/run2`.

| unit | B4014 after2 | run1 | run2 | baseline | note |
|---|---|---|---|---|---|
| ws2_32:afd | fail, 34 failed | fail, 25 failed | fail, 25 failed | pass | afd.c:1416-1421 (close_with_rst reaches the peer as AFD_POLL_RESET) and 2067-2096 now pass; rest KI-1966 |
| ws2_32:sock | timeout, 12 failed (hung at sock.c:1169) | timeout at sock.c:8991 | timeout at sock.c:9037 | pass | all do_test waits at sock.c:1169 pass (KI-1973 fixed); run1 hung on connects to a closed port (KI-1982, fixed run2); run2 stops at reconnect-after-refusal EALREADY (KI-1984), 8988 KI-1985; 788 failed lines in newly reached sections (KI-1986) |
| rpcrt4:server | timeout | crash (exit 0x6be in test_reconnect; tcp_basic child past the 1335 wait) | pass (2226 checks, 0 failed) | pass | tcp_basic child still traces Exception 1722 (KI-1964, open: no IPv4 listener on the port) |
| ws2_32:protocol, rpcrt4 rpc/cstub/generated/ndr_marshall/rpc_async | pass | pass | pass | pass | |

## B4016 NT thread/process hangs (KI-1883, KI-1884, KI-1885, KI-1902), 2026-12-07

`make winetest-x86` WINETEST_MODULES=kernel32,ntdll, WINETEST_UNITS=kernel32:process,debugger,sync + ntdll:thread,sync,exception, WINETEST_REPORT_SUCCESS on process/debugger/thread. Before = B4001 final (§14). Boot 1 `run1` = 065f7ae4a (completion-port last close signals the port) + 5ba8a6201 (NtSuspendProcess per thread, freeze bypass) + 0d8ed001f (never-run thread context = startup record) + 0ae265237 (fatal signal starts a never-run suspended child) + 6c87af42c (exit-process debug event from the last exiting member), standard deadlines; boot 2 `run2` = + df94ae781 (freeze bypass through the native thread factory), deadline floor and ceiling 180 s. Not boot-verified: 7367fa31f (factory threads take TEB loader flags; thread.c:448-452). Logs `/home/nd/oxide/lane-scratch/B4016/run1`, `/home/nd/oxide/lane-scratch/B4016/run2`.

| unit | B4001 | run1 | run2 (180 s) | baseline | note |
|---|---|---|---|---|---|
| ntdll:sync | timeout, 0 failed | completes, 1 failed (857) | completes, 0 failed | pass | KI-1902 fixed: test_completion_port_scheduling waited on a port whose last handle closed; 857 one-off child wait (KI-1990) |
| ntdll:thread | timeout, 0 failed | timeout after thread.c:305 | completes, 15 failed | pass | KI-1885 fixed: test_thread_bypass_process_freeze froze itself; left 329-354 NtAllocateReserveObject/NtQueueApcThreadEx unpublished (KI-1988), 369 (KI-0839), 448-452 skip-thread-attach on factory threads (7367fa31f, unverified) |
| kernel32:process | timeout, 106 failed | timeout, 45 children | timeout, 45 children, 139 failed | pass | stops after pseudoconsole_cui[0] at both deadlines: ClosePseudoConsole wait (KI-1987); SuspendProcessState/NewThread never reached (KI-1884 open, fixes unverified) |
| kernel32:debugger | timeout, 0 failed | timeout at 757 | timeout, 29 failed | pass | crash_and_winedbg and crash_and_debug: the AeDebug debugger child never releases the crashing child, even without attach (KI-1883 open) |
| kernel32:sync | ran to end, 3 failed | 3 failed | 3 failed | 2 failed | unchanged |
| ntdll:exception | 11 failed lines, exit 0 | exit 0 | exit 0 | exit 5 | unchanged; 3204-3207 debug registers (KI-1989) |

## B4019 TCP connect semantics (KI-1984, KI-1985, KI-1980, KI-1964, KI-1986), 2026-12-07

Same knobs as B4015 (WINETEST_MODULES=ws2_32,rpcrt4, unit timeout 300 s, deadline floor 120 s, baseline reused from B4015 run2, WINETEST_REPORT_SUCCESS=ws2_32:sock,rpcrt4:server); before = B4015 run2. Boot `run1` = 689f8b49e (socket-level connect state, UDP6 connect source, queued AFD connect left to the pump, SYN-SENT close silent); boot `run2` = + 4efd790aa (queued connect hands off pending) faulted in the kernel before any unit ran (#DF in context switch, KI-2000). Logs `/home/nd/oxide/lane-scratch/B4019/run1`, `/home/nd/oxide/lane-scratch/B4019/run2`.


| unit | B4015 run2 | run1 | baseline | note |
|---|---|---|---|---|
| ws2_32:sock | timeout at sock.c:9037, 788 failed | timeout at sock.c:13588, 810 failed | pass | 9037 (KI-1984), 8865/8988 (KI-1985) pass; 8892 still sync (race closed by 4efd790aa, not booted); newly reached 10994-13588 (KI-1997); clusters filed KI-1991..1996; one do_test wait at 1169 (KI-1998) |
| ws2_32:afd | fail, 25 failed | fail, 32 failed | pass | not triaged here (KI-1966) |
| rpcrt4:server | pass (tcp_basic child Exception 1722) | crash, exit 0x6be after server.c:2591 | pass | tcp_basic child passes 168 checks (KI-1964 fixed); later crash KI-1999 |
| ws2_32:protocol, rpcrt4 rpc/cstub/generated/ndr_marshall/rpc_async | pass | pass | pass | |

## B4021 NT conpty/debugger/context (KI-1883, KI-1884, KI-1987, KI-1988, KI-1989), 2026-12-07

`make winetest-x86` WINETEST_MODULES=kernel32,ntdll, WINETEST_UNITS=kernel32:process,debugger,console + ntdll:thread,exception, WINETEST_REPORT_SUCCESS on process/debugger/thread; every unit now leaves `<unit>.snap` (per-task state, park site, syscall, stack) when it nears its deadline. Before = B4016 run2. `run1` = 8a5cf68f2 (APC reserve objects) + aa3473e76 (debug registers, EFlags), standard deadlines; `run2` = + 2ad47cffb (native termination ends killable waits) + a1234166e (reverted after this run), deadline floor and ceiling 180 s. Logs `/home/nd/oxide/lane-scratch/B4021/run1`, `/home/nd/oxide/lane-scratch/B4021/run2`.

| unit | B4016 run2 | run1 | run2 (180 s) | baseline | note |
|---|---|---|---|---|---|
| ntdll:thread | 15 failed | 1 failed | 1 failed | pass | KI-1988/KI-0839 fixed (329-369); 451 left (7367fa31f area) |
| ntdll:exception | 11 failed lines, exit 0 | 0 failed | 0 failed | exit 5 | KI-1989 fixed: debug registers kept, hw breakpoint + single-step test 3403 passes |
| kernel32:process | timeout after pseudoconsole_cui[0] | timeout (47 s deadline) at pseudoconsole_cui[0] | timeout at 4157, 169 failed | pass | KI-1987 fixed: 30 pseudoconsole contexts run; now hangs in test_SuspendProcessState (KI-1884: suspended main thread context is not its start record) |
| kernel32:debugger | timeout at 757 | timeout | timeout, 29 failed | pass | KI-1883 open: winedbg waits in the remote break-in creation; crashing child parked at the suspend checkpoint |
| kernel32:console | not run | 3 failed | 3 failed | pass | unchanged (6230: no console handle under the runner) |

## B4024 desktop window record + DC_ATTR ownership (KI-1922, KI-1924), 2026-12-07

`make winetest-x86`, before = B3996 after-run. Boot 1 (`run`, 03130f45d, no desktop-process launch): WINETEST_MODULES=user32,gdi32 units clipboard/win/monitor/mapping/dc/clipping — gdi32 module never ran (9p `units.tsv` read EIO in the guest). Boot 2 (`run2`, same kernel): gdi32 mapping/dc/clipping. Both boots ran without the desktop process, which retired the display after wineboot (GetDC(0)/CreateDC DISPLAY NULL); b8926c9bd restores the launch, unbooted (KI-2013). Logs `/home/nd/oxide/lane-scratch/B4024/{run,run2}`.

| Unit | Before failed / exit | After failed / exit | Note |
|---|---|---|---|
| user32:clipboard | 132 / 0x84 | 42 / 0x2a | no error-1400 left (KI-1924); rest KI-2005 |
| user32:win | 47 / assert win.c:2613 | 83 / timeout | runs past the MDI assert (desktop parent accepted); no new failure before 2613; 5056 passes |
| user32:monitor | 88 lines / 0x6c | 88 lines / 0x6c | unchanged |
| gdi32:mapping | 70 / 0x46 | 175 / 0xaf | SetMapMode/SetLayout pass (113-128, 278); 394-714 on GetDC(0) NULL without the desktop process (KI-2013) |
| gdi32:dc | 1097 / 0xff | 161 / 0xa2 | not comparable: CreateDC("DISPLAY") NULL at dc.c:44 (KI-2013) |
| gdi32:clipping | 6 / 0x08 | 23 / 0x19 | clipping.c:36 CreateWindow(parent desktop) passes; 287+ GetDC(NULL) NULL (KI-2013) |

Verification boot 3 (`run3`, 11e65b538 = with the restored desktop-process launch), WINETEST_MODULES=gdi32,user32 units mapping/dc/clipping/clipboard/win: halted at 10.46 s on an unhandled #DE (vector 0) right after the first user32 init following wineboot, before any unit ran (KI-2014); the dump is cut at `[FAULT] vec=00` because the harness kills on the token (KI-2015). KI-2013 stays open. Log `/home/nd/oxide/lane-scratch/B4024/run3/boot/uart.log`.

Verification boot 4 (`run4`, 90604ca9c = harness drains the fault dump, desktop record per-monitor aware): halted at 7.6 s on a kernel task-stack overflow (#DF, guard page hit, repeated KAlloc::alloc frames x11) right after explorer initialised user32, before any unit ran. The boot-3 "vec=00" was the harness cutting the dump (KI-2015, fixed); the fault is KI-2014. No unit results; KI-2013 open. Log `/home/nd/oxide/lane-scratch/B4024/run4/boot/uart.log`.

Verification boot 5 (`run5`, 7ab243139 = resolve_for_current frame 5120 B -> 160 B; nt-desktop-launch chain 17112 B -> 12152 B): boots clean, no fault, all units ran. Same results as run2: clipboard 51 / 0x2a (before 141), win 83 / timeout (before 47 / assert at 2613), mapping 175 / 0xaf (before 70), dc 161 / 0xa2 (before 1097; CreateDC DISPLAY NULL at dc.c:44), clipping 23 / 0x19 (before 6; GetDC(NULL) NULL at 287). Display DCs remain KI-2013. Log `/home/nd/oxide/lane-scratch/B4024/run5/boot/uart.log`.

Discriminating boot of origin/main 108f794bb (`main-run`, detached worktree), gdi32:dc + gdi32:mapping: dc 165 / 0xa6 (CreateDC DISPLAY NULL at dc.c:44), mapping 176 / 0xb0 (GetDC(0) NULL from 394). The display-DC failure is pre-existing on main (KI-2013), not a B4024 regression. Log `/home/nd/oxide/lane-scratch/B4024/main-run/boot/uart.log`.
## B4026 NT suspended main thread / debugger remote creation (KI-1884, KI-1883), 2026-12-07

`make winetest-x86` WINETEST_MODULES=kernel32,ntdll, WINETEST_UNITS=kernel32:process,kernel32:debugger,ntdll:thread,ntdll:exception, WINETEST_REPORT_SUCCESS on process/debugger/thread, deadline floor and ceiling 180 s, baseline reused from B4021 run2. Before = B4021 run2. `run1` = 3b4e15cfe (native start and system work are held by no NT suspension; the initial thread enters the runtime thunk through the kernel `START` op; NtCreateUserProcess and factory creation complete at the child's start entry; remote creation runs on an NT thread). One boot. Logs `/home/nd/oxide/lane-scratch/B4026/run1`.

| unit | B4021 run2 | run1 | baseline | note |
|---|---|---|---|---|
| kernel32:process | timeout at 4157, 169 failed | completes in 32 s, 152 failed | pass | KI-1884 fixed: suspended main thread context is its startup record (4039-4135 pass), resumed child connects the pipe; newly reached 4157-end; left PEB/TEB pre-loader fields KI-2006, 1287/4784/4934/4954 not triaged |
| kernel32:debugger | timeout at 757, 37 passes | timeout after 1749, 746 passes | pass | KI-1883 hang fixed (winedbg remote break-in completes); open: 1457 event pid (KI-1883), AeDebug test-exe debugger never runs (KI-2008), single step after breakpoint (KI-2007) |
| ntdll:thread | 1 failed | 1 failed | pass | unchanged (451) |
| ntdll:exception | 0 failed | 0 failed | exit 5 | unchanged |


## B4025 remote mlock owner, killable registry calls (KI-1934, KI-1891), 2026-12-07

`make winetest-x86` WINETEST_MODULES=kernel32,ntdll,advapi32, WINETEST_UNITS=kernel32:virtual,ntdll:virtual,advapi32:registry,kernel32:process, standard deadlines. Kernel = db33fb0c2 (one mlock owner for any mm; remote NtLock/UnlockVirtualMemory admitted) + 08c3e805f (registry gate and reply reads killable) on origin/main 8669ee70c. Before = B4001 (virtual units), B4004 (registry), B4016 run2 (process). Boot `run1` hung system-wide before any unit finished (KI-2009); boot `run2` (same image) ran every unit. Logs `/home/nd/oxide/lane-scratch/B4025/run1`, `/home/nd/oxide/lane-scratch/B4025/run2`.

| unit | before | run2 | baseline | note |
|---|---|---|---|---|
| advapi32:registry | fail: 1605/1629, 4540-4551 | timeout at 31 s (deadline 30 s) after registry.c:4516, 18 failed (3190-3253 WOW64 views) | fail | KI-1891 fixed: 1605/1629 pass, no `[WINDOWS-NT-REG-HIVE] unsuccessful reply`; cut before Perflib by the 30 s deadline (KI-2012) |
| kernel32:virtual | 1514 / crash after 4833 | 1513 / exit 0xc0000005 after 4650 | pass | VirtualLock/VirtualUnlock 2653-2824 pass; remote lock not exercised by any unit (hosted only) |
| ntdll:virtual | 741 / exit 0 | 741 / exit 0 | pass | unchanged |
| kernel32:process | timeout, 139 failed | timeout, 92 failed | pass | not triaged here |

B4025 follow-up boots after merging main 2e177df60 + ed2b464fc (hung-task report names the rwsem owner): run3/run4 invalid (stale rootfs, every unit "native factory registration failed", KI-2020); run5 (WINETEST_REBUILD_ROOTFS=1) and run6 clean, no hung task. Logs `/home/nd/oxide/lane-scratch/B4025/run{5,6}`, uart copies `run{1..6}-uart.log`. Boots with B4025: 3 clean of 4 valid (run1 hung, KI-2009).

| unit | run5 | run6 | note |
|---|---|---|---|
| advapi32:registry | timeout at 31 s, 18 failed | exit 22 at 24 s, 22 failed, 7345 tests | 1605/1629 pass in both; completing within the 30 s deadline is timing (KI-2012) |
| kernel32:virtual | 1514 / exit 0xc0000005 | 1513 / exit 0xc0000005 | as run2 |
| ntdll:virtual | 741 / exit 0 | 741 / exit 0 | unchanged |
| kernel32:process | timeout, 66 failed | timeout, 116 failed | not triaged here |
## B4028 display DCs NULL in winetest (KI-2013), 2026-12-07

`make winetest-x86` WINETEST_UNITS=gdi32:dc,gdi32:mapping,gdi32:clipping,user32:monitor, baseline reused. Cause: harness order, not a kernel regression. Before (`before`, 3344aed5f): `[WINDOWS-DISPLAY] bind` at 58.0 s, gdi32 units ran 47.8-55 s, so no connection served their desktop. B3996 passed dc.c:44 only because dc ran 14 s into a 14-unit gdi32 module. After (`after`, 9f97e7d4a): windows-desktop is `Type=notify` (ready = bound), guest waits for the unit active; bind 55.3 s, first unit 57.8 s. No-display behaviour itself: KI-2019. Logs `/home/nd/oxide/lane-scratch/B4028/{before,after}`.

| Unit | Before failed | After failed | Note |
|---|---|---|---|
| gdi32:dc | 162 | 91 | dc.c:44 CreateDC("DISPLAY") passes; first failures dc.c:48 colours (as B3996) |
| gdi32:mapping | 175 | 8 | GetDC(0) passes (394-714); left 320-328 clip box |
| gdi32:clipping | 25 | 5 | GetDC(NULL) passes; left 259 ExtCreateRegion, 137, 383 |
| user32:monitor | 128 | 108 | first failure monitor.c:153 DeviceKey |

## B4031 AFD connected-UDP select, complete-async completion (KI-1991, KI-1994; KI-1992, KI-1999 narrowed), 2026-12-07

`make winetest-x86` WINETEST_MODULES=ws2_32,rpcrt4, unit timeout 300 s, deadline floor 120 s, baseline reused from B4019 run1, WINETEST_REPORT_SUCCESS=ws2_32:sock,rpcrt4:server. Before = B4019 run1. `run1` = 023d443b6 (poll issue scan polls each entry's own interest through the pump's poll-event owner; complete-async delivers error statuses through the completion path). One boot. Logs `/home/nd/oxide/lane-scratch/B4031/run1`.

| unit | B4019 run1 | run1 | baseline | note |
|---|---|---|---|---|
| ws2_32:sock | timeout at 13588, 810 failed | timeout at 13588, 212 failed | pass | KI-1991 fixed (3179/3302, 512 lines); KI-1994 fixed (6056-6085, 6284-6314); also gone: 1169, 8892, 11564-11668; no new failing line; is_message=1 set unchanged: message select arrives with no window (KI-1992 narrowed to message-only window creation) |
| ws2_32:afd | fail, 26 failed lines | fail, 18 failed lines | pass | 914-923 and 1424 now pass; no new failing line |
| rpcrt4:server | crash 0x6be after 2591 | same | pass | KI-1999: ncacn_np call fails in test_reconnect's 32-thread phase; named pipes, not AFD |
| ws2_32:protocol, rpcrt4 rpc/cstub/generated/ndr_marshall/rpc_async | pass | pass | pass | |

## B4035 named pipes under RPC load (KI-1999 narrowed, KI-1915 fixed, KI-2024 filed), 2026-12-07

`make winetest-x86`, unit timeout 300 s, deadline floor 120 s, WINETEST_REPORT_SUCCESS=rpcrt4:server, WINETEST_WINEDEBUG=+pid,warn+rpc (new knob). Before = B4031 run1 (rpcrt4), B3992 run2 (pipe units). `run1` = f59ba2423 (no kernel change; rpcrt4:server only); `run2` = c63283ee4 (no kernel change; four units). Not boot-verified: f0f139970 (KI-2024). Logs `/home/nd/oxide/lane-scratch/B4035/run1`, `/home/nd/oxide/lane-scratch/B4035/run2`. Two boots.

| unit | before | run1 | run2 | baseline | note |
|---|---|---|---|---|---|
| rpcrt4:server | crash 0x6be after 2591 | pass (2271 checks) | crash 0x6be after 2591 | pass | KI-1999 intermittent (3/5 crash); run2 client response-header read fails with an error status, server sees no failure |
| rpcrt4:rpc | pass | — | pass | pass | |

| kernel32:pipe | 12 failed (2874 x4, 3131 x6, 3468, 3483) | — | pass (38455 checks) | pass | KI-1915 fixed by 9e7edf3dd |
| ntdll:pipe | 7 failed (1688-1702, 2810) | — | 6 failed (515, 519, 1824, 1827 + 2) | pass | old lines pass; new lines are KI-2024 (own APC ends sync wait as STATUS_USER_APC), fixed unverified in f0f139970 |

## B4034 message-only windows (KI-1992, KI-1297), 2026-12-07

`tools/winetest/run.py`, unit timeout 300 s, deadline floor 120 s, kernel 6092c0e21. Boot `run1`: WINETEST_UNITS=ws2_32:sock,user32:clipboard,user32:win,user32:msg — sock and clipboard used the 1040 s budget, win/msg not run. Boot `run2`: user32:win,user32:msg — runner wedged at 0/2 after msg activity stopped at 83 s, no logs written back (KI-2030). Logs `/home/nd/oxide/lane-scratch/B4034/run1`, `/home/nd/oxide/lane-scratch/B4034/run2`.

| Unit | Before (B4031 run1 / B4024 run5) | After | Note |
|---|---|---|---|
| ws2_32:sock | timeout at 13588, 212 failed | crash 0xc0000005 after 11459, 103 failed | is_message=1 set 6601-7488 (~130 lines) passes: CreateWindow("Message", HWND_MESSAGE) finds its class at user32 init (KI-1992 fixed); left 7331/7351 OOB-as-FD_READ (KI-2027); new 11455-11459 completion-port abort timeout + NULL deref crash, not attributed (KI-2028) |
| user32:clipboard | 42 / 0x2a | 42 / 0x2a | identical failing-line set |
| user32:win | 83 / timeout (test_mdi, before test_hwnd_message) | not measured | KI-2030 |
| user32:msg | 575 / timeout | not measured | KI-2030 |

KI-2030 attribution: boot `run3` (branch on a quiet box, UNIT_TIMEOUT 600, budget 1640 s) and boot `main-ab` (3ac9f98cc, the same main without this change, same settings) both stall the same way: user32:msg activity stops at ~81-83 s, then RCU grace periods never complete, so no unit log is written back and user32:win never starts. The wedge is on main, not caused by the message-only change. Logs `/home/nd/oxide/lane-scratch/B4034/run3`, `/home/nd/oxide/lane-scratch/B4034/main-ab`.

## B4030 NT single step, AeDebug, pre-loader PEB (KI-2007, KI-2008, KI-2006), 2026-12-07

`make winetest-x86` WINETEST_MODULES=kernel32,ntdll, WINETEST_UNITS=kernel32:debugger,kernel32:process,ntdll:exception,ntdll:thread, REPORT_SUCCESS on process/debugger/thread, deadline floor and ceiling 180 s, baseline reused from B4026 run1. `run1` = 2c3886dbd. One boot. Logs `/home/nd/oxide/lane-scratch/B4030/run1`.

| unit | B4026 run1 | run1 | note |
|---|---|---|---|
| kernel32:debugger | timeout after 1749 | not reported | reached its 180 s deadline, then the guest `pkill` blocked on an mm rwsem with kernel32_test.exe and an NT child (KI-2033, KI-2009 signature); log never copied |
| kernel32:process | 152 failed | not run | same wedge |
| ntdll:exception | exit 5, 1-line log | crash, 21 failed | runs further: Dr6 ffff0ff0 (KI-2035), int 0x2d becomes AV (KI-2034) |
| ntdll:thread | 1 failed (451) | 1 failed (451) | unchanged |

Harness: `progress 0/4` is by design (the counter prints only at multiples of 10). Fixes KI-2006/2007/2008 are hosted-verified only.

`run2` = 439775511 (run1 tree + origin/main incl. ed2b464fc hung-task holder report), units kernel32:debugger,kernel32:process,ntdll:exception. One boot, no wedge (zero hung-task reports; KI-2033 did not recur). Logs `/home/nd/oxide/lane-scratch/B4030/run2`.

| unit | B4026 run1 | run2 | note |
|---|---|---|---|
| kernel32:debugger | timeout after 1749, 746 passes | completes in 91 s, 1790 passed, 189 failed | KI-2007 fixed: 1719-1729 single steps pass; KI-2008 fixed: AeDebug test-exe debugger runs (718/722 pass in every mode); new frontier KI-2037 (1741, 1980-2184, 559, 691) |
| kernel32:process | 152 failed | 145 failed | KI-2006 fixed: 4103-4149 pass; left console/std-handle 1644-1724 (KI-1881), 3400-3443, 1287 |
| ntdll:exception | exit 5, 1-line log | crash at int 0x2d | KI-2034, KI-2035 |

## B4044 NT #GP decode, CONTEXT Dr6/segments, null LDT (KI-2034, KI-2035, KI-2037 narrowed), 2026-12-07

`make winetest-x86` WINETEST_MODULES=kernel32,ntdll, WINETEST_UNITS=ntdll:exception,kernel32:debugger,kernel32:process,ntdll:thread, REPORT_SUCCESS on debugger/exception, deadline floor and ceiling 180 s, baseline reused from B4030 run2. Logs `/home/nd/oxide/lane-scratch/B4044/run{1,2}`.

`run1` = 6368426d3: kernel halt in ntdll:exception prot_fault entry 16 (`mov $0xbeef,%gs`): LDTR was the CPU reset image (base 0), the descriptor read faulted as supervisor (KI-2051). Fixed c79ed315f. `run2` = c79ed315f, no kernel fault.

| unit | B4030 run2 | B4044 run2 | note |
|---|---|---|---|
| ntdll:exception | crash at int 0x2d, 20 failed | crash at prot_fault entry 36, 17 failed | KI-2034 fixed (9572-9593 pass, prot_fault int 0x2c/0x2d/privileged/LDT-selector entries 0-35 pass); KI-2035 fixed (3442-3470 segments, 9338/9420 Dr6 pass); left Wow64 9443-9537, FP codes 3512-3516/2697/2576 (KI-2050), GS-base crash at entry 36 (KI-2049, fix f7e68a753 not boot-verified) |
| kernel32:debugger | 189 failed, completes | timeout, 8 failed | 1741-1744, 1796, 1980-2184 cascade gone (stray int 0x2d thread); 1748 CreateRemoteThread 87 after uncontinued EXIT_THREAD (KI-2046); 1962 NO_MEMORY leaves 19 workers, 2006 loops to deadline (KI-2047); 691 (KI-2048); 559 passes |
| kernel32:process | 145 failed | 151 failed | not in scope; same console/std-handle families |
| ntdll:thread | 1 failed (451) | 1 failed (451) | unchanged |


## B4047 COM/OLE conformance: message wait arrivals, EMF DC, large fonts (KI-1894, KI-1945, KI-1946), 2026-12-07

`tools/winetest/run.py` deadline floor 120 s, kernel 0cc39e628 (39b638894 arrival-only msg wait + hardware changed bits; 775670cc1 EMF DC published with DC attributes; 0cc39e628 native text heights to 32767). `run1`: every ole32 (14) and oleaut32 (10) unit + user32:input, user32:msg, gdi32:metafile, 4 modules parallel. `run2`: ole32:dragdrop, ole32:clipboard, user32:input with WINETEST_PARALLEL=1 (attribution). Before = B4004 after-run (ole32/oleaut32), B3996 after-run (user32:input, gdi32:metafile), B4004 verify (user32:msg). Logs `/home/nd/oxide/lane-scratch/B4047/{run1,run2}`.

| unit | before | after | note |
|---|---|---|---|
| ole32:compobj | crash after 4306, 9 failed | pass, 0 failed (1228 checks) | KI-1894 fixed: 3059 and the implicit-MTA cascade (4350/4391/4413/4432/4306) pass |
| ole32:usrmarshal | 5 failed (EMF 12 bytes) | pass | KI-1945 fixed |
| ole32:ole2 | 13 failed (TYMED_ENHMF 0x8007000e) | pass | KI-1945 |
| ole32:clipboard | 6 failed | 2 failed | 912/1478/1705/1707 (EMF) pass; 1116/1134 WM_DRAWCLIPBOARD remain (KI-2005 family) |
| ole32:dragdrop | 0 failed | run1 91 failed, run2 0 failed | run1 = cursor contention with parallel user32:input (KI-2059), not the kernel |
| ole32 other 9 units | pass | pass | unchanged |
| oleaut32:olefont | 14 failed | 2 failed | KI-1946: size checks pass; 1211/1216 face substitution (KI-2057) |
| oleaut32:olepicture | crash after 741, 7 failed | 2 failed, completes | EMF picture/save pass; 741/991 IDI_APPLICATION icon (KI-2056) |
| oleaut32 other 8 units | pass | pass | unchanged |
| gdi32:metafile | 291 failed | 140 failed | CreateEnhMetaFile works; EMF DC drawing ops remain (KI-2058) |
| user32:input | 1302 (B3996), 1313 (B4004 verify, wait change without changed bits) | run1 1278, run2 1300 | run2 vs B3996: no new failing line, 1879/1895 now pass; B4004-verify 6365-6432 (0,0) not reproduced |
| user32:msg | 575 / timeout | 526 / timeout | no regression |

## B4054 comctl32 conformance (KI-1350 fixed, KI-1927 fixed, KI-2078..KI-2090 filed), 2026-12-07

`tools/winetest/run.py` WINETEST_MODULES=comctl32,user32, units = all 29 comctl32 + user32:class, WINETEST_PROBES=nonvolatile,sxs_temp. Stock Wine baseline: 30/30 pass. Raw: /home/nd/oxide/lane-scratch/B4054/{before,after1,after2}.

| boot | kernel | outcome |
|---|---|---|
| 1 (before) | 2efd784eb (origin/main) | all 30 units ran |
| 2 (after1) | 48655fb76 (B4054 fixes) | animate + both probes ran; guest wedged at 65 s (KI-2078 klog lock held across preemption) |
| 3 (after2) | 3a90e988b (main e43cdc614 + B4054) | wedged at 5 s in cgroup charge before any unit (KI-2079) |

No unit has a guest after-result except animate (0 → 0). B4054 fixes are hosted-tested only (KI-2083).

| unit | before failed / exit | mechanism | state |
|---|---|---|---|
| comctl32:static | 3529 / timeout | loop counter (ebx) jumps to 0xFF03, loop never ends | KI-2080 open; probe finds no clobbering call |
| user32:class | 430 / 0xff | RealGetWindowClass (~116), GetClassInfoA got W proc (14), hInstance/cbSize/small icon (~12), builtin module (~20) | fixed, unverified (KI-2083) |
| user32:class | (same) | TEMP unwritable → manifests (~80 cascade) | KI-2081 |
| user32:class | (same) | class identity by atom, CreateWindow drops instance (~60) | KI-2082 |
| comctl32:listview | 70 / 0x47 | destroy without WM_SHOWWINDOW/WM_WINDOWPOSCHANGING; WinEvent hook refused | fixed, unverified |
| comctl32:misc | 55 / timeout | builtin hInstance not zero (38); TEMP (9); hang in themed background | fixed / KI-2081 / KI-2089 |
| comctl32:listbox | 27 / 0x1b | TEMP (LB_DIR); WinEvent hook | KI-2081 / fixed |
| comctl32:imagelist | 16 / 0x10 | 32-bit alpha bitmap loses RGB | KI-2085 |
| comctl32:tab | 15 / 0x0f | focus messages through DefWindowProc; WinEvent hook | KI-2087 / fixed |
| comctl32:status, header, rebar | 11, 8, 3 | parent client rect +8 x +34 | KI-2084 |
| comctl32:treeview, monthcal | 10, 6 | destroy hide sequence | fixed, unverified |
| comctl32:combo | 7 | CC32SubclassInfo property; Marlett heights | KI-2088 |
| comctl32:button | 7 | no WM_KILLFOCUS to parent (focus left on destroyed child); WinEvent hook | fixed via destroy hide, unverified |
| comctl32:edit | 2 / timeout | context-menu loop waits on posted WM_CAPTURECHANGED | fixed, unverified (KI-2090) |
| comctl32:syslink | 2 / 0xc0000005 | ObjectFromLresult E_FAIL then null deref | KI-2086 |
| comctl32:dpa | 1 / 0xc0000005 | StgCreateDocfile(NULL) in TEMP fails, null deref | KI-2081 |
| propsheet 4, datetime 3, updown 2, trackbar 1, progress 1 | small | not classified | — |

| 8 units | 0 | animate, ipaddress, mru, pager, subclass, taskdialog, toolbar, tooltips | pass |

KI-1350: guest probe shows the 6.0 activation context binds C:\windows\winsxs\amd64_microsoft.windows.common-controls_…\comctl32.dll and LoadIconWithScaleDown resolves.

## B4058 account temp/profile and Gecko browser window (KI-2081, KI-2096 fixed; KI-2099..KI-2101 filed), 2026-12-07

`tools/winetest/run.py` WINETEST_MODULES=mshtml,user32,comctl32, WINETEST_UNITS=mshtml:{misc,dom,htmldoc},user32:class,comctl32:{misc,dpa}, WINETEST_PROBES=sxs_temp, WINETEST_BASELINE_DLLOVERRIDES= (stock Wine runs its own Mono/Gecko). One boot, kernel 9d78f72b8. Baseline 6/6 pass. Raw: /home/nd/oxide/lane-scratch/B4058/run1.

| unit | before | after | note |
|---|---|---|---|
| probe:sxs_temp | TEMP=C:\users\root\..., 4 failed (B4054) | 0 failed, TEMP=C:\users\oxide\AppData\Local\Temp | KI-2081: Default hive TEMP/TMP generalized to %USERPROFILE%; USERPROFILE from token user's ProfileList record |
| comctl32:dpa | 1 / 0xc0000005 (B4054) | pass (821 checks) | KI-2081 |
| mshtml:misc | init_browser "Could not create window", 0xc0000005 (B4056) | pass (244 checks) | KI-2096: WS_CHILD of the desktop window now a display top level |
| mshtml:dom | 36 failed (B4056) | 4 failed, timeout 120 s | Gecko document created; KI-2100 |
| mshtml:htmldoc | 2 failed (B4056) | 3 failed, timeout 120 s | KI-2100 |
| user32:class | 430 / 0xff (B4054) | ~30 failed, timeout (86 s vs 30 s deadline) | TEMP/manifest cascade gone; KI-2101, KI-2082 |
| comctl32:misc | 55 / timeout (B4054) | 0 failed, timeout (84 s) | TEMP checks pass; hang KI-2089 |

## B4059 logon environment, class versioning, work area, process kill (KI-2095, KI-2099, KI-2100, KI-2101 fixed; KI-2102..KI-2106 filed), 2026-12-07

`tools/winetest/run.py` WINETEST_MODULES=mshtml,user32,kernel32,userenv, WINETEST_UNITS=mshtml:{dom,htmldoc},user32:class,kernel32:environ,userenv:userenv, WINETEST_PROBES=sxs_temp, WINETEST_REPORT_SUCCESS=mshtml:dom, WINETEST_BASELINE_DLLOVERRIDES=. One boot, kernel 276a8eefa. Baseline 6/6 pass. Harness now writes `<unit>.progress` (5 s samples), per-thread signal state in snapshots, `<unit>.survivor` after a kill. Raw: /home/nd/oxide/lane-scratch/B4059/boot1.

| unit | before (B4058) | after | note |
|---|---|---|---|
| probe:sxs_temp | APPDATA, LOCALAPPDATA unset | all set (`C:\users\oxide\AppData\{Roaming,Local}`) | KI-2099: account service hive load writes volatile `Volatile Environment` |
| kernel32:environ | not run | pass (432) | |
| userenv:userenv | not run | pass (190) | |
| user32:class | ~30 failed, killed at 86 s (30 s deadline) | 83 failed, ends in 16 s | versioned/actctx failures (1535/1561/2028-2315) gone (KI-2101); test_instances reached for the first time: 75 failures KI-2103; #32770 real class KI-2102 |
| mshtml:dom | 4 failed (availHeight/availWidth E_FAIL), timeout | 0 failed, timeout (42.2k/44.1k checks) | KI-2100 work area fixed; per-document slowdown after 20 s KI-2104 |
| mshtml:htmldoc | 3 failed, timeout | 0 failed, timeout in "edit load" | message wait never satisfied KI-2105 |
| unit kill | dom process survived TerminateProcess + SIGKILL into the next unit | no survivor | KI-2095: other-process termination zaps every thread |

Teardown `system_powerdown` timeout (KI-2040) recurs, pre-existing on every run since B4054.

## B4085 Office DLL conformance: riched20, usp10, msi, msxml3, gdiplus, windowscodecs, uxtheme (KI-2173..KI-2184), 2026-12-08

`tools/winetest/run.py` WINETEST_MODULES=riched20,usp10,msi,msxml3,gdiplus,windowscodecs,uxtheme (all 50 units), WINETEST_BASELINE_DLLOVERRIDES= (empty). One headless boot, kernel c85acf066 (origin/main). Wine 11.16, per-unit timeout 120 s, 4 modules in parallel. Baseline (same build, host, Xvfb): 49/50 pass, msi:install 1 failed check. Oxide: 30 pass, 6 fail, 6 crash, 3 timeout, 5 not run. Raw: /home/nd/oxide/lane-scratch/B4085/run1.

| unit | oxide | oxide failed / checks | host failed / checks | cause |
|---|---|---|---|---|
| riched20:editor | fail 0xff | 440 / 10701 | 0 / 10699 | CreateWindowEx NULL on full display queue (KI-2173, fixed) |
| riched20:richole | crash 0xc0000005 | 2 / — | 0 / 181430 | KI-2173 (NULL window, then null deref) |
| riched20:txtsrv | fail 1 | 1 / 215 | 0 / 215 | KI-2182 |
| usp10:usp10 | crash 0xc0000135 | 0 / — | 0 / 16711 | forwarder-only builtin DLL not loaded (KI-2176) |
| msi:action | crash 0xc0000005 | 1102 / — | 0 / 3556 | 1603 install cascade, elevated child lacks HKCU Shell Folders (KI-2178) |
| msi:install | fail 0xff | 417 / 4456 | 1 / 4481 | KI-2178 |
| msi:msi | fail 0x6a | 106 / 4514 | 0 / 4601 | KI-2178 |
| msi:package | fail 8 | 7 / 4635 | 0 / 4635 | KI-2179 |
| msi:automation, db, format, patch, record, source, suminfo | pass | 0 | 0 | automation 865 vs 1036 and patch 124 vs 293 checks (skips) |
| msxml3:httpreq | timeout | 0 / no output | 0 / 417 | KI-2181 |

| msxml3:domdoc, saxreader, schema, xmldoc, xmlparser, xmlview | pass | 0 | 0 | |
| gdiplus:font | crash 0xc000008e | 0 / no output | 0 / 770 | FP trap in a user callback, resume at unmapped rip (KI-2175) |
| gdiplus:brush | timeout | 0 / no output | 0 / 1178 | KI-2175 (same fault at 23.559 s) |
| gdiplus:graphics | timeout | 0 / no output | 0 / 5610 | KI-2175; its kill coincided with the GNOME session ending (KI-2177) |
| gdiplus:image, matrix | crash (nsenter) | not started | 0 / 6046, 115 | KI-2177 harness lost the session |
| gdiplus:metafile, pathiterator, pen, region, stringformat | not run | — | 0 | KI-2177 (metafile hung the runner; budget expired) |
| gdiplus:customlinecap, graphicspath | pass | 0 | 0 | |
| windowscodecs:bitmap | fail 10 | 10 / 659 | 0 / 659 | GetIconInfo(NULL) last error (KI-2174, fixed, 1); 8 bpp DIB pixels read zero (KI-2180, 9) |
| windowscodecs: 14 other units | pass | 0 | 0 | bmpformat, converter, dds, gif, ico, info, jpeg, metadata, palette, png, propertybag, stream, tiff, wmp |
| uxtheme:system | pass | 0 / 22250 | 0 / 22252 | |

Also filed: KI-2183 (a frame submitted to a full queue is dropped, not back-pressured).

Verification boot (fixed units only; kernel 812ef1fb9 = c85acf066 + the two fixes; raw /home/nd/oxide/lane-scratch/B4085/run2; baseline 3/3 pass):

| unit | before (run1) | after (run2) | note |
|---|---|---|---|
| riched20:editor | 440 failed / 10701 | 32 failed / 10699 | KI-2173 fixed: 0 `WINDOWS-WINDOW-CREATE-FAIL` lines (41 before); remaining 32 are scrollbar page/range and EM_SCROLL (KI-2184) |
| riched20:richole | crash 0xc0000005 | 1 failed / 181430 | KI-2173 |
| windowscodecs:bitmap | 10 failed | 10 failed | KI-2174 unchanged (line 760 still S_OK); KI-2180 open |

## B4126 Office core COM/shell DLL sweep (KI-1878, KI-2346..KI-2352), 2026-12-09

`make winetest-x86` WINETEST_BASELINE_DLLOVERRIDES= (empty), Wine 11.16, 4 modules parallel, deadline floor 30 s. sweep1: 10 modules, kernel 438b75206, halted at 192 s on a kernel stack overflow (KI-2346) after 96/123 units; sweep2: the 27 unreached units, kernel 37134bab3 (adds `[FAULT] trace=`), all ran, no fault. verify3: 32 units, kernel 64d005c3d3, floor 60 s, no fault. Host = same Wine on host Linux, Xvfb. Raw: /home/nd/oxide/lane-scratch/B4126/{sweep1,sweep2,verify3}.

| Module | Units | pass | fail | crash | timeout | failed checks | host pass | host failed checks |
|---|---|---|---|---|---|---|---|---|
| ole32 | 14 | 12 | 1 | 0 | 1 | 2 | 13 | 2 |
| oleaut32 | 10 | 8 | 2 | 0 | 0 | 4 | 10 | 0 |
| rpcrt4 | 6 | 6 | 0 | 0 | 0 | 0 | 6 | 0 |
| shell32 | 19 | 14 | 4 | 0 | 1 | 12 | 16 | 62 |
| shlwapi | 11 | 10 | 1 | 0 | 0 | 2 | 11 | 0 |
| comctl32 | 29 | 13 | 14 | 1 | 1 | 254 | 29 | 0 |
| comdlg32 | 5 | 2 | 2 | 0 | 1 | 7 | 5 | 0 |
| msxml3 | 7 | 4 | 3 | 0 | 0 | 4 | 7 | 0 |
| urlmon | 7 | 7 | 0 | 0 | 0 | 0 | 7 | 0 |
| windowscodecs | 15 | 14 | 0 | 1 | 0 | 1 | 15 | 0 |
| **total** | 123 | 90 | 27 | 2 | 4 | 286 | 119 | 64 |

Per unit, sweep1/sweep2 (failures: summary count; `*` = no summary line, failing checks counted in the log; exit: wtrun exit, `timeout` = per-unit deadline).

| Unit | failures | exit | host failures | cause / row |
|---|---|---|---|---|
| ole32:clipboard | 2 | 2 | 2 | WM_DRAWCLIPBOARD (KI-2005 family); host fails the same 2 |
| ole32:storage32 | 0* | timeout | 0 | not a hang: 30 s floor; passes in 47 s at floor 60 (verify3); KI-2348 |
| ole32: compobj, defaulthandler, dragdrop, errorinfo, hglobalstream, marshal, moniker, ole2, ole_server, propvariant, stg_prop, usrmarshal | 0 | 0 | 0 | pass |
| oleaut32:olefont | 2 | 2 | 0 | face resolves to Liberation Mono (KI-2057, GDI fonts lane) |
| oleaut32:olepicture | 2 | 2 | 0 | IDI_APPLICATION icon (KI-2056) |
| oleaut32: dispatch, safearray, tmarshal, typelib, usrmarshal, varformat, vartest, vartype | 0 | 0 | 0 | pass |
| rpcrt4: cstub, generated, ndr_marshall, rpc, rpc_async, server | 0 | 0 | 0 | pass |

| shell32:brsfolder | 0 | 0 | 3 |  |
| shell32:ebrowser | 0 | 0 | 57 |  |
| shell32:recyclebin | 2 | 2 | 0 | size/count 0 after delete-to-recycle (KI-2352) |
| shell32:shelldispatch | 1* | 1 | 0 | CSIDL_SYSTEMX86 absent (KI-2352) |
| shell32:shlexec | 4* | timeout | 0 | slow child processes, killed at 68 s (KI-2348) |
| shell32:shlfileop | 1* | 1 | 2 | SHGetFileInfoA("c:\") (KI-2352); host fails 2 other checks |
| shell32:systray | 4 | 4 | 0 | NIM_DELETE of unknown icon succeeds (KI-2352) |
| shell32: appbar, assoc, autocomplete, generated, progman_dde, shelllink, shellole, shellpath, shfldr_special, shlfolder, shlview, string | 0 | 0 | 0 | pass |
| shlwapi:ordinal | 2 | 2 | 0 | creation style corrections: fixed 64d005c3d3 (KI-2349); verify3 0 failed |
| shlwapi: assoc, clist, clsid, generated, istream, path, shreg, string, thread, url | 0 | 0 | 0 | pass |
| comctl32:button | 13 | 13 | 0 | SetFocus sequence button.c:877; verify3 28 with ole32:dragdrop in parallel (KI-2059 suspected, unattributed) |
| comctl32:combo | 7 | 7 | 0 | CC32SubclassInfo (KI-2088) |
| comctl32:datetime | 2 | 2 | 0 | window text after set |
| comctl32:edit | 4* | timeout | 0 | stops in oversized-font test (KI-2090 family) |
| comctl32:header | 7 | 7 | 0 | parent client width 678 vs 670 (KI-2084) |
| comctl32:imagelist | 1* | 1 | 0 | ImageList_Create 32 bpp (KI-2142) |
| comctl32:listbox | 7 | 7 | 0 | DlgDirList drives 5 vs 6 |
| comctl32:listview | 50 | 50 | 0 | custom-draw stages (msg 0x004e) |
| comctl32:misc | 137 | 137 | 0 | 19 control classes fail top-level CreateWindow; no WM_CTLCOLORSTATIC (KI-2351) |
| comctl32:propsheet | 4 | 4 | 0 | verify3 2: style lines 184/422 fixed by 64d005c3d3; 1674/1702 remain |
| comctl32:rebar | 3 | 3 | 0 | band heights 37 vs 29 |
| comctl32:static | 2 | 2 | 0 | no WM_CTLCOLORSTATIC (KI-2351) |
| comctl32:status | 10 | 10 | 0 | parent client width 680 vs 672 (KI-2084) |
| comctl32:syslink | 4* | 0xc0000005 | 0 | WinEvent create/namechange missing, ObjectFromLresult crash (KI-2086) |
| comctl32:treeview | 2 | 2 | 0 | colour ffffffff vs 00ffffff |
| comctl32:updown | 1* | 1 | 0 | CC32SubclassInfo (KI-2088) |
| comctl32: animate, dpa, ipaddress, monthcal, mru, pager, progress, subclass, tab, taskdialog, toolbar, tooltips, trackbar | 0 | 0 | 0 | pass |
| comdlg32:filedlg | 2* | timeout | 0 | slow (20 s to first line), 38 s deadline (KI-2348) |
| comdlg32:fontdlg | 4 | 4 | 0 | Symbol face -> Liberation Mono (GDI fonts lane) |
| comdlg32:itemdlg | 1* | 1 | 0 | REGDB_E_READREGDB transient (KI-2347); verify3 pass |
| comdlg32: finddlg, printdlg | 0 | 0 | 0 | pass |
| msxml3:xmldoc | 1* | 1 | 0 | REGDB_E_READREGDB transient (KI-2347); verify3 pass |
| msxml3:xmlparser | 1* | 1 | 0 | REGDB_E_READREGDB transient (KI-2347); verify3 pass |
| msxml3:xmlview | 2 | 2 | 0 | REGDB_E_READREGDB transient (KI-2347); verify3 pass |
| msxml3: domdoc, httpreq, saxreader, schema | 0 | 0 | 0 | pass |
| urlmon: generated, misc, protocol, sec_mgr, stream, uri, url | 0 | 0 | 0 | pass |
| windowscodecs:bitmap | 1* | 0xc0000005 | 0 | REGDB_E_READREGDB transient, then NULL deref (KI-2347); verify3 10 failed = KI-2174/KI-2180 |
| windowscodecs: bmpformat, converter, ddsformat, gifformat, icoformat, info, jpegformat, metadata, palette, pngformat, propertybag, stream, tiffformat, wmpformat | 0 | 0 | 0 | pass |

verify3 (fixed and regression-guard units): shlwapi:ordinal 2 -> 0; propsheet 4 -> 2; msxml3 xmldoc/xmlparser/xmlview, comdlg32:itemdlg pass (KI-2347 did not recur); storage32 pass in 47 s; other 8 shlwapi, domdoc, finddlg, printdlg, combo, header, imagelist, listview, rebar, static, status, toolbar, tooltips, treeview, compobj unchanged. comctl32:button 13 -> 28 and ole32:dragdrop 0 -> 58 ran concurrently (button 15-39 s, dragdrop 39-43 s); dragdrop's lines are the KI-2059 cursor-contention signature, button gains WM_KILLFOCUS in focus sequences. Not attributed: no matched single-unit rerun (boot budget spent).

Serial follow-up (WINETEST_PARALLEL=1, comctl32:button + ole32:dragdrop, floor 60 s; raw /home/nd/oxide/lane-scratch/B4126/{serial4,main5}):

| unit | origin/main c4c548e68 | branch 8dc9d39fe | verdict |
|---|---|---|---|
| comctl32:button | 6 failed | 6 failed | equal: verify3's 28 was parallel focus contention (KI-2059) |
| ole32:dragdrop | 0 failed | 64 failed | regression from 64d005c3d3: captioned style-0 window is WM-managed and placed without position hints (KI-2353); hints added, guest unverified |

Serial verify on 3d1e9d884d (position hints, KI-2353 fixed; raw /home/nd/oxide/lane-scratch/B4126/serial6): ole32:dragdrop 0, comctl32:button 1 (button.c:895 todo now succeeds), shlwapi:ordinal 0, comctl32:propsheet 2.
## B4246 GDI metafile failed-EndPath lifecycle probe — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| probe:path_lifecycle | 2/0 | 0/0 | 2 |

Both systems accept the first `EndPath`; the second correctly fails. Wine
still accepts the following `StrokeAndFillPath`, while Oxide loses the closed
EMF path before that call. This isolates the remaining issue to the failed
`EndPath` owner/projection lifecycle. Raw evidence:
/home/nd/oxide/lane-scratch/B4246-path-end-trace/{baseline,oxide}/results.tsv
and `boot/uart.log`.
## B4247 GDI metafile path-region lifecycle fix — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| gdi32:metafile | 0/0 | 0/0 | 33862 |

Keeping the pending EMF record after the owner path is converted to a region
matches the Wine EMF driver sequence: the subsequent `StrokeAndFillPath`
consumes that record. Raw evidence:
/home/nd/oxide/lane-scratch/B4247-gdi-emf-path-region-lifecycle/{baseline,oxide}/results.tsv.
## B4249 NT mapped-filename query — 2026-12-13

Implemented `NtQueryVirtualMemory(MemoryMappedFilenameInformation)` for
image views. The focused `ntdll:info` guest run no longer crashes at the old
`info.c:3178` uninitialized `UNICODE_STRING` path, but it proceeds into
previously masked information-class failures and reaches the 180-second
deadline: Oxide 124 failures / 62 todos, stock Wine 0 failures / 2 todos.
This is a partial foundation improvement, not a green `ntdll:info` result.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4249-nt-query-mapped-filename/{baseline,oxide}`.

## B4250 Suspended-thread TEB TLS lifecycle — 2026-12-13

The suspended `CreateThread`/native-thread paths now leave
`TEB.ThreadLocalStoragePointer` null until loader startup. The matched
`kernel32:module` run removed the isolated `module.c:1826` failure: Oxide is
now 9 failures / 4 todos versus stock Wine 3 failures / 1 todo. Remaining
Oxide failures are the DDAG dependency-order checks and known-DLL/module-path
checks at `module.c:2035-2055`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4250-suspended-thread-tls-pointer/{baseline,oxide}`.

## B4253 kernel32 time timezone surface — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| kernel32:time | 13/3 | 0/1 | 2358 |

The ordinary clock and date checks pass. The Oxide-only failures are the empty
`DynamicTimeZoneKeyName` at `time.c:789` and both
`GetTimeZoneInformationForYear` calls at `time.c:988-1011`, which return false
with error 2 and leave the timezone record unusable. The kernel already has
the underlying NT timezone information classes; this row needs the PE runtime's
Win32 timezone implementation, not a kernel clock change.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4253-kernel32-time/`.

## B4254 kernel32 environ recheck — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| kernel32:environ | 0/3 | 0/3 | 432 |

The registry/profile environment path matches stock Wine for this unit. The
two skips are shared; no source change was needed.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4254-kernel32-environ/`.

## B4255 kernel32 volume recheck — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| kernel32:volume | 22/8 | 0/54 | 433 / 760 |

The failures are volume/device semantics, not a generic process or filesystem
startup failure: volume information on the Wine test mount, physical-drive
opening, and volume-query status/metadata diverge. This is an open storage
compatibility row; no workaround was applied.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4255-kernel32-volume/`.

## B4256 kernel32 power recheck — 2026-12-13

| unit | oxide failed/todo | baseline failed/todo | checks |
|---|---:|---:|---:|
| kernel32:power | 1/1 | 0/0 | 1 / 5 |

`GetSystemPowerStatus` is not implemented or working in the PE runtime on
Oxide, so the remaining battery checks are skipped after the first failure.
Wine reports no battery but still returns success. This is a runtime power
API gap, not a kernel scheduler or clock regression.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4256-kernel32-power/`.

## B4159 PE stack allocation protection — 2026-12-13

The PE launch stack now passes explicit `READ|WRITE` maximum protection to the
VMA owner instead of inheriting the generic `READ|WRITE|EXEC` maximum. This
matches the NT memory contract: the current stack pages are `RW`, and
`MemoryBasicInformation.AllocationProtect` is `PAGE_READWRITE`.

The focused `ntdll:info` run still has independent failures (91 failed checks
of 2593), but its prior `info.c:3101` stack allocation-protection failure is
absent. Raw evidence:
`/home/nd/oxide/lane-scratch/B4159-pe-stack-allocation-protection/`.
## B4209 NT append-only write mode — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 205/2 | 54/2 | 2,942 / 2,940 |

Append-only NT opens now carry both `O_WRONLY` and `O_APPEND`. Previously the
append flag alone left the VFS descriptor without `FMODE_WRITE`, so synchronous
`NtWriteFile` returned `STATUS_INVALID_HANDLE`. The focused lane removed the
12-check append-write cluster at `file.c:811–822`, reducing failures 271→259
and excess over Wine `+217`→`+205`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4209-nt-append-open/report.md`.

## B4211 NT completion-port APC association — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 201/2 | 54/2 | 2,942 / 2,940 |

`NtRemoveIoCompletionEx` now gives an alertable user APC priority before a
thread is associated with a completion port, then records that association
after the first successful packet removal. Once associated, an available
completion packet correctly wins over a pending APC. This matches Wine's
sequence at `file.c:969–999` and removes that four-check cluster, reducing
failures 259→255 and excess over Wine `+205`→`+201`. Remaining completion
differences are later at `file.c:7328` and `file.c:1255`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4211-nt-completion-association/report.md`.

## B4213 NT completion bundle — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 190/2 | 54/2 | 2,942 / 2,940 |

This bundle combines completion-port APC association with the missing
`NtSetIoCompletionEx` service. Alertable removals now associate the thread
after its first successful packet, and the six-argument completion service
validates completion/reserve object types and posts its packet. The final
focused lane removes the four-check `file.c:969–999` cluster and the
`file.c:7328–7351` reserve/service cluster, reducing failures 259→244 and
excess over Wine `+205`→`+190`. The remaining nearby completion difference is
the pipe completion wait at `file.c:1255`.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4213-nt-completion-final/report.md`.

## B4214 NT file-information status contract — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 226/2 | 54/2 | 2,927 / 2,940 |

Unsupported `NtQueryInformationFile` and `NtSetInformationFile` classes now
return and publish `STATUS_INVALID_INFO_CLASS` (`0xc0000003`) instead of
`STATUS_INVALID_PARAMETER` or leaving the caller's I/O status sentinel
untouched. The focused lane confirms the `FileAllInformation` status contract
and removes the unsupported-directory-query failures. The measured lane is
226 failures with 172 excess over Wine; the prior lane measured 244, but its
executed-check count was 2,942, so the reduction is recorded without treating
the full difference as attributable to this patch alone.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4214-nt-info-status-r2/report.md`.

## B4215 NT file default-information classes — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 199/2 | 54/2 | 2,927 / 2,940 |

Regular-file handles now answer `FileAccessInformation` and
`FileIoCompletionNotificationInformation` using the shared default-information
encoder, including the handle's granted access and completion-notification
modes. This removes the repeated completion-notification failures at
`file.c:4266–4388` (27 failed checks), reducing the measured excess from
172 to 145.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4215-nt-file-default-info/report.md`.

## B4216 NT file metadata information — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 197/2 | 54/2 | 2,942 / 2,940 |

`FileStatInformation` now reports the existing stat-derived timestamps, sizes,
attributes, link count, file ID, and effective access. `FileIdInformation`
also receives the drive volume serial from the mount-manager path instead of
returning a zero serial. The focused lane removes the corresponding metadata
failures, reducing measured excess from 145 to 143.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4216-nt-file-metadata/report.md`.

## B4218 NT file mode options on device handles — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 191/2 | 54/2 | 2,942 / 2,940 |

Filesystem-device objects now retain the open's synchronous/alertable options
per handle, and mount-manager opens use the same option-bearing wrapper.
`FileModeInformation` therefore reports the alertable mode for pipe,
mailslot, and mount-manager opens. The focused lane removes the remaining
four mode failures, reducing measured excess from 141 to 137.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4218-nt-file-mode-final/report.md`.

## B4220 NT FsControlFile event admission — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 190/2 | 54/2 | 2,942 / 2,940 |

`NtFsControlFile` now validates and resets a valid caller event before
dispatching an unsupported control, matching the normal NT I/O admission
contract. This removes the stale-signaled-event failure at `file.c:5799` and
reduces measured excess from 137 to 136.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4220-nt-fscontrol-event/report.md`.

## B4223 NT late-bound completion ports — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 188/2 | 54/2 | 2,942 / 2,940 |

Pending file I/O now retains a weak reference to its file object and resolves
completion-port binding when the operation retires. This covers the NT case
that queues an overlapped read before `FileCompletionInformation` is attached,
removing the completion failures at `file.c:1255–1257` and reducing measured
excess from 136 to 134.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4223-nt-late-completion-bind/report.md`.

## B4257 NT mount-manager owner and preflight — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| kernel32:volume | 14/2 | 0/1 | 433 / 763 |

Mount-manager handles created as filesystem-device files now route through the
filesystem-device owner, reducing the fresh main baseline from 47 to 22
failures. Invalid mount-manager requests now preserve the caller's sentinel
`IO_STATUS_BLOCK` during preflight, reducing 22 to 14. The remaining 14 are
volume GUID opening, physical-drive exposure, and one existing todo-contract
row; a tested GUID-prefix/bare-link resolver change produced no reduction and
was rejected. Both x86_64 and aarch64 target checks passed. No ext4 files
changed. Raw evidence: `/home/nd/oxide/lane-scratch/winetest/run`, builds
`B4257-nt-mount-manager-owner-v2` and `B4257-nt-mount-manager-owner-v4`.

## B4258 NT volume-link owner routing — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| kernel32:volume | 3/2 | 0/1 | 433 / 763 |

DOS volume links now bypass the generic object-manager symbolic-link open and
reach the owning VFS drive path. This reduced the merged B4257 result from
14 failures to 3: all GUID-volume opens, volume information, and disk-space
volume paths now pass. Remaining rows are the existing todo success at
`volume.c:186`, bare `\\.\\c:` opening, and PhysicalDrive0 exposure. The
separate bare-drive resolver experiment was rejected because it did not reduce
the C: failure. Both x86_64 and aarch64 target checks passed. No ext4 files
changed. Raw evidence: `/home/nd/oxide/lane-scratch/winetest/run` and
`B4258-nt-volume-link-open-v3`.

## B4259 NT PhysicalDrive0 block-owner routing — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| kernel32:volume | 2/2 | 0/1 | 462 / 763 |

`\\.\\PhysicalDrive0` now admits a handle only when the canonical block
registry has a live disk, and its standard storage-property controls answer
from that disk owner. The Wine storage descriptor, seek-penalty, and trim
probes now pass; this removes the PhysicalDrive0 failure from B4258. The
remaining failures are the existing todo-success at `volume.c:186` and the
bare `\\.\\c:` open at `volume.c:632` (error 87). Both x86_64 and aarch64
target checks passed. No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4260 NT bare DOS-drive volume owner — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| kernel32:volume | 0/2 | 0/1 | 467 / 763 |

Bare `\\.\C:` / `\??\C:` roots now open as the owning NT volume device,
with volume information routed through the mount-manager drive record and
volume disk extents through the canonical block registry. The missing-drive
DOS namespace status also matches Wine (`ERROR_FILE_NOT_FOUND`). The focused
lane is clean: 467 checks, 0 failures, 2 expected skips. Both x86_64 and
aarch64 target checks and all three hosted DOS-drive tests passed. No ext4
implementation files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4261 NT registry-key object names — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 77/1 | 0/1 | 7,741 / 7,738 |

`NtQueryObject(ObjectNameInformation)` now asks the registry owner for the
canonical key path and uses the object-type buffer ladder expected for key
objects. This reduces the fresh object-manager lane from 83 to 77 failures;
the registry name/status probes at `om.c:3180-3183` and `1995` now pass. The
remaining `om.c:3190-3205` failures are the separate embedded-NUL registry
key contract. Both x86_64 and aarch64 target checks passed. No ext4 files
changed. Raw evidence: `/home/nd/oxide/lane-scratch/winetest/run`.

## B4262 NT counted-NUL registry key names — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 60/1 | 0/1 | 7,741 / 7,738 |

The registry owner now treats NUL as a counted UTF-16 key-name unit instead of
rejecting it as a C-string terminator. Create/open/enumerate/query and
persistence coverage was added for embedded and trailing NUL names. The
focused lane dropped from 77 to 60 failures; the `om.c:3190-3205` NUL block is
no longer failing. The remaining first failure is the unrelated object-type
check at `om.c:124` (`NtOpenMutant` on a non-mutant object). No ext4 files
changed. Raw evidence: `/home/nd/oxide/lane-scratch/winetest/run`.

## B4263 NT object-directory trailing-separator status — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 59/1 | 0/1 | 7,741 / 7,738 |

The object-directory resolver now distinguishes a trailing separator after an
existing object (`STATUS_OBJECT_NAME_INVALID`) from one after a missing child
(`STATUS_OBJECT_PATH_NOT_FOUND`). This matches the directory-object contract
and removes the `om.c:1175` and `om.c:1275` failures. Named-object kernel tests
passed (17/17). The remaining first failure is the unrelated typed-open case
at `om.c:124`. No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4264 NT native-device owner routing — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 57/1 | 0/1 | 7,741 / 7,738 |

`NtOpenFile` now consults the NT object-device owner before VFS translation
when the name is a native object path. Unix-backed devices ignore the VFS
directory hint when opening their device node. This removes both NUL-device
checks at `om.c:1461` and `om.c:1463`, reducing the focused lane from 59 to
57 failures. No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/winetest/run`.

## B4265 NT ext4 directory emptiness owner — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 104/2 | 54/2 | 2,934 / 2,940 |

Ext4 now answers the VFS `dir_is_empty` owner from its on-disk directory
parser, so `FSCTL_SET_REPARSE_POINT` rejects a non-empty directory with
`STATUS_DIRECTORY_NOT_EMPTY` at `file.c:6259`. The rerun reaches 15 later
reparse assertions that the previous incorrect success skipped; the raw
failure count therefore rises from 89 to 104 while the tested behavior moves
forward. Both target checks passed. No ext4 image files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4265-nt-file-rerun`.

## B4266 NT mount-point reparse routing — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 89/2 | 54/2 | 2,934 / 2,940 |

Native file opens now rewrite NT mount-point substitute names before the VFS
walk, including intermediate components and bounded self-loops. Final opens
with `FILE_OPEN_REPARSE_POINT` retain the tagged object. Attribute queries use
the same owner while preserving the final reparse point, so the junction
traversal and `file.c:6415-6417` checks pass. The focused lane fell from
104 to 89 failures. Both target checks passed. No ext4 image files changed.
Raw evidence: `/home/nd/oxide/lane-scratch/B4266-nt-reparse-attrs2`.

## B4267 NT delete-reparse buffer envelope — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 87/2 | 54/2 | 2,934 / 2,940 |

`FSCTL_DELETE_REPARSE_POINT` now accepts the native 24-byte
`REPARSE_DATA_BUFFER` envelope while retaining the eight-byte header
validation and status ordering. The zero-tag and second-delete checks at
`file.c:6543` and `file.c:6554` now pass; the focused lane falls from 89 to 87
failures. Both target checks passed. No ext4 image files changed. Raw
evidence: `/home/nd/oxide/lane-scratch/B4267-nt-reparse-delete-v2`.

## B4268 NT custom-tag and symlink routing — 2026-12-13

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 58/2 | 54/2 | 2,934 / 2,940 |

Custom reparse tags now return `STATUS_IO_REPARSE_TAG_NOT_HANDLED` during
ordinary traversal, while a regular file can still be opened with
`FILE_OPEN_REPARSE_POINT` for raw I/O. Symbolic-link payloads now decode the
verified Windows layout, resolve relative targets against the link parent, and
preserve target trailing separators through the NT status check. The focused
lane falls from 87 to 58 failures; custom-tag and symlink routing failures at
`file.c:6617-6681` and `file.c:6799` are cleared. Both target checks passed.
No ext4 image files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4268-nt-reparse-symlink-v3`.

## B4269 NT empty-name reparse-root lifecycle — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:file | 54/2 | 54/2 | 2,933 / 2,940 |

An empty rooted NT name beneath a reparse-point directory now returns
`STATUS_IO_REPARSE_DATA_INVALID` instead of opening the reparse target. This
prevents delete-on-close from removing the target directory and restores the
link-vs-target lifecycle cases that follow. The focused lane fell from 58 to
the Wine-equivalent 54 failures, with no Oxide-only failure delta. Both target
checks passed. No ext4 image files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4269-empty-reparse-fix-v2`.

## B4270 NT case-insensitive object lookup — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 56/1 | 0/1 | 7,741 / 7,738 |

Case-insensitive object-directory lookup now prefers an exact spelling and
otherwise selects the newest matching entry, matching the typed-open behavior
at `om.c:124` when case-sensitive names differ only by case. The focused lane
fell from 57 to 56 failures; the next first failure is the independent handle
clearing case at `om.c:197`. The namespace regression test passed. No ext4
files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4270-nt-om-casefold-v3`.

## B4271 NT output-handle clearing and root object names — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 49/1 | 0/1 | 7,741 / 7,738 |

Native file create/open now clears a caller's output handle before validation,
and object-manager root names preserve the namespace root instead of trimming
its only separator. The focused lane fell from 54 to 49 failures; the next
first failure is the independent named-pipe name-validation case at `om.c:933`.
The named-create regression and the required target checks are part of this
batch. No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4271-nt-file-clear-v6`.

## B4272 NT counted-name limits across pipe and registry adapters — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 41/1 | 0/1 | 7,741 / 7,738 |

The named-pipe and registry adapters now use the native counted-name limit:
65,532 bytes is accepted while 65,534 is rejected with the name-invalid
status, and malformed key object-name pointers retain access-violation
ordering. The focused lane fell from 49 to 41 failures; the next first
failure is the independent object-name status case at `om.c:1501`. Hosted
pipe-name and registry request tests passed. No ext4 files changed. Raw
evidence: `/home/nd/oxide/lane-scratch/B4272-nt-registry-name-contract-v1`.

## B4273 NT object-device status propagation — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 40/1 | 0/1 | 7,741 / 7,738 |

Object-manager file opens now preserve resolver errors when an object name is
not a device, instead of discarding the error and falling through to the VFS.
This restores `STATUS_OBJECT_NAME_INVALID` for an existing object named with a
trailing separator at `om.c:1501`. The focused lane fell from 41 to 40
failures with no crash or timeout. No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4273-nt-object-file-status-v1`.
## B4274 NT desktop object-name presentation — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 39/1 | 0/1 | 7,741 / 7,738 |

`NtQueryObject(ObjectNameInformation)` now presents desktop handles as the
desktop-relative `\\Default`, while retaining the canonical session path for
window-station handles and namespace lookup. The focused lane fell from 40 to
39 failures with no crash or timeout; `om.c:1898` is cleared. The next first
failure is the independent `\\Device\\Null` file-object contract at
`om.c:2018`. No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4274-nt-desktop-object-name-v1`.

## B4275 NT null-device file contract — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 26/1 | 0/1 | 7,741 / 7,738 |

Native `\\Device\\Null` opens now retain their device identity, bypass inode
share claims, complete the null-device overlapped read/write contract
synchronously, and preserve path-not-found status for malformed DOS-device
paths. The focused lane fell from 39 to 26 failures with no crash or timeout;
the full null-device block through `om.c:2107` is cleared. The next first
failure is the independent invalid-client-ID process open at `om.c:2163`.
No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4275-nt-null-device-share-v6`.

## B4276 NT process CLIENT_ID acceptance — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 25/1 | 0/1 | 7,741 / 7,738 |

`NtOpenProcess` now accepts the native process-scoped `CLIENT_ID` when
`UniqueProcess` is valid and `UniqueThread` is a valid nonzero value, matching
Wine's current-process/current-thread probe while retaining invalid-process
and out-of-range rejection. The focused lane fell from 26 to 25 failures with
no crash or timeout; `om.c:2163` is cleared. Hosted policy tests passed 20/20.
No ext4 files changed. Raw evidence:
`/home/nd/oxide/lane-scratch/B4276-nt-open-process-client-id-v1`.

## B4277 NT duplicate-object pointer status and object access masks — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 22/1 | 0/1 | 7,741 / 7,738 |

`NtDuplicateObject` now reports `STATUS_ACCESS_VIOLATION` when its output
handle pointer cannot be written, and the object-type table no longer reports
registry WOW64 selector bits or synchronization as valid symbolic-link access
bits. The focused lane fell from 25 to 22 failures with no crash or timeout;
the next first failure is the independent `NtGetNextThread` null-output status
case at `om.c:2456`. Raw evidence:
`/home/nd/oxide/lane-scratch/B4277-nt-duplicate-object-v3`.

## B4278 NT next-thread output contract — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 18/1 | 0/1 | 7,741 / 7,738 |

`NtGetNextThread` now probes and clears its output handle before resolving the
process or previous-thread handle, reports `STATUS_ACCESS_VIOLATION` for null
or unwritable output pointers, and maps a final output-write fault to the same
status. The focused lane fell from 22 to 18 failures with no crash or timeout;
the next first failure is the independent thread-enumeration completeness
case at `om.c:2513`. Raw evidence:
`/home/nd/oxide/lane-scratch/B4278-nt-get-next-thread-v1`.

## B4279 NT terminated-thread enumeration while handles remain open — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 17/1 | 0/1 | 7,741 / 7,738 |

`NtGetNextThread` now supplements live registry threads with terminated thread
objects still retained by caller-owned handles, deduplicating by TID before the
stable walk. The focused lane fell from 18 to 17 failures with no crash or
timeout; the thread-enumeration completeness case at `om.c:2513` is cleared.
The next first failures are the three GLOBALROOT symlink target cases at
`om.c:2587`. Raw evidence:
`/home/nd/oxide/lane-scratch/B4279-nt-thread-handle-snapshot-v1`.

## B4280 NT GLOBALROOT symbolic-link query presentation — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 14/1 | 0/1 | 7,741 / 7,738 |

`NtQuerySymbolicLinkObject` now presents the namespace root target as the
empty string, matching Windows for `\\??\\GLOBALROOT`, while preserving the
resolver's internal root representation and `GLOBALROOT\\DosDevices` target.
The focused lane fell from 17 to 14 failures with no crash or timeout; the
three GLOBALROOT target cases at `om.c:2587` are cleared. The next first
failure is the independent window-station/object case at `om.c:3658`. Raw
evidence: `/home/nd/oxide/lane-scratch/B4280-nt-globalroot-query-v1`.

## B4281 NT zero-access open admission — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 11/1 | 0/1 | 7,741 / 7,738 |

User file opens requesting no rights now return `STATUS_ACCESS_DENIED`, while
internally-created file handles retain their synchronization bookkeeping. The
next-thread walk likewise exhausts zero-right candidates as
`STATUS_NO_MORE_ENTRIES`. The focused lane fell from 14 to 11 failures with
no crash or timeout; the remaining failures are all window-station/desktop
cases beginning at `om.c:3769`. Raw evidence:
`/home/nd/oxide/lane-scratch/B4281-nt-zero-access-admission-v1`.

## B4282 NT window-station zero-access admission — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 7/1 | 0/1 | 7,741 / 7,738 |

Window-station create/open calls now reject requested access `0` with
`ERROR_ACCESS_DENIED`; the focused lane fell from 11 to 7 failures. The
remaining failures were desktop path/access cases. Raw evidence:
`/home/nd/oxide/lane-scratch/B4282-nt-station-zero-access-v1`.

## B4284 NT station location and desktop object paths — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 2/1 | 0/1 | 7,741 / 7,738 |

Window-station locations now split the canonical full object name into its
parent directory and leaf instead of using the directory-only helper. This
restores desktop creation/opening below the interactive station; the focused
lane fell from 7 to 2 failures. Raw evidence:
`/home/nd/oxide/lane-scratch/B4284-nt-desktop-location-v1`.

## B4285 NT desktop zero-access admission — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:om | 0/1 | 0/1 | 7,741 / 7,738 |

Desktop creation now rejects requested access `0` with `ERROR_ACCESS_DENIED`,
while desktop opens continue to widen zero access to the required object
rights. The focused `ntdll:om` unit now passes completely on Oxide, matching
stock Wine, with no crash or timeout. Raw evidence:
`/home/nd/oxide/lane-scratch/B4285-nt-desktop-zero-access-v1`.

## B4286/B4287/B4290 NT thread and process-information follow-up — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:thread (B4286) | 0/0 | 0/0 | 49 / 49 |
| ntdll:info before fix (B4287) | 6/1 | 0/1 | 2,601 / 3,695 |
| ntdll:info after fix (B4290) | 5/1 | 0/1 | 2,595 / 3,693 |

`ntdll:thread` is fully green. NT process snapshots and `NtGetNextThread`
now hide Unix helper tasks that inherited an NT process group without a TEB;
this removes the real `winedevice.exe`/`libusb_event` TEB failure from
`ntdll:info`. The remaining five `info` failures are Wine todo blocks that
become unexpected successes because Oxide reports a lower live-memory value;
they are not missing NT thread contracts. Raw evidence:
`/home/nd/oxide/lane-scratch/B4286-nt-thread-v1` and
`/home/nd/oxide/lane-scratch/B4290-nt-info-helper-visibility-v1`.

## B4291/B4297 NT registry license values and namespace roots — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:reg baseline (B4291) | 71/0 | 0/0 | 4,108 / 3,826 |
| ntdll:reg after batch (B4297) | 24/0 | 0/0 | 4,108 / 3,826 |

`NtQueryLicenseValue` is now served with the Wine/Windows output ladder,
including required type/length writes on undersized buffers and the expected
MUI values. Registry root and device-namespace status classification was also
corrected. The focused lane fell from 71 to 24 failures with no crash or
timeout. Remaining failures are isolated to `NtQueryValueKey` alignment and
length semantics (12), notifications (9), deleted-key query behavior (1),
symlink query (1), and rename status (1). Raw evidence:
`/home/nd/oxide/lane-scratch/B4291-nt-reg-current` and
`/home/nd/oxide/lane-scratch/B4297-nt-reg-license-final`.

## B4298 NT partial-information Align64 class — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:reg before batch (B4297) | 24/0 | 0/0 | 4,108 / 3,826 |
| ntdll:reg after batch (B4298) | 12/0 | 0/0 | 4,108 / 3,826 |

`KeyValuePartialInformationAlign64` is class 4 in the Windows ABI; Oxide had
incorrectly treated class 3 as that record and rejected the real class. The
focused lane cleared all 12 value-query alignment/length failures, with no
crash or timeout. The remaining 12 failures are the independent notification,
deleted-key query, symlink query, and rename cases. Raw evidence:
`/home/nd/oxide/lane-scratch/B4298-nt-reg-align64`.

## B4300/B4301 NT deleted-object, open-link, and rename statuses — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:reg before batch (B4298) | 12/0 | 0/0 | 4,108 / 3,826 |
| ntdll:reg after deleted-object fix (B4300) | 11/0 | 0/0 | 4,108 / 3,826 |
| ntdll:reg after open-link/rename fixes (B4301) | 9/0 | 0/0 | 4,108 / 3,826 |

`NtQueryObject(ObjectNameInformation)` now preserves `STATUS_KEY_DELETED`
from a deleted registry handle instead of fabricating an empty successful
name. `NtOpenKeyEx` matches Wine by ignoring its open-link option and honoring
only `OBJ_OPENLINK`; renaming a key to its current name now returns
`STATUS_CANNOT_DELETE`. The focused lane has no remaining deleted-key,
symlink, or rename failures. Nine notification delivery failures remain.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4300-nt-reg-deleted-object-name` and
`/home/nd/oxide/lane-scratch/B4301-nt-reg-openlink-rename`.
## B4302 NT zero notification filter — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:reg | 9/0 | 0/0 | 4,108 / 3,826 |

Zero `NtNotifyChangeKey` filters now mean “all change classes,” matching the
Wine/Windows contract. The focused run retained 9 failures but removed the
filter-zero failures at `reg.c:2187`, `2199`, `2215`, and `2217`; every
remaining failure is confined to notifications registered through the second
handle opened for the same key (`reg.c:2189`, `2191`, `2201`, `2203`, `2209`,
`2219`, `2221`, `2237`, `2239`). No crash or timeout occurred.
Raw evidence: `/home/nd/oxide/lane-scratch/B4302-nt-reg-zero-filter/report.md`.

## B4313 NT process-information current-main audit — 2026-12-14

| unit | oxide failed/skipped | baseline failed/skipped | checks |
|---|---:|---:|---:|
| ntdll:info | 5/1 | 0/1 | 2,583 / 3,695 |

The unit completed with no crash or timeout. All five Oxide-reported failures
are `todo_wine` probes rather than hard assertions: `ProcessVmCounters`
VirtualSize, ProcessHandleCount, and the invalid-CLIENT_ID `NtOpenThread`
cases. The stock Wine log marks these as expected todo failures while Oxide
marks the two invalid-thread cases as “succeeded inside todo”; the runner
therefore counts native-vs-Wine divergence as failures. This row is not a
proof that the full process-information contract is complete. Raw evidence:
`/home/nd/oxide/lane-scratch/B4313-nt-info-current/report.md`.

## B4316 NT virtual-memory region and extended-parameter follow-up — 2026-12-14

| unit | oxide outcome | baseline outcome | checks |
|---|---:|---:|---:|
| ntdll:virtual | crash (first reported failure: `virtual.c:883`) | pass | 0 / 2,548 |

The `MEMORY_REGION_INFORMATION` class-3 failure previously observed at
`virtual.c:684` is no longer the first failure. The allocation
extended-parameter path also passes the earlier `virtual.c:722` no-op
attribute-flags case. The remaining run reaches address-requirements and
later virtual-memory checks, but the harness still classifies the unit as
lost because no parent summary was emitted. This is progress in the P0 VM
lane, not virtual-memory completeness. Raw evidence:
`/home/nd/oxide/lane-scratch/B4316-nt-virtual-extended/report.md`.

## B4322 NT address-requirements placement owner — 2026-12-14

| unit | oxide outcome | baseline outcome | checks |
|---|---:|---:|---:|
| ntdll:virtual | crash/cascade after 2 address-requirement status mismatches | pass | 0 / 2,548 |

`NtAllocateVirtualMemoryEx` now consumes `MEM_ADDRESS_REQUIREMENTS`: default
alignment, explicit power-of-two alignment, lowest/highest bounds, page-end
validation, and supplied-base range checks are enforced by the request and
placement owners. The focused run moved from the prior address-requirements
failure set to only `virtual.c:958` and `virtual.c:1045`, then continued into
the pre-existing stack/region-accounting failures. The harness still reports
the unit as lost because the parent summary is absent; this is partial P0 VM
progress, not completion. Raw evidence:
`/home/nd/oxide/lane-scratch/B4322-nt-virtual-address-requirements/report.md`.

## B4324 NT native-thread stack maximum protection — 2026-12-14

| unit | oxide outcome | baseline outcome | checks |
|---|---:|---:|---:|
| ntdll:virtual | crash/cascade; stack protection failures reduced | pass | 0 / 2,548 |

The native-thread factory stack in `nt_rtl/native_thread/lifecycle.rs` now
declares RW maximum protection instead of inheriting the generic RWX mmap
default. The focused run removed the initial `AllocationProtect 0x40` versus
`0x4` failures at `virtual.c:1152` and `1173`; remaining failures are stack
reserved/committed growth and guard-region accounting, plus later mappings.
Raw evidence:
`/home/nd/oxide/lane-scratch/B4324-nt-native-stack-may/report.md`.

## B4326–B4328 NT stack reserve/commit and TEB reservation base — 2026-12-14

| run | oxide outcome | baseline | significance |
|---|---|---|---|
| B4326 | crash at `virtual.c:958` | pass | initial NT reservation/commit model exposed startup scrub need |
| B4327 | reached later virtual sections; reservation-base failures remained | pass | committed startup minimum removed the crash |
| B4328 | reached later virtual sections; guard/accounting failures remain | pass | `DeallocationStack` now names the full reservation |

The implementation now carries reserve and initial commit separately through
both direct and native-factory thread creation, maps an NT reservation with a
committed high end, and writes distinct TEB `StackLimit` and
`DeallocationStack` values. Remaining work is true stack-fault growth/guard
page accounting; the focused run still reports the two unrelated early status
divergences and later section-map failures. Raw evidence:
`/home/nd/oxide/lane-scratch/B4328-nt-stack-teb-reservation/`.

## B4329–B4330 NT release size reporting — 2026-12-14

| run | oxide outcome | baseline | change |
|---|---|---|---|
| B4329 | line 285 fixed; line 1045 fixed; line 958 remained | pass | exact-base `MEM_RELEASE` keeps zero size |
| B4330 | same; no regression on interior release | pass | interior unaligned release reports rounded extent |

`NtFreeVirtualMemory` now distinguishes an exact allocation-base release
from an interior address rounded down to that base. The focused result removes
the two downstream invalid-status failures; remaining early VM work is the
single address-requirements case at `virtual.c:958`, followed by stack guard
growth and section-map behavior.
Raw evidence: `/home/nd/oxide/lane-scratch/B4330-nt-release-interior-size/`.

## B4340–B4341 NT address-requirements base contract — 2026-12-14

| run | oxide outcome | baseline | significance |
|---|---|---|---|
| B4340 | 3 failures; line 958 fixed, line 983 first | pass | clean-cache run verified the supplied-base refusal |
| B4341 | 4 failures; line 983 remained first | pass | zero alignment preserved; stack guard failures follow |

The dispatch now preserves `Alignment=0` as unspecified and rejects a
non-NULL base only when low/high/alignment requirements are nonzero, matching
the reference admission order. Raw evidence:
`/home/nd/oxide/lane-scratch/B4340-line958-gcc-vdso/` and
`/home/nd/oxide/lane-scratch/B4341-line958-alignment-zero/`.

## B4343–B4344 NT release size-word contract — 2026-12-14

| run | oxide outcome | baseline | significance |
|---|---|---|---|
| B4343 | 14 failures; line 983 first | pass | clean run reproduced the zero-size release regression |
| B4344 | 4 failures; line 983 gone | pass | `MEM_RELEASE` size-zero now reports the released extent; remaining failures begin at line 2013 |

The fix matches Wine's `NtFreeVirtualMemory` behavior: a zero input size is
expanded to the allocation extent and returned through the size word. Raw
evidence: `/home/nd/oxide/lane-scratch/B4343-virtual-clean/` and
`/home/nd/oxide/lane-scratch/B4344-free-size-reuse/`.

## B4345–B4346 NT section-view extended requirements — 2026-12-14

| run | oxide outcome | baseline | significance |
|---|---|---|---|
| B4345 | 1 real failure at line 2168 | pass | map-view alignment and bounded placement passed; supplied-base admission remained |
| B4346 | 0 real failures; 4 todo | pass | `ntdll:virtual` is clean through the section-view extended-parameter block |

Map-view extended parameters now admit the address-requirements entry, return
`STATUS_MAPPED_ALIGNMENT` for misaligned offsets, place null-base views within
the requested bounds/alignment, and refuse non-NULL bases with non-default
requirements. Raw evidence: `/home/nd/oxide/lane-scratch/B4345-mapview-ex-requirements/`
and `/home/nd/oxide/lane-scratch/B4346-mapview-base-admission/`.

## B4348 Full Wine matrix — 2026-12-14

The parallel B4347 attempt is excluded: the guest OOM killer terminated the
shared user session. B4348 reran the same 233 units serially and completed
without OOM; raw report and logs:
`/home/nd/oxide/lane-scratch/B4348-full-wine-serial/`.

| module | units | oxide pass/fail/crash/timeout | Wine pass/fail/crash/timeout |
|---|---:|---:|---:|
| ntdll | 27 | 16/8/3/0 | 22/4/1/0 |
| kernel32 | 33 | 11/17/3/2 | 27/6/0/0 |
| kernelbase | 6 | 5/1/0/0 | 6/0/0/0 |
| advapi32 | 12 | 10/2/0/0 | 11/1/0/0 |
| user32 | 24 | 6/12/3/3 | 20/4/0/0 |
| gdi32 | 14 | 8/6/0/0 | 14/0/0/0 |
| ole32 | 14 | 10/2/1/1 | 14/0/0/0 |
| oleaut32 | 10 | 8/2/0/0 | 10/0/0/0 |
| shell32 | 19 | 8/7/2/2 | 14/5/0/0 |
| comctl32 | 29 | 12/12/1/4 | 29/0/0/0 |
| comdlg32 | 5 | 3/0/0/2 | 5/0/0/0 |
| rpcrt4 | 6 | 6/0/0/0 | 6/0/0/0 |
| shlwapi | 11 | 11/0/0/0 | 10/1/0/0 |
| msvcrt | 13 | 10/2/0/1 | 13/0/0/0 |
| ucrtbase | 8 | 6/2/0/0 | 8/0/0/0 |
| version | 2 | 1/1/0/0 | 2/0/0/0 |
| **total** | **233** | **131/74/13/15** | **211/21/1/0** |

The next foundational priority is filesystem/path state: `ntdll:file` (270
excess checks), `ntdll:directory` (159), and the `kernel32` path/volume/
directory failures that cascade into shell and UI tests. This full pass also
confirms RPC and shlwapi are comparatively healthy; GDI is no longer the only
active workstream.
## B4355 merged-main controlled full pass — 2026-12-14

The first full pass after the NT launch-stack and keyed-wait merges completed
all 233 x86_64 Wine 11.16 units with a 12 GiB guest and two modules in
parallel. Oxide completed 139/233 units (60%): 55 ordinary failures, 10
crashes, 29 timeouts, and no not-run units. Stock Wine completed 210/233
units (90%): 22 ordinary failures, one crash, and no timeouts. Oxide executed
21,568,017 checks versus 21,054,565 for the baseline. The 6 GiB/four-way
run is excluded from compatibility scoring because the guest OOM-killed test
processes; this controlled run had no OOM, kernel panic, or scheduler-stall
marker.

The largest remaining non-passing module groups are `comctl32` (19 units),
`kernel32` (17), `user32` (16), `shell32` (9), `ntdll` (9), and `gdi32` (6).
The ordinary-failure batch is led by `kernel32:locale` (2,732 checks),
`user32:input` (1,713), `user32:sysparams` (1,097), and `gdi32:font` (151);
the report also distinguishes Wine TODO unexpected-success counts from real
behavior mismatches. Full report and raw logs:
`/home/nd/oxide/lane-scratch/B4355-main-controlled/report.md`.

## B4359 focused GDI path verification — 2026-12-14

The ArcTo path-join fix in commit `252adf00e` was verified against the exact
Wine `gdi32:path` unit: Oxide and stock Wine both passed all 2,152 checks with
zero failures. The local IPC path suite also passed 42/42 tests. Raw report:
`/home/nd/oxide/lane-scratch/B4359-gdi-path-join/report.md`.

## B4358 focused user32 static verification — 2026-12-14

| unit | before B4358 | after B4358 | baseline | checks after |
|---|---:|---:|---:|---:|
| user32:static | 22 failed | 2 failed | 0 failed | 511 / 514 |

Builtin FNID claiming now reserves only the builtin class's declared private
prefix, leaving wrapper-class extra bytes application-visible. This removes
all 20 `static.c` window-extra failures; the remaining two are the isolated
`SS_ETCHEDHORZ`/`SS_ETCHEDVERT` `WM_CTLCOLORSTATIC` update cases tracked as
KI-2400. Hosted FNID coverage passed 7/7. Raw report:
`/home/nd/oxide/lane-scratch/B4358-user32-static/report.md`.

## B4359 focused user32 static follow-up — 2026-12-14

| unit | before B4359 | after B4359 | baseline | checks after |
|---|---:|---:|---:|---:|
| user32:static | 2 failed | 0 failed | 0 failed | 514 / 514 |

Parent invalidation now preserves frame-only paint work for a visible child
whose client rectangle is empty. This matches Wine's etched-static behavior:
the child still receives WM_PAINT and sends WM_CTLCOLORSTATIC even though its
client area has no drawable pixels. Direct invalidation of an empty child
continues to produce no paint. Hosted paint-damage coverage passed 33/33.
Raw report:
`/home/nd/oxide/lane-scratch/B4359-user32-static-etched/report.md`.

## B4361 focused user32 DCE follow-up — 2026-12-14

| unit | before B4361 | after B4361 | baseline | checks after |
|---|---:|---:|---:|---:|
| user32:dce | 2 failed | 1 failed | 0 failed | 212 / 212 |

`SW_NODCCACHE` was defined as `0x0008`, but Wine passes `0x8000`. Correcting
the flag selects the own-DC path; the remaining logical update region is then
converted through the current page transform before it is stored as paint
coverage. The real transformed-DC failure at `dce.c:603` is gone. The sole
remaining count is an existing `todo_wine` unexpected success at `dce.c:428`
where Oxide returns the expected `(0,0)-(200,200)` clip box. Hosted syscall
coverage compiled cleanly. Raw report:
`/home/nd/oxide/lane-scratch/B4360-user32-dce-final/report.md`.

## B4362 focused gdi32 font memory control — 2026-12-14

The Wine guest runner now records `VmPeak`, `VmRSS`, `RssAnon`, `RssFile`,
and `RssShmem` for every Windows-image process during each unit. This closes
the observability gap in KI-2368 without changing kernel behavior.

| run | guest memory | workers | result | checks | observed RSS |
|---|---:|---:|---|---:|---|
| B4362-font-rss | 12 GiB | 1 | no OOM; gdi32:font failed 151 checks | 111,329 | gdi32_test 929,140 kB; conhost 852,936 kB |
| B4362-font-rss-6g | 6 GiB | 1 | OOM killed PID 1391 at 27.5 s; shutdown then hung | 111,271 | gdi32_test 929,404 kB; conhost 852,964 kB |

The same unit therefore OOMs at 6 GiB even without parallel test modules, but
completes at 12 GiB. The measured Windows processes account for roughly 1.78
GiB RSS before the kill; the remaining cause is still a guest allocation,
reclaim, or accounting defect, not a test-harness concurrency artifact. Raw
reports are under `/home/nd/oxide/lane-scratch/B4362-font-rss*`.

## B4368/B4369 PMM reclaim-reserve diagnosis and fix — 2026-12-14

The PMM OOM snapshot split anon pageout failures by transaction stage and
classified swap-write errors. B4368 reproduced the 6 GiB failure with
`swaperr_nomem=347`, while all other swap error classes were zero. The
reference allocator grants PF_MEMALLOC reclaim-owned backend allocations
reserve access without allowing recursive reclaim. B4369 implements that
contract for allocations while `ReclaimContext` is active.

| run | change | result | PMM OOM snapshot |
|---|---|---|---|
| B4368-swaperr | diagnostic only | 111 failures; shutdown teardown hung | pageout success 915; swap `NoMem` 347 |
| B4369-pfmemalloc | reclaim reserve watermark | 111 failures; shutdown teardown hung | pageout success 1,696; all swap errors 0 |

The OOM is no longer caused by zram being unable to allocate compressed-page
storage. Remaining pageout loss is in the frozen-page transaction (reason 6:
352, reason 9: 194 in B4369); the remaining 111 Wine failures are still GDI
behavior, not a claim of full `gdi32:font` compatibility. Raw reports:
`/home/nd/oxide/lane-scratch/B4368-swaperr/report.md` and
`/home/nd/oxide/lane-scratch/B4369-pfmemalloc/report.md`.

## B4370-B4372 pageout transaction breakdown — 2026-12-14

B4370 split the remaining frozen-page failures. Before the VMA lock change,
the OOM snapshot had 347 VMA-lock rejects and 215 combined VMA-state rejects;
there were no refcount or leaf mismatches. B4371 changed the reclaim window
from an exclusive VMA write lock to the existing VMA read lock, matching the
Linux mapping-read/PTE-lock shape. Pageout success rose from 1,505 to 1,749,
and VMA-lock rejects fell from 347 to 29; the Wine result remained 111 failed
checks.

B4372 split VMA state further: 27 layout-lock rejects, 136 page-table-lock
rejects, and 75 VMA index/backing mismatches. `VM_LOCKED`, anon-family,
page-table-leaf, and changed-image rejects were zero. The next priority is
page-table contention and the bounded snapshot-to-transaction VMA race; no
refcount or zram defect is indicated by this pass. Raw reports:
`/home/nd/oxide/lane-scratch/B4370-windowdiag/report.md`,
`/home/nd/oxide/lane-scratch/B4371-vma-read/report.md`, and
`/home/nd/oxide/lane-scratch/B4372-vma-reasons/report.md`.

## B4373-B4374 reclaim/OOM follow-up — 2026-12-14

B4373 used the QEMU GDB stub to capture the 6 GiB failure. Two concurrent
`execve` CPUs were in `vfs::namei::root::read_abs_flags` allocating the whole
dynamic-linker file with an infallible `vec![0; size]`; both entered the global
allocation-error panic while another CPU was in reclaim/TLB shootdown. B4374
made that buffer reservation fallible, so the same pressure returns `ENOMEM`
to exec instead of panicking the guest.

| Lane | Change | Result | PMM evidence |
|---|---|---|---|
| B4373-gdb | diagnostic GDB capture | guest kernel fault/panic | two exec allocation-error panics; reclaim active |
| B4374-vfs-enomem | fallible interpreter-file allocation | 117 failures, 111271 checks; no kernel panic | OOM kill at 37.4s; pageout success 2870; swap errors 0 |

## B4377 file-backed ELF interpreter follow-up — 2026-12-14

B4377 replaced the retained whole-interpreter copy with a bounded ELF prefix
and a file-backed PT_LOAD mapping. The loader now reads only the small bytes
needed for segment padding and preserves `.eh_frame` metadata without retaining
the full dynamic linker image. The focused 6 GiB run completed without the
B4373 allocation panic, but still reached physical OOM.

| Run | Change | Result | OOM/reclaim evidence |
|---|---|---|---|
| B4377-elf-filebacked | bounded interpreter prefix + file-backed PT_LOAD | `gdi32:font` fail; 111 failed checks, 111271 checks; no kernel panic | OOM kill at 33.5s; pageout success 1481; swap errors 0; `WINDOWS-PE-FAULT` after kill |

Raw evidence: `/home/nd/oxide/lane-scratch/B4377-elf-filebacked/report.md` and
`/home/nd/oxide/lane-scratch/B4377-elf-filebacked/run/boot/uart.log`.

## B4379-B4381 reclaim follow-up — 2026-12-15

B4379 and B4380 tested draining four and 32 anonymous pages synchronously per
allocation miss. Both caused the focused unit to time out before executing any
checks, so those burst changes were reverted. B4381 retains the one-page
direct-reclaim contract and adds a bounded nonblocking retry around the
per-address-space page-table lock.

| Run | Change | Result | OOM/reclaim evidence |
|---|---|---|---|
| B4379-reclaim-cluster | 32-page synchronous anonymous burst | reverted; `gdi32:font` timeout, 0 checks | no OOM snapshot before timeout |
| B4380-reclaim-burst | 4-page synchronous anonymous burst | reverted; `gdi32:font` timeout, 0 checks | no OOM snapshot before timeout |
| B4381-ptretry | 16 bounded page-table lock retries; one-page direct reclaim retained | `gdi32:font` fail; 117 failed checks, 111271 checks; no kernel panic | OOM kill at 38.2s; pageout success 3127; swap errors 0; window reasons `0,78,514,0,0,366,0,0,0,0` |

Raw evidence: `/home/nd/oxide/lane-scratch/B4381-ptretry/report.md` and
`/home/nd/oxide/lane-scratch/B4381-ptretry/run/boot/uart.log`.

## B4382 mapped file reclaim candidate — reverted — 2026-12-15

B4382 attempted to reuse the truncate file-rmap teardown path to evict clean
mapped file pages before removing their cache entry. The guest entered a
deadlock at 243.5s: many writers waited on the ext4 invalidate rw-semaphore,
whose recorded owner TID no longer existed. The candidate was reverted before
any compatibility result was accepted; it is not part of the current branch.

Raw evidence: `/home/nd/oxide/lane-scratch/B4382-file-reclaim/run/boot/uart.log`.

## B4383-B4384 mapped reclaim follow-up — invalid — 2026-12-15

B4383 changed the shrinker to acquire the ext4 mapping read lock before the
page lock, then allowed mapped-page PTE teardown. It never produced a unit
result: the desktop bridge retired at 51.1s after `gdi32:font` had only
written five progress checks. B4384 changed that admission to the exclusive
mapping lock to block concurrent file faults during teardown. It likewise
retired the desktop bridge at 49.9s, left `gdi32:font` at five checks, and
produced no summary or OOM snapshot. Neither run is a compatibility result;
both mapped-reclaim commits were reverted in `341d0d206a`.

Raw evidence: `/home/nd/oxide/lane-scratch/B4383-file-reclaim-order/boot/uart.log`
and `/home/nd/oxide/lane-scratch/B4384-file-reclaim-exclusive/boot/uart.log`.

Raw evidence: `/tmp/B4373-gdb-full.txt` and
`/home/nd/oxide/lane-scratch/B4374-vfs-enomem/report.md`.

## B659-B4388 current GDI font matrix — 2026-12-15

This is the latest completed Wine `gdi32:font` comparison after the NT/GDI
font batches. Wine 11.16, x86_64 PE, one module, 120-second per-unit timeout,
6 GiB guest memory. The matrix is measured from the raw result logs, not
extrapolated from hosted tests.

| revision | change | Oxide failures | skips | checks | result |
|---|---|---:|---:|---:|---|
| B659 | temporary-font VDMX fixture/path work | 270 | 76 | 112,971 | measured |
| B663 | realization-cache invalidation | 28 | 76 | 112,971 | measured |
| B666 | realization-info ABI field order | 26 | 76 | 112,971 | measured |
| B668 | variable-size font-file-info validation | 22 | 76 | 112,976 | measured |
| B670 | font-file-info last-error mapping | 20 | 76 | 112,976 | measured |
| B672 | first empty-glyph fallback | 20 | 76 | 112,976 | measured |
| B674 | second empty-glyph fallback | 21 | 76 | 112,976 | measured; no improvement |
| B676 | admit auxiliary-only glyph metrics | 18 | 76 | 112,976 | measured |
| B678 | Wine 100:1 outline-width cap | 15 | 76 | 111,350 | measured |
| B680 | numeric fake-bold synthesis experiment | 15 | 76 | 111,350 | measured; no improvement |
| B681 | revert ineffective fake-bold experiment | pending focused rerun | — | — | code merged |
| B4368 | match `RemoveFontResourceEx` private/public flags | 13 | 76 | 111,350 | measured; 2 resource failures removed |
| B4370 | optional file-info outputs; invalid `AddFontMemResourceEx` error | 17 | 77 | 111,395 | measured; file-info and AddFontMem errors removed, file-data error remained |
| B4371 | map file-data backend/finish refusals | 17 | 77 | 111,395 | measured; no improvement |
| B4372/B4383 | map accepted zero-result file-data errors | 13 | 77 | 111,393 | measured; 2 file-data errors removed |
| B4373/B4388 | localized font family aliases | 8 | 77 | 111,393 | measured; 5 language-conditioned enumeration failures removed |
| B4374/B4396 | glyph contracts, fake-bold width, vertical metrics | 0 | 77 | 111,393 | measured; all remaining GDI font failures removed |

The accepted post-revert baseline was B678's measured 15 failures, 76 skips
and 111,350 checks; B680 did not change any count and B681 removes that
ineffective condition. B4368's focused rerun measured 13 failures with the
same skips and checks; the mismatched-resource failures at `font.c:6042` and
`6046` are gone. B4383 is the fresh focused run after the merged B4370 and
B4372 fixes; it measured 13 failures, 77 skips and 111,393 checks. B4388 is
the fresh focused run after the localized family-alias fix; it measured 8
failures, 77 skips and 111,393 checks. B4396 is the fresh focused run after
the glyph-contract batch; it measured 0 failures, 77 skips and 111,393
checks. The file-info, memory-resource, file-data error, localized-family,
glyph-metric, fake-bold, and vertical-metric checks are now closed by the
merged batches. There are no remaining failures in this measured
`gdi32:font` matrix.

The closed glyph-contract checks were `font.c:5852`, `5856`, `5910`, `6260`,
`6272`, `6316`, `6811`, and `6814`.
* Resource/error contracts: closed by B4370/B4372 (`font.c:5134`, `5151`,
  `5155`, `5175`, `5187`, `5216`, `5223`, `5230`, `5237`).

Raw logs: `/home/nd/oxide/lane-scratch/B4368-gdi-font-resource-flags-6g`.
The B4370 diagnostic report is at
`/home/nd/oxide/lane-scratch/B4370-gdi-font-file-info-errors-6g/report.md`.
The B4382 pre-fix diagnostic run is at
`/home/nd/oxide/lane-scratch/B4382-gdi-font-file-data-matrix/report.md`.
The merged B4383 result is at
`/home/nd/oxide/lane-scratch/B4383-gdi-font-file-data-result-matrix/report.md`.
The merged B4388 result is at
`/home/nd/oxide/lane-scratch/B4388-gdi-language-family-aliases-final/report.md`.
The merged B4396 result is at
`/home/nd/oxide/lane-scratch/B4396-gdi-font-completeness/report.md`.
The prior B680 logs remain at `/home/nd/oxide/lane-scratch/B680-gdi-wingdings-bold-6g`.
The B680 UART had ext4 mounted successfully, one guest OOM kill and one
invalid PE fault, with no BADSTACK or kernel panic. B4396 had no crash,
timeout, or OOM. The prior GDB diagnosis
for the 6 GiB pressure is recorded in B4373-B4374 above: concurrent
`execve` interpreter allocation caused the panic; the fallible/file-backed
loader follow-ups removed the panic but not the underlying guest OOM.
## B4401 focused NT WOW64 architecture contracts — 2026-12-15

This is a focused unit result, not a replacement for the last complete
233-unit pass (B4355). The architecture query now emits the native AMD64
record, the supported I386 WoW64 record, and the four-byte terminating record
with the native bitfield layout. The native x86-64 descriptor-table query also
returns `STATUS_UNSUCCESSFUL` rather than the generic unimplemented status.

| unit | oxide failed/skipped | baseline failed/skipped | checks | excess |
|---|---:|---:|---:|---:|
| ntdll:wow64 | 7/0 | 4/1 | 1,083 / 1,085 | 3 |

The previous B4375 run had 15 Oxide failures because the architecture records
were incorrectly emitted as eight bytes; B4401 removes those eight failures.
The remaining three excess checks are Wine's `NtSetLdtEntries` path, which is
not an Oxide NT service on native x86-64. The run completed with no crash,
timeout, OOM, or powerdown failure. Raw evidence:
`/home/nd/oxide/lane-scratch/B4401-ntdll-wow64-record-layout/report.md`.

## B4402 focused kernel32 locale NLS contracts — 2026-12-15

This focused unit closes the largest measured excess from the B4355 full pass.
The fix uses Wine's normalization IDs (`NormalizationKC=5` and
`NormalizationKD=6`), returns the expected invalid-section statuses, leaves
the optional `NtInitializeNlsFiles` size sentinel untouched, and marks NLS
mappings as unmap-able NT section views.

| unit | oxide failed/skipped | baseline failed/skipped | checks | excess |
|---|---:|---:|---:|---:|
| kernel32:locale | 0/0 | 0/0 | 2,306,996 / 2,306,996 | 0 |

The final rerun passed the unit on both Oxide and stock Wine with no crash,
timeout, OOM, or powerdown failure. The initial focused run exposed 2,732
folding failures; the intermediate contract run reduced that to 12, and the
final run removed all 12. Raw evidence:
`/home/nd/oxide/lane-scratch/B4402-kernel32-locale-normalization-ids-r4/report.md`.
