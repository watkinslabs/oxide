# 52 Repo structure + ownership

DRAFT (living). Dep:`02`,`07`,`08`,`13a`,`26`,`39`. Provides:repo layout contract, crate ownership boundaries, naming rules.

## 1

Pin a durable repository structure contract so subsystem code does not
drift between `kernel/src`, ad-hoc `crates/*`, and one-off folders.

## 2

1. Path layout for kernel, crates, userspace, tools, tests, docs.
2. Ownership boundaries: what lives in `kernel` vs subsystem crates.
3. Naming rules for crates/modules/files.
4. Dependency direction rules.
5. Migration rules for moving existing code without breaking velocity.

## 3

Input topology retains one handle per installation. Driver-model nodes and producers retain that installation. Sysfs reads its immutable capabilities. Its IRQ-save event lock serializes mutable input state, packet delivery, output admission and native input enqueue. Hook publication locks release before invocation. The native worker alone enters foreground GUI state.

Virtio retires and recycles DMA buffers under transport exclusion, then reports the copied values after unlock. Evdev owns endpoint membership and one unread queue per open file description. Readers wake after the client buffer unlocks. The timer queue releases its lock before firing an owned repeat callback, which validates both the device generation and armed timer identity. Lock construction preserves declaration-site keys for dependency tracking.

1. `kernel/` is the integration crate, not the primary home of
   subsystem implementation.
2. Subsystem behavior lives in domain crates under `crates/`.
3. Hardware-specific behavior lives in arch crates. Architecture-selected ABI encodings live at the owning subsystem's UAPI boundary. VFS `open_flags` owns the typed open word and its architecture values; syscall decoding, handle decoding and file status updates consume that owner.
4. Native GUI state remains in `ipc::win32_window`: `class` owns registration
   and class-bound creation, `extra` owns per-HWND extra/scalar storage inside
   the canonical window vector, `state` owns window/message work, and
   `thread_exit` revokes the canonical ownership closure. `message_queue` owns
   queue insertion, class-filtered selection from canonical origins, and stable
   entry retirement; `state` shares Get/Peek selection and paint-before-timer
   fallback; hardware retrieval
   returns a translated view without overwriting the raw queued event. GDI `font` owns
   complete logical records and selected-object lifetime. Syscalls children
   adapt raw ABI/usercopy and process lifetime gates; no parallel object table.
   `nt_window/paint` releases GUI ownership before usercopy; raw window `paint`
   owns HDC admission/presentation sequencing, consuming canonical paint bounds.
   Syscalls `nt_manifest` includes personality declarations in the root namespace;
   `hosted_contracts` groups ordinary hosted adapter policy modules.
   `win32_window/dc_lease` resolves containing presentation geometry; GDI leases
   draw directly into that backing. `backing` validates lease completion and
   explicit memory-DC storage copies; `nt_gdi/output` owns acknowledged publication. Queue-owned caret deadlines feed message waits;
   scroll continuations consume the existing position and Send owners.
   `nt_window/user_input/queue_status` combines canonical posted/sent status;
   `message_queue/wait_live` uses `ready` for initial and parked mask admission.
   `nt_window/dispatch` calls `retrieval_status` after sent callbacks and before
   scanning; `ipc::win32_window` owns selected changed-bit acknowledgement.
   `paint_damage/status` updates queue changes from canonical region/internal
   transitions; pending paint derives from existing damage, without a copied counter.
   Default mouse activation and cursor handling use canonical pointer policy
   and the same Send continuation; each suspended parent reply retains its
   own fallback value or cursor step. Cursor installation follows parent refusal.
   Window `scroll/control` owns optional scrollbar-control state on the HWND;
   its lifetime is distinct from the same HWND’s standard nonclient bars.
   Syscalls `scroll/actions` consumes canonical scroll actions; hosted boundary
   fixtures import that module and the worktree’s live adapters directly.
   Window `dc_lease` snapshots canonical visibility; GDI `dc_lease` retains
   HDC attributes and maps raster operations to existing backing storage.
   GDI `pen` owns selected pen lifetime. Paint preparation resources remain
   in the existing callback queue through cancellation and active Send return.
   User settings own caret interval; queue deadlines are derived snapshots.
   GDI `output` owns backing dirtiness and in-flight frame generations;
   syscall `nt_gdi/output` captures owned frames and acknowledges outside locks.
   Scheduler NT objects own Desktop/WindowStation identity and global handle
   lifetime; thread membership references those objects, not another namespace.
   `nt_process_create/identity` publishes child executable metadata through
   canonical Task/MM setters; scheduler comm remains the process-name owner.
5. Tooling code lives under `tools/` only.
   Windows registry userspace children separate typed records (`model`),
   canonical database operations (`registry`), durable session ownership (`store`),
   framed request transport (`wire`) and concurrent listener admission (`service`).
   All clients share the same RegistryStore; transport owns no registry copy.
6. Kernel smoke probes, the separately-targeted Windows launcher and its desktop-independent compositor bridge (`31gd`) live under `userspace/`; compositor `x11/position.rs` owns stacking projection and window-manager requests, `x11/requests.rs` completes checked image batches, `x11/retention.rs` keeps existing descendant images coherent with parent drawing, `x11/expose.rs` answers a top level's exposure series for its whole native subtree; `tools/xtask/src/rootfs_disks/probe_artifact.rs` resolves Cargo-owned target directories through `tools/probe-target-directory.py`. `rootfs_disks/windows_notepad/payload.rs` invokes read-only `tools/windows-rootfs-payload-check.py` after runtime staging. The boot userspace image is composed by the sibling `../images` repo,
   never in kernel subsystem crates. This repo contains no general userspace runtime code — no libc, loader, NSS, PAM,
   package manager, or service manager (`29a§2`).

Kernel helper child-wait admission lives in `umh::child_wait`. The pending-child token retains that signal policy until collection; spawn callers cannot invoke a separate unguarded reaper. Signal dispositions and private/shared pending queues remain owned by sched.

## 4

```text
oxide2/
├── kernel/                    # thin integration crate
├── crates/
│   ├── kernel/                # core subsystem crates
│   ├── drivers/               # driver crates
│   ├── arch/                  # arch + boot + kernel-bin crates
│   └── shared/                # shared no_std libraries
├── userspace/                 # kernel probes + the Windows native side and machine programs
├── tools/                     # xtask, lint, build helpers
├── docs/                      # specs
├── tests/                     # integration/hosted test harnesses
└── vendor/                    # kernel-build inputs only (see vendor/README.md)
```

Current `crates/<name>` paths may remain during migration; new crates
must use grouped paths from day one.

## 5

1. `kernel/src` may contain:
   - boot/init sequencing
   - cross-crate registration/wiring
   - syscall dispatch table assembly
   - top-level panic/fault policy plumbing
2. `kernel/src` may not grow new domain implementations when an owning
   crate exists (net, procfs, tty, io_uring, fs, drivers, etc.).
3. Files named `*_glue*` are adapter-only:
   - argument translation
   - trait/interface bridging
   - registration
   Not allowed: state machines, subsystem policy, long-path business
   logic.
4. Device behavior belongs in driver/domain crates, not in ad-hoc
   `kernel/src/dev_*` files, except temporary shims tracked in §9.
5. Network-namespace identity and lifetime ownership lives in
   `crates/kernel/network-namespace`; it cannot depend on tasks, networking,
   nsfs, or syscall crates.
5a. Address-space randomization policy lives in `crates/kernel/aslr`: the entropy
   budgets, the `randomize_va_space` / `mmap_rnd_bits` cells, and the address math.
   It depends only on `crng` + `hal`. `exec`, `syscalls`, `smoke` and `procfs`
   consume it; none of them may keep a second copy of a budget, a mode, or a base
   address, and no crate may draw ASLR entropy from anything but `crng`.
6. Non-network/non-mount namespace identity and lifetime ownership lives in
   `crates/kernel/namespace-identity`; it depends only on `core` + `alloc` and
   owns canonical Cgroup/Ipc/Pid/Time/User/Uts identities, ancestry, and weak
   live indexes. Tasks, nscg, nsfs, syscall, and namespace state crates consume
   it, never vice versa.
7. Cross-family socket operation policy lives in `crates/kernel/socket`:
   retained open-file classification, send/write routing, ancillary control,
   blocking completion, SIGPIPE, and message batching. Protocol endpoint state
   remains in `net`/`netlink`; syscall crates own only ABI import and copyout.
8. USER namespace `uid_map`/`gid_map`/`setgroups` state (the canonical
   id-map engine, `docs/26§2` invariant 6, `docs/26§3.6`) lives in
   `crates/kernel/user-namespace`; it depends only on `namespace-identity`
   + `core`/`alloc` (same shape as `crates/kernel/time-namespace`) and never
   looks up a `Task` or capability bit itself — callers (procfs, credential
   translation) resolve capability/ancestry and pass plain booleans/ids in.
   `crates/kernel/nscg` re-exports it as `nscg::user_ns` (same bridge
   pattern as `nscg::time_ns`); procfs is a thin view, never a second copy.
9. Cgroup BPF direct attachments, effective inheritance, revisions, modes,
   and lifetime ownership live in `crates/kernel/cgroup`. The security crate
   owns BPF UAPI validation, verification, and execution, but consumes one
   immutable cgroup-owned effective snapshot; it cannot keep a second
   attachment registry. VFS and mknod paths are enforcement adapters, never
   policy owners.
9a. Audit record production, the backlog and lost-record accounting, the
   emission rate limit, and the NETLINK_AUDIT control surface live in
   `crates/kernel/audit`. Producers (fanotify permission verdicts, Landlock
   denials, syscall-filter decisions) supply facts and never keep a second
   queue; `netlink` is the transport and owns framing and delivery only.
   Landlock's own reporting configuration — the per-layer quiet masks and
   logging flags — lives in `crates/kernel/landlock`, which decides WHAT to
   report; `audit` decides whether it is emitted.
9b. `crates/kernel/sched` exclusively owns task scheduling state and every
   transition affecting runqueue placement, class, configured/normal/effective
   priority, class entities, load, PI, RT, deadline, affinity, fair task groups,
   and scheduler inheritance. Syscall, cgroup, procfs, IPC, and native-object
   crates submit typed requests or consume coherent snapshots; they cannot write
   scheduler task fields, invoke internal class encoders, or retain a competing
   scheduling result. Configuration observers use the scheduler's versioned
   configured/normal/effective snapshot; runtime reads and every scheduling
   mutation remain under the scheduler's TaskPi plus stable-runqueue protocol.
   `crates/kernel/cgroup` owns cgroup identity and file ABI;
   scheduler task-group execution state is keyed by that identity and owned by
   `sched` per `13a§7` and `26§4.2`.
9c. `crates/kernel/vfs` owns device-keyed superblock identity and mount attachment.
   Boot root, boot home, and userspace ext4 mounts enter the same superblock
   lookup. Mount IDs identify attachments independently of shared device state.
   Open file descriptions retain one mount lifetime pin through final inode
   release. Mount IDs are reporting identity, never a substitute for that pin.
   Resolved paths retain mount and logical dentry ownership; task contexts,
   lookup, file open and mutations share that path. IDs derive from the owner.
   Namespace destruction and explicit unmount share the same detach owner.
   `vfs::mntns::accounting` owns serialized live/pending mount counts. Typed
   reservations retain the exact namespace until commit or abort; no numeric
   reservation writer or public atomic count fields remain. Admission, transfer,
   abort, initial anonymous root and detach share its arithmetic leaf lock.
   Publication commits charges under MOUNT_WRITE with structural insertion.
   The accounting leaf uses existing IRQ-safe VFS locking, retains full internal
   count width, and performs no allocation, callback, owner release or nested
   acquisition. Count readers take a coherent snapshot; namespace pins outlive
   writer-locked publication. Detached resource release remains outside it.
   Move-only active-superblock owners keep filesystem resources live; metadata
   allocation references do not. Realized contexts and mounts own independent
   active uses. Open descriptions own configuration contexts; inode observers
   and reopened descriptions do not inherit them. Walked-root clones prepare
   real mounts in an independent anonymous namespace, then transfer dissolution
   to the ordinary O_PATH File description. No inode-private clone registry or
   source-namespace lifetime pin remains. Clone and fsmount graft share whole-tree
   admission before source changes; failure retains the original tree and errno.
   Final queued File cleanup dissolves every ungrafted child outside the mount
   writer; metadata observers and reopened descriptions inherit no dissolution.
   FileRef owns logical file lifetime; one private description allocation keeps
   backend/OFD identity stable through deferred final release. Logical weak
   observers cannot resurrect pending cleanup. Final file and mount publication
   uses the same intrusive atomic batch queue; scheduler owns callback execution.
   The same superblock owns separate WRITE, PAGEFAULT and FS freeze admission.
   Mount mutation guards enter before inode locks; shared faults enter before
   filesystem fault dispatch. Optional atime and lazy inode-table writes use
   nonblocking admission. Ext4 final orphan cleanup enters FS admission before
   journal ownership unless its current transaction already protects it.
   `crates/kernel/fscrypt` owns filesystem-independent encryption policy,
   context codecs, key derivation, filename/content transformations, no-key
   presentation, inline-crypto selection, ioctl numbers/layouts, mount-option grammar, and the single
   per-boot dummy-encryption key. `SuperBlock::s_master_keys` is the sole
   mounted keyring owner; canonical `Inode::i_crypt_info` is the sole resolved
   per-inode owner; `crates/kernel/fscrypt-vfs` binds those VFS slots to common
   fscrypt without a filesystem-private registry. Filesystems provide explicit format facts
   and own on-disk feature/remount admission, context xattrs, inode flags and
   namespace/data-I/O adapters; they cannot retain or copy a private fscrypt
   policy, key, inode-info cache, or option engine. Prepared create state is an
   operation-local reservation: it becomes the canonical inode slot or is
   released; key removal blocks new resolution and retains active inode state
   until eviction.
   `crates/kernel/ext4` owns the inode mapping semaphore, extent publication,
   orphan membership, journal recovery, and transaction-owned ordered-data
   dependencies. `journal::JournalFormat` owns immutable mounted geometry,
   record width, checksum and async semantics, resolved once from the validated
   initial journal/filesystem headers and mount request. First configuration enables
   wide records for a wide filesystem and preserves an already-wide journal. Configuration follows retained-format replay and
   precedes actual orphan recovery writes, including read-only mounts on writable
   media. A failed configuration flush must complete on retry even if cached bytes
   already match. Ordinary emitters validate this owner and use loaded features;
   remount requests never renegotiate checksum layout. Clean fast-log suppression
   and next-anchor re-arming retain the same reserved tail. No cached journal byte
   image, extent map or parallel admission owner is introduced. The existing
   handle map alone owns active context membership; sealing tests its emptiness
   directly rather than maintaining a second active count. Ordinary transaction
   sizing consumes the mounted format and the existing record emitter footprint;
   retained-format recovery remains separate.
   `mount::JournalBacking` owns journal storage identity. Internal backing maps
   the journal inode on the filesystem device; external backing retains one
   canonical block-registry claim and one linear log range. `journal::JournalLog`
   resolves device and mapping together. Log reads, writes and durability
   barriers use the journal device; replay, checkpoint and ordered-data home I/O
   use the filesystem device. Unmount and failed construction release the same
   claim by mount ownership; no ext4-private device registry or release path exists.
   `mount::mmp::MmpOwner` is the sole writable-mount claim for an MMP-enabled
   ext4 superblock. It owns forced device reads, sequence/checksum publication,
   takeover failure and clean release. Mount admission starts it before journal
   loading; its per-superblock updater advances only successfully durable state;
   remount and final teardown stop and join it before release. MMP has no mount
   registry, timer-walk alias, fallback claim or second lifecycle owner.
   Unwritten initialization uses bounded physical I/O only for unaliased blocks.
   Canonical running/checkpoint buffer membership retains zero replacement in
   redo for aliased blocks; no live-block free/revoke is invented. Transient
   writer identities retire after each bounded cluster, including failed I/O.
   The running transaction owns completed ordered-data flush dependency until
   successful retirement. Common physical submission, unwritten initialization
   and completed polled conversion enter this owner. The journal publisher seals
   actual handles and never dispatches future allocation-capable dirty writeback.
   Named-file sync writes its mapping; filesystem sync writes selected stores
   then enters one journal completion owner. A named sync without a new relevant
   commit still fences completed physical overwrites when barriers are enabled.
   Writeback completion holds its own store reference, retires active ownership
   and releases the self-pin only when dirty and writeback tags are empty. Failed
   retry tags retain the pin; final eviction discards under existing exclusion.
   Generic freeze/remount sync owns data writeback before FS admission closes;
   final shutdown retries writeback before quota shutdown. With barriers enabled, publication satisfies it before
   any commit record, including async and later-anchor transactions. Typed range
   plans preserve distinct initialization and logical-zero data-mode semantics.
   Unwritten-state conversion, hole removal and mapping shifts
   share the existing affected-path extent editor and prepared publication owner;
   full-map reconstruction is reserved for replay.
   Conversion split failure
   retires unpublished metadata before an allocation-free leaf plan, including
   metadata quota denial. Zeroing precedes initialized flags; failed fallback
   preserves the original split error. Untouched branches keep their owners.
   Running forget/revoke membership uses disjoint sets; the revoke set length
   owns capacity demand, rewrite cancellation removes either kind, and checkpoint
   retirement visits their union. No parallel mutable count is introduced.
   Canonical dquot cache publication acquires its logical user before backend IO;
   quota-off tests those users under the same cache lock. Allocation hooks run
   outside that lock and recheck class admission before publication. Failed
   acquisition releases its pin. Record IO exclusion uses the existing VFS
   sleeping-lock wait owner. Filesystem journal admission precedes dquot IO,
   which precedes shared quota-file IO and short offset/tree metadata locks.
   Acquisition owns record provisioning; established accounting updates do not
   grow qtrees. Insertion owns only acquired quota blocks and touched after-images;
   path, record-header and free-entry-neighbor fragments publish together through
   the canonical filesystem-block range owner. Failed preparation returns acquired
   blocks to the existing quota-file free list and persists current qinfo. Allocated
   reusable file capacity remains owned; cleanup failure enters Cleanup/Abort.
   Class activation inherits existing s_umount exclusion, or an unpublished
   superblock. Hidden preparation uses the same pinned dquot cache and backend IO;
   format, hooks, info, resident reservations and visible-file protections precede
   final enabled-bit publication. Original protection flags are an optional owned
   snapshot captured before mutation; None differs from original flags zero.
   Suspended cache lifetimes retire before reservation hydration. Failed cleanup
   with active users retains closing state and hooks for final-user/off cleanup.
   Ordinary inode creation and whiteout retain the existing filesystem activation
   read guard before journal admission through publication and cleanup. No second
   transition mutex, quota-record seed table or full-file scan is introduced.
   The running transaction owns dirty metadata; nested handles
   retain admission depth without operation-local whole-block undo. Buffer
   writers prepare canonical ranges and compose same-block edits before one
   publication. Each metadata entry owns one immutable current image; running
   transactions retain block membership, committed transactions retain frozen
   checkpoint versions and pin current entries until durable checkpoint retirement.
   Clean reclamation and prefetch never replace transaction-pinned images.
   Failed publication retains running ownership behind the abort gate.
   Allocation bitmap bytes live only in canonical metadata buffers; prefetch
   and allocation share that owner. Allocator group indexes are derived scan
   summaries, updated under group ownership and invalidated only for changed
   reservation masks; normal handle stop/commit does not clear every group.
   Regular aligned append and ordinary writes enter the same loaded-inode layout,
   PA selection and mapping-publication owner. Block append for directories and
   partial EOF retains distinct semantics. Raw slot decoding shares checksum and
   inode-identity validation with inode reads. No append-only PA allocator remains.
   An advisory claim retires after mapping publication; failed insertion retains
   the exact reservation after unpublished bitmap cleanup. Locality claim commit
   and abort partition existing PA ranges, preserving other busy physical claims
   across out-of-order completion; no second busy registry or callback owner.
   Allocation/free owns bitmap and descriptor counters, including
   directory counts. The freeing transaction retains physical intervals until
   commit; allocator scans mask those intervals without copying the interval
   table. Its commit owner drains discard before reopening allocation admission.
   Orphan finalization adds deletion stamp and recovery splice
   to that publication. New inode creation owns pre-publication cleanup.
   The ext4 per-inode xattr mutex owns lazy load, complete mutation and cache
   publication; failed decoding never marks an empty cache loaded. First xattr
   publication advertises its compatible feature in the same prepared metadata
   set, reading current superblock bytes without a parallel feature cache. Shared xattr
   indexes retain lease identities, not duplicate bytes or refcounts. Candidate
   drain waits run after allocator, orphan and buffer ownership is released.
   Single-block and multiblock requests share grant/reclaim admission; normalized
   PAs reserve disk-free tails under that group owner, and retained PA leases
   exclude pressure reclaim until their original allocation context retires.
   Physical mapping removal owns block-quota release; final inode deletion owns
   inode-quota release. Final inode-slot release encodes zero allocation sectors
   through the same count codec as mapping and xattr publication, including
   high count words and huge-file units. The journal superblock defines full and fast-log boundaries.
   A sealed checkpoint pass retains one journal mapping/header through home
   writes and tail retirement; failure restores pending ownership without reclamation.
   Checkpoint target selection borrows newest retained block images; the shared
   request coalescer copies only selected payloads into bounded device runs.
   Owned runs transfer into the canonical journal request builder without a
   second payload copy; synchronous body submission returns its buffer for reuse.
   Mount recovery validates the logical prefix before applying the full log.
   Ext4 resolves its committed inode, directory and extent records through
   the allocation and metadata owners before retiring the recovery anchor.
   Read-only remount retains recovery markers when orphan slots remain and
   reports failed recovery qualification without reopening writer admission.
   Frozen snapshots may retain orphan slots with a checkpointed clean journal.
   VFS `InodeHold` owns counted inode acquisition and transfer across lookup,
   creation, root, device factory and dentry publication. Physical Arc/Weak
   observations are distinct. Last-put and checked acquisition share per-inode
   state exclusion; recycled cache/writeback entries retire by allocation identity.
   File-backed mappings retain their original File; MM retires removed VMAs and
   failed incoming backings after write-lock, page-table and TLB work completes.
   CPU-mask publication owns writer IRQ exclusion through the common HAL
   local interrupt primitives; architecture IRQ gates use those same primitives.
   Every writable ext4 superblock starts its running transaction
   through the same mount lifecycle. Commit pins its data dependencies and
   releases journal admission before waiting for mapping I/O. The block layer
   owns media read-only capability and durability barriers. Device poll callbacks
   run outside epoll interest and item spinlocks.
9d. Architecture exception entry passes its stack-owned frame through fault
    resolution; syscall user frames are derived from the task's kernel stack.
    `sched::Task` owns kernel-fault recursion across sleep and migration.
    MM prepares page-table allocations before taking the installation lock;
    failed installation and fork retain no unpublished frame ownership.
    Per-CPU clockevent bringup precedes sleepable boot work. The idle owner
    masks interrupts before its final reschedule test and architecture park.
10. `crates/drivers/drv-simplefb` owns firmware-framebuffer validation after
    handoff, WC mapping, format conversion, and fbdev/fbcon lifetime. Boot
    parsers only populate `BootInfo.framebuffer`; `kmain` only sequences the
    post-PCI fallback platform-device registration.
10a. On-disk filesystems for media formatted elsewhere live one crate per
   FORMAT, never one per mount type: `crates/kernel/fatfs` serves both `vfat` and
   `msdos`, `crates/kernel/exfatfs` serves `exfat`, `crates/kernel/ntfs3` serves
   `ntfs3` (`62§1`). Each is layered pure-decision / `Volume` / `mount`; only
   its `mount` module reaches the block layer. A mechanism two of them genuinely
   share has ONE owner, never a copy each: `crates/kernel/sectors` owns the
   volume-sector adapter over a block device and its read-modify-write rule, and
   `crates/shared/dostime` owns the 1980-epoch date/time word pair that FAT and
   exFAT both store. Registration is `syscalls::fsmount_common::registry` only.
10b. `crates/shared/winlayout` is the one definition of the Windows system layout (`31e§4`): system folder, Wine runtime and Unix-library folders, native side, machine and account registry endpoints. Kernel, xtask staging, the registry service and setup read it; none keeps a copy. `syscalls::nt_process_build` is the one owner that builds a Windows process (`31e§2`).
11. `crates/kernel/sound` owns the user-visible ALSA and OSS surface for every
    sound card: card numbering and node publication, the PCM substream state
    machine and its ioctl ABI, the control-element registry and its event
    queue, and the sample-format and rate arithmetic every card shares. It
    owns no transport. A card driver supplies its identity, its capability
    masks in ALSA terms, its transfer limits and its control elements through
    `sound::ops` and `sound::elem`; a transport-private encoding (virtio's
    format enum, HD-Audio's stream format word) stays in the driver crate that
    owns that transport and is translated at the boundary.
12. `crates/drivers/drv-hda` owns HD-Audio: the controller register file,
    CORB/RIRB transport, codec enumeration, the generic parser that turns a
    widget graph into a routing plan, stream DMA, and the mixer and jack
    controls built from that plan (`61`). It is the only routing policy for an
    HD-Audio codec; there is no second table deciding what a jack is for.
13. `crates/kernel/v4l2` owns the user-visible V4L2 surface for every video
    device: node publication and minor allocation, the file-handle model, the
    `VIDIOC_*` dispatch and its error ordering, the buffer queue and its state
    machine, the control registry and its query walk, the per-handle event
    queues, priority arbitration, and the pixel-format and image-size
    arithmetic every capture driver shares (`64`). It owns no transport. A
    driver supplies its identity, its capability mask in V4L2 terms, its
    format, frame-size and interval tables, its inputs, its controls and its
    streaming callbacks through `v4l2::ops::VideoOps`; a transport-private
    encoding stays in the driver crate that owns that transport. `sysfs`
    projects the `video4linux` class through the same char-class mechanism
    `sound` and `graphics` use and keeps no device list of its own.
14. `crates/drivers/drv-vivid` owns the virtual capture device: the
    test-pattern generator, the reported format and control tables, and the
    frame pacing (the `drv-vivid` contract in `64§10`). It is a `v4l2` driver like any other and has no
    private path into the device core.

15. Device-class ownership: `crates/kernel/power-supply` owns the power-supply
    class (registered supplies, the property/unit contract, per-supply
    attribute visibility, the change fan-out) and `crates/kernel/backlight`
    owns the backlight class (registered devices, brightness range and blank
    rules, the attribute contract). Both depend only on `vfs` for the errno
    type, `sync`, and `kstrtox`. `crates/kernel/sysfs` projects them and owns
    no class state; providers register into them and may not keep a second
    device list. `crates/kernel/firmware` owns the ACPI providers for both
    (control-method battery, AC adapter, video backlight) because it owns the
    AML namespace: no other crate holds a parser handle, and `acpi::aml_eval`
    is the only read side of it.

16. Power-management ownership: `crates/kernel/thermal` owns the thermal class
    (zones, trips, cooling devices, governors, the polling cadence and the
    attribute contract), `crates/kernel/cpufreq` owns frequency scaling (the
    operating-point table, the policy with its limit aggregation, the
    governors, the statistics) and `crates/kernel/cpuidle` owns idle-state
    selection (one firmware ladder per CPU, the governors, the per-CPU
    accounting). All
    three are leaves over `vfs`, `sync`, `kstrtox` and `cpu`; each carries a
    kernel-only child for the one thing it cannot decide alone — thermal's
    workqueue sweep, cpuidle's clock and generic halt driver, cpufreq's
    scheduler hook. `crates/kernel/sysfs` projects the thermal class and
    `crates/kernel/procfs` projects the two per-CPU trees under
    `/sys/devices/system/cpu`. `crates/kernel/sched` calls into cpuidle from
    its idle loop and feeds cpufreq the demand signal; neither may depend on
    `sched` in a host build. `crates/kernel/clk` owns each DT clock-output
    registry entry, rate callback, and post-registration listener fan-out;
    `crates/kernel/regulator` owns the equivalent voltage-provider state.
    `crates/kernel/opp` owns ordered rate/voltage transitions and rollback.
    `crates/kernel/scmi` owns target-independent SCMI message layouts and the
    Performance protocol's OPP/level translation. `crates/kernel/firmware`
    owns ACPI and DT policy discovery, including ACPI `_CST` and PSCI idle
    ladders, and ACPI processor cooling: one
    firmware-path-identified thermal device per CPU object, with a distinct
    cpufreq cap request even for CPUs sharing one policy. Thermal owns the
    class-visible type and binding registry; cpufreq aggregates the requests.
    Firmware's canonical ACPI device model also owns `_PRW` wake policy and the
    single registry of shared AML `PowerResource` state/reference counts;
    `acpi::events` owns only GPE hardware blocks and mask transitions, and may
    not retain a parallel wake-device list.
    Outside ACPI, each canonical `drv::Device` owns its wake capability, the
    user-selected wake policy, and the identity of its attached wake IRQ.
    `crates/kernel/arch-irq` owns that IRQ descriptor's balanced wake-enable
    depth and its armed, suspended, and pending delivery state. Suspend wiring
    only walks those owners and orders arm, mask, replay, and disarm; it may not
    retain a second device-policy list or IRQ-state table.
    Firmware also owns the FDT-selected SCMI shared-memory map and SMCCC
    transport. Firmware owns its response-completion state, while kernel init
    supplies the one GIC line-install bridge, so it does not depend upward on
    the architecture IRQ owner. It resolves firmware references to these
    owners but never duplicates clock, regulator, OPP, or SCMI protocol state. The
    terminal action for a critical thermal trip is installed by kernel init,
    because a device class does not own powering the machine down.
    `crates/kernel/power` additionally owns the one hibernation transaction,
    physical-snapshot view, persistent image format, collision restore plan,
    and public policy (`32b`). `mm-pmm` remains the sole owner of topology and
    free/exact-PFN claims; the canonical swap area owns image-slot reservation;
    `block` owns the exclusive resume-device token and durable I/O; each HAL
    owns only its saved continuation and stackless final restore. Suspend,
    hibernate, resume, and kexec-preserve-context share one transition claim.
    None may retain a second device list, page-allocation map, swap-slot map,
    or page-table encoder.
17. `crates/kernel/overlayfs` owns union-mount semantics: the layer stack, the
    merged lookup, whiteouts and opaque directories, copy-up, the merged
    directory stream, and the four records a layer carries
    (`trusted.overlay.{opaque,redirect,origin,metacopy,...}`, and their
    `user.` form). It is the only place any of those is written or read; no
    other crate may recognize a whiteout or a marker. It depends on `vfs` for
    the inode surface it drives the layers through, `syscall` for the errno
    type, `sync` and `klog`. `vfs` owns whiteout device number and rename-flag
    constants (`fs::mknod`, `namei::may_rename`) and knows nothing of layers;
    `syscalls::fsmount_common::registry` registers the type and resolves layer
    paths, holding no stacking state of its own.
18. `crates/kernel/bluetooth` owns the whole Bluetooth host stack (`docs/65`):
    the HCI controller abstraction and its transport contract, the
    `AF_BLUETOOTH` family and its four protocols, L2CAP, SMP, RFCOMM, SCO, and
    the management interface. It is a leaf over `vfs`, `sync`, `syscall`,
    `crc`, `aes` and `p256`. A transport driver implements
    `bluetooth::hci::HciTransport` and owns nothing above the frame; it may not
    keep controller state, connection state, or a second device registry.
    `crates/kernel/net` and `crates/kernel/socket` remain the only owners of
    socket families and cross-family socket policy — Bluetooth registers
    through them and never beside them. The RFCOMM TTY binding consumes
    `crates/kernel/tty`; it does not implement a second line discipline.
19. `crates/shared/aes` owns AES-128 and AES-CMAC; `crates/shared/p256` owns
    NIST P-256 field arithmetic and ECDH. Both are dependency-free primitive
    crates. Any consumer needing these primitives uses them; no crate carries
    a second copy.

19a. `crates/shared/lzo1x` owns bounds-checked LZO1X-1/LZO-RLE encoding and
    decoding plus reusable direct-dictionary work memory. Filesystems, swap,
    and hibernation consume it; none carries a second match finder or decoder.

19b. `crates/shared/ntsec` owns the NT security model: SID/ACL/descriptor
    encoding, the access check, ACE inheritance and the token identity of
    Unix credentials. The kernel NT personality (tokens, `NtAccessCheck`, key
    object rights) and the Windows registry service consume it; neither
    carries a second access check or identity derivation (`31ac§3`).

20. `crates/kernel/wireless` owns cfg80211 (`66`): the radio registry, channels,
    regulatory state, the scan/BSS cache, the connect state machine, key rules,
    station reporting, and the nl80211 family. It is a leaf over `netlink`,
    `syscall` and `sync` and must NOT depend on `net` — the reference's
    configuration layer owns no network device, and the reverse dependency would
    put the radio registry out of reach of a host build.
    `crates/kernel/mac80211` owns the softmac layer and depends on `wireless`,
    `net` and `aes`; it holds the only `Cfg80211Ops` implementation a softmac
    driver needs and the only `net::NetDev` a wireless interface presents.
    Wireless driver crates depend on `mac80211`, never on `wireless` directly.
21. Host-share filesystem ownership (`67§3`): `crates/kernel/ninep` owns the 9P
    protocol, its client and its mount options and depends only on `vfs`+`sync`;
    `crates/kernel/fs/src/ninep_fs` is its VFS glue;
    `crates/drivers/drv-virtio-9p` owns the virtio 9P device.
    `crates/shared/fuse-transport` owns the FUSE transport traits and nothing
    else; `crates/kernel/fs/src/fuse` owns the FUSE connection and the virtiofs
    superblock; `crates/drivers/drv-virtio-fs` owns the virtio-fs device. A
    virtiofs mount reuses the FUSE connection — a second FUSE implementation is
    forbidden.
22. Image and native filesystem ownership (`69§2`): one crate per FORMAT —
    `crates/kernel/squashfs`, `crates/kernel/erofs`, `crates/kernel/f2fs`,
    `crates/kernel/xfs`, `crates/kernel/btrfs`. Each is layered as `62§3`
    (decision modules, `Volume<S>`, `mount`) and reads its sectors through
    `crates/kernel/sectors`, which stays the only owner of the volume-sector
    adapter. Each registers through `syscalls::fsmount_common::registry` and
    nowhere else.
23. A COMPRESSION codec has one owner, never a copy per filesystem:
    `crates/shared/zstd` owns Zstandard, `miniz_oxide` DEFLATE, and
    `crates/shared/lzo1x` LZO1X/LZO-RLE.
    The LZ4 BLOCK decoder that the read-only image formats need is
    output-bounded and partial, which the whole-buffer form cannot express; it
    lives in the crate that needs it until a second consumer appears, at which
    point it moves to `crates/shared` (`69§9` OQ 2) and is never copied.
24. `crates/kernel/ata` owns ATA's canonical block-`dev_t` lookup, retained
    IDENTIFY page contract, HDIO taskfile ABI, and ATA PASS-THROUGH(12/16/32)
    translation. An ATA transport driver retains its native probe page and
    supplies one live `ata::Device`; it may not keep a second identity registry
    or a second taskfile executor. `syscalls` owns user-memory copy only.
    `scsi` owns generic CDB transport and publication; it bounds raw CDBs per
    transport but does not retain, synthesize, or translate ATA state.
25. Retired: the process heap is the runtime module's own, in user mode; the
    kernel keeps no heap block state.

26. `exec::vdso` owns complete auxiliary ELF image publication through `vmm`;
    it publishes the ARM signal restorer in the target mm. PID 1 and execve
    pass their new mm to the same native image/data-page adapter.
    `elf` owns dynamic symbol resolution. Mapping tests cover both images.

27. `sched::live::ptrace_attach` owns authorized trace relationship publication
    and initial attach signal routing through the canonical signal sender;
    syscall adapters validate credentials, target eligibility and options.

28. `crates/kernel/dma-buf` owns cross-device synchronization: the fence
    object (completion, error, timestamp, callbacks, waits), array and chain
    containers, context numbering, merge/flatten, and the `sync_file` file
    with its ioctls (`47§19`). `crates/drivers/drm` owns `drm_syncobj` (per-file
    handle tables, timeline points, waits, eventfd registration) over that
    fence; a GPU driver produces fences only through it. The eventfd file type
    belongs to `fs`; boot installs its resolver into `drm::syncobj`.

## 6

1. Prefer explicit names over compressed abbreviations.
   - Good: `syscall-handlers`, `namespace-cgroup`, `observability`
   - Avoid for new crates: short opaque names like `svc`, `obs`, `dl`
2. Use one naming style per layer:
   - crates: kebab-case package names
   - modules/files: snake_case
3. If a file name says `glue`, `shim`, or `adapter`, keep it short.
   Target: under 300 LOC; split or rename when it grows beyond adapter
   scope.
4. Prefixes `dev_`, `syscall_glue_` are legacy. New code uses domain
   module trees (`syscalls/fs.rs`, `drivers/net/mod.rs`, etc.).

## 7

Allowed high-level direction:

`arch -> shared -> domain/drivers -> kernel integration`

Constraints:
1. Domain crates do not depend on `kernel` crate.
2. Driver crates may depend on domain/shared/arch abstractions, not on
   unrelated high-level subsystems.
3. `tools/*` cannot be required by runtime kernel crates.
4. No general userspace-runtime crate group exists (`crates/user/*` deleted 2026-08-01); the Windows launcher and desktop presentation bridge are explicit exceptions documented in `31ab` and `31gd`;
   userland comes from Fedora RPMs via `../images`.
5. `crates/kernel/network-namespace` is a leaf over shared synchronization;
   tasks, networking, nsfs, and syscall layers depend on it, never vice versa.
6. `crates/kernel/namespace-identity` is dependency-neutral; non-network and
   non-mount namespace consumers depend on it, never vice versa.
7. `crates/kernel/socket` may depend on VFS, scheduler, namespace, net, and
   netlink work APIs; it cannot depend on `syscall`, syscall handlers, user
   pointers, or implicit current-task lookup.
8. `crates/kernel/user-namespace` is a leaf over `namespace-identity`; `nscg`,
   procfs, and future credential-translation consumers depend on it, never
   vice versa.
9. `crates/kernel/ipc` may depend on `netlink` for `mq_notify(SIGEV_THREAD)`
   cookie delivery, mirroring Linux mqueue's `netlink_getsockbyfd` /
   `netlink_sendskb`; `netlink` never depends on `ipc`.
9a. `crates/kernel/audit` is a leaf over shared synchronization and the errno
   type: it reads no task, no socket, and no filesystem, so its whole decision
   surface runs hosted. `netlink`, `landlock`, `fs` and the syscall shims
   depend on it, never vice versa; the caller's namespaces, capabilities and
   process id are gathered by the transport and passed in.
10. `crates/kernel/security` may depend on `cgroup` to attach, query, and
    acquire effective cgroup BPF programs. `cgroup` stays independent of
    security policy and retains opaque VFS program objects.
11. `crates/kernel/power-supply` and `crates/kernel/backlight` are leaves over
    `vfs`/`sync`/`kstrtox`. `sysfs` and `firmware` depend on them, never the
    reverse; neither may depend on `firmware`, a driver crate, or a provider.
12. `crates/shared/kstrtox` is dependency-free: the Linux `kstrto*` conversion
    every sysfs `store` needs, in one place, not one parser per class.
13. `crates/kernel/overlayfs` is a leaf over `vfs`/`syscall`/`sync`/`klog`. It
    depends on no other filesystem and no block layer — its layers are
    directories reached through `vfs::Inode`, whatever holds them. The syscall
    shim depends on it, never the reverse.
14. `crates/kernel/bluetooth` may depend on `vfs`, `sync`, `syscall`, `crc`,
    `aes` and `p256`. It may not depend on a driver crate: a transport driver
    depends on `bluetooth` and registers itself, never the reverse.
    `crates/shared/aes` and `crates/shared/p256` depend on nothing.
15. `crates/kernel/conntrack` is a leaf over shared synchronization: it reads no
    netdev, no socket and no packet buffer, so its whole decision surface runs
    hosted. `nat`, `netfilter` and the syscall shims depend on it, never the
    reverse.
16. `crates/kernel/nat` depends on `conntrack` for the flow a binding is recorded
    on and on nothing else; `conntrack` never depends on it. Packet rewriting
    takes a buffer from its caller and does not reach for one.
17. `crates/kernel/netfilter` may depend on `conntrack` and `nat` — the
    connection-tracking expressions are the reason both exist. Neither depends on
    `netfilter`.
18. `crates/kernel/vlan` and `crates/kernel/bonding` are leaves over `net`. Both
    register their devices in the one interface registry `net` already owns;
    neither may keep a second netdev registry, and neither depends on the other.

19. The wireless lock order is `Socket` (140) then `WiphyList` (141) then
    `Wiphy` (142) then `Sta80211` (143). Wireless ranks ABOVE `Socket` because
    the network stack enters a wireless interface's transmit path holding its
    own lock, so every wireless lock is the inner one; the receive path drops
    its wireless locks before handing a frame up, so the reverse order never
    occurs.
20. A transport crate and a filesystem crate never depend on each other. Each
    transport publishes itself into a directory the filesystem resolves a mount
    source through (`ninep::transport::registry` for `trans=`,
    `fuse_transport::registry` for a virtiofs tag). `crates/shared/fuse-transport`
    is dependency-free so both shores can name it; `crates/kernel/ninep` is a
    leaf over `vfs`+`sync`. `crates/drivers/drv-virtio-9p` depends on `ninep`,
    `crates/drivers/drv-virtio-fs` on `fuse-transport`, and neither on `fs`.
21. An on-disk filesystem crate is a LEAF over `vfs`, `block`, `sectors`,
    `syscall`, `sync`, `klog` and its codecs. No filesystem crate depends on
    another filesystem crate, and none depends on `syscalls` — the registry
    depends on them. A mechanism two of them share moves to its own owner
    (`§5` rules 22–23); a sideways dependency is forbidden.
22. RTC ownership is split by layer, one owner each. `timekeeper::rtc` owns
    registered clocks (identity, driver operations, feature word, probe order,
    `rtc0`, hctosys and the persistent-clock reading); it depends only on
    `sync` and the errno type, so early boot reads it before `vfs` exists.
    `crates/kernel/rtc` owns the class interface over that registry: class
    state, the alarm/update timer queue, update and periodic emulation,
    `/dev/rtcN` operations and the attribute and proc contracts. `sysfs` and
    `procfs` project it and keep no device list. Drivers (`rtc_cmos`,
    `rtc-efi`, `rtc-pl031`) live in `crates/kernel/firmware` and report an
    interrupt through `timekeeper::rtc::update_irq`; kernel init routes their
    interrupt lines, because `firmware` sits below the IRQ owner.

## 8

1. Structural moves are spec-visible. Update this doc + `MANIFEST` in
   the same PR when rules change.
2. Large code moves land in two steps when possible:
   - move with behavior-preserving wrappers
   - cleanup/rename after tests pass
3. Keep package names stable during path migration unless there is a
   clear collision or ambiguity problem.

## 9

1. Stage A: classify each `kernel/src/*.rs` file by owning crate.
   Artifact: `52a-stage-a-ownership-classification.md` (per-file map
   + B-sub-phase ordering).
2. Stage B: move real subsystem behavior out of `kernel/src` per the
   B-0..B-8 sub-phases pinned in `52a§11`.
3. Stage C: rename legacy `syscall_glue_*` and `dev_*` paths to domain
   module trees.
4. Stage D: add CI checks that block new boundary violations.

Temporary exceptions are allowed only with:
1. TODO marker with target crate/path.
2. Tracking issue/PR id.
3. Removal target phase.

## 10

1. `xtask doc-check` validates this spec is present in `MANIFEST`.
2. Structural lint blocks:
   - new `kernel/src/syscall_glue_*` files above adapter scope
   - new subsystem implementations in `kernel/src` when owning crate
     already exists
3. Dependency lint verifies forbidden edges from §7.

## 11

- `02§1` lifecycle + drift policy.
- `07§8` workspace/toolchain orchestration.
- `08§7` file length cap.
- `39§3` existing workspace layout baseline.

## 12

- 2026-12-09: Added `crates/kernel/rtc` (RTC class) over the
  `timekeeper::rtc` device owner; CMOS clock moved from `hal-x86_64` into
  `firmware::rtc_cmos`.
- 2026-09-03: Made scheduler task/entity/runqueue state exclusive to `sched` and
  split cgroup identity/file ownership from scheduler task-group execution state.
- 2026-08-20: Added canonical firmware-owned ACPI `_PRW` device and shared
  `PowerResource` ownership; the SCI/GPE layer retains register masks only.
- 2026-08-18: Added `crates/kernel/ata` as the sole owner of live ATA identity,
  HDIO taskfiles, and ATA PASS-THROUGH(12/16/32) translation. AHCI retains the
  native IDENTIFY page and executes one owner-produced taskfile; the shared
  SCSI layer publishes the disk and forwards only ATA CDBs to that owner.
- 2026-08-18: Added firmware-owned ACPI processor cooling registration. The
  thermal class keeps a firmware object identity distinct from its visible type,
  and cpufreq aggregates one thermal request per cooler on a shared policy.
- 2026-08-18: Added `crates/kernel/scmi` for SCMI Performance v1–v4 message
  ownership, and the aarch64 FDT SMC shared-memory cpufreq provider. Firmware
  owns its SMCCC/MMIO transport, completion state, and publishes direct dynamic
  policies; SCMI is not modeled as a synthetic clock or static DT OPP table.
- 2026-08-17: Added DT clock, regulator and OPP ownership boundaries; firmware
  resolves CPU policies through those concrete owners and cpufreq retains only
  generic policy, governor and sysfs state. Clock and regulator registries own
  post-registration listener fan-out, so deferred DT consumers cannot replace
  one another's notification receiver.
- 2026-08-16: Added `crates/kernel/wireless` (cfg80211 + nl80211),
  `crates/kernel/mac80211` (softmac) and `crates/drivers/drv-mac80211-hwsim`,
  with their dependency direction and lock order (`52§5` rule 20, `52§7` rule
  15, `66§3`).
- 2026-08-16: Added `crates/kernel/overlayfs` as the single owner of
  union-mount semantics (layer stack, merged lookup, whiteouts, copy-up,
  merged readdir, layer records).
- 2026-08-16: Added the removable-media filesystem ownership boundary (`62`),
  `crates/kernel/sectors` as the single owner of the volume-sector adapter, and
  `crates/shared/dostime` as the single owner of the 1980-epoch date/time pair.
- 2026-08-16: Added `crates/kernel/bluetooth` as the single owner of the
  Bluetooth host stack, the `HciTransport` boundary that keeps transport
  drivers free of stack state, and the two primitive crates
  `crates/shared/aes` and `crates/shared/p256`.
- 2026-08-18: Added the ACPI and PSCI firmware idle providers, the shared
  DT idle-state decoder, and per-CPU cpuidle state-table ownership.
- 2026-08-21: Added hibernation ownership: power owns the transaction and
  format, PMM owns PFN truth, swap owns image slots, block owns durable device
  I/O, and each HAL owns only its continuation and final restore.
- 2026-08-15: Added the power-supply and backlight device-class ownership
  boundaries, their ACPI providers under `firmware`, and `crates/shared/kstrtox`.
- 2026-08-15: Added `crates/kernel/thermal`, `crates/kernel/cpufreq` and
  `crates/kernel/cpuidle`, the ACPI thermal provider under `firmware`, and the
  two scheduler entry points (idle-loop selection, demand signal).
- 2026-08-01: Removed the `crates/user/*` layer — this repo builds no general userspace runtime;
  userland is Fedora RPMs composed by `../images` (`29a§2`).
- 2026-07-29: Made `cgroup` the single owner of cgroup BPF attachment state;
  security verifies and executes immutable snapshots without a parallel
  registry.
- 2026-07-28: Added `crates/kernel/aslr` as the single owner of address-space randomization policy (budgets, mode, address math); removed `vmm::MMAP_BASE_GAP` and the fixed `PIE_LOAD_BIAS`/`INTERP_LOAD_BIAS` constants.
- 2026-07-26: Added `crates/kernel/user-namespace` id-map engine ownership boundary (real `uid_map`/`gid_map`/`setgroups`, replacing the procfs `SysctlInode` fake).
- 2026-07-15: Added dependency-neutral non-network/non-mount namespace identity ownership boundary.
- 2026-07-15: Added canonical cross-family socket work-layer ownership.
- 2026-07-14: Added dependency-neutral network-namespace ownership boundary.

## 13

1. Keep `kernel/` directory name, or move integration crate to
   `crates/kernel/integration/` after migration?
2. Rename existing short crates (`obs`,`nscg`) now, or only for new
   crates first and old crates later?
3. CI heuristic for adapter scope: LOC cap only, or AST-based rule
   (stateful type definitions + public mutating functions)?

Per-task deferred callbacks and notification reasons belong to `sched::task_work` (`13§20`). Landlock and I/O own their payloads and cancellation receipts; both use the same task-work dispatcher. General workqueues own arbitrary process-context work and cannot substitute a worker identity for a live submitting task. Final resource cleanup uses task work or the shared pool through preallocated admission. Atomic producers stage reserved worker admission for the existing process-only handoff; that handoff never executes filesystem callbacks. Bounded queue refusal must never cause inline teardown under caller locks.

Scheduler group publication, logical task/child uses and physical retirement belong to `sched::task_group` (`13§21`). Cgroup namespace visibility remains in `cgroup`; its membership writer spans scheduler assignment. Plain descriptor observers cannot destroy runqueue resources. Cold-CPU publication revalidates the private hierarchy under the same registry exclusion.
