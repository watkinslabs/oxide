# B3694 ext4 directory-split stack reconciliation

KI-0975 recorded a double fault while an indexed-directory leaf split invoked
the generic unstable slice sort from a deep ext4 transaction. That sort's
quicksort frame consumed about 2 KiB per recursion level on a 16 KiB kernel
task stack. The critical row was still live but had been omitted from the
master ext4 routing count.

Commit `7d9065450` already replaced that call with the ext4 directory-index
sorting contract: shrink a comb-sort gap by 10/13, map gaps 9 and 10 to 11,
then finish adjacent exchanges until no swap remains. The loop uses constant
stack and orders equal hash values by name for deterministic collision runs.
This mirrors the reference ext4 `dx_sort_map` algorithm instead of introducing
a general kernel sorter or a filesystem-specific stack workaround.

Focused and runtime verification on B3694:

- `cargo test -q -p ext4 --test e2fsck_image htree_ -- --test-threads=1`
  passed 3/3. The cases cover indexed insertion, repeated leaf splitting and
  root growth; each disk-backed mutation is checked independently.
- The unchanged current x86 SMP2 production image reached GNOME Shell. Its
  serial control shell created 5,000 distinct long-name files in one ext4 home
  directory, synced them, counted exactly 5,000, and enumerated the directory.
  It emitted `B3694_X86_HTREE_PASS count=5000`, shut down and exited QEMU zero.
- `/tmp/B3694-x86-htree.log` contains no panic, double fault, guard-page,
  watchdog, soft-lockup, no-progress or SMPCALL-stuck marker. Independent
  `e2fsck -fn` completed all five passes with status zero.
- A cleanup boot removed `/home/oxide/B3694-htree`, synced and powered off.
  `debugfs` confirms the path is absent and a second independent `e2fsck -fn`
  completed all five passes with status zero. No probe files remain.

No production change is warranted. The fixing source is `7d9065450`; this
branch repairs the ledger/matrix omission and supplies the missing real-kernel
stack/runtime qualification. It does not claim exhaustive directory-name,
hash-collision or power-cut coverage.
