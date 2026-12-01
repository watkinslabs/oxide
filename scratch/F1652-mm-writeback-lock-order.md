# F1652 MM writeback lock-order reconciliation

Date: 2026-12-01. Verified source: merged main `84478e1d2`.

KI-0998 recorded an x86 Firefox/SQLite fsync stack in which ext4 writeback
entered `clean_file_page_mappings`, took the target page-table spinlock, then
called `find_vma` and slept acquiring `mmap_lock` while atomic.

Current main no longer has that order. The file's canonical `FileRmap` owns the
published interval and a monotonically identified target. Writeback selects a
candidate without holding a target MM lock, then `with_writable_pte` holds the
target page-table lock and the short file-rmap state lock only long enough to
revalidate the interval identity and perform the exact nonblocking PTE
compare/write. It does not call `find_vma` or acquire `mmap_lock`. TLB flushing
runs after both locks are released.

That is Linux-shaped: the file mapping's `i_mmap`-equivalent owner supplies the
reverse-map candidate, then the page-table lock protects leaf mutation. It is
not an ext4-specific bypass and does not duplicate VMA state.

Git history attributes the current owner and ordering to `d4698b889`. Focused
controls on current main pass:

- `writeback_rearms_shared_alias_with_mmap_exclusive_and_flushes_without_pt_lock`
  holds `mmap_lock` exclusively while writeback runs. It would deadlock if
  writeback tried to reacquire that lock, verifies the PTE lock is held during
  protection, and verifies it is released before TLB flush.
- `replaced_shared_interval_never_authorizes_an_old_writeback_visit` replaces a
  mapping at the same virtual address and proves the stale sequence cannot
  authorize PTE mutation.

No production change was required. KI-0998 is removed from the live critical
queue; the remaining MM/architecture dependencies retain their own owners.
