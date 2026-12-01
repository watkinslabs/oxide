# B3698 Windows/ext4 case-insensitive lookup reconciliation

KI-0484 recorded that a Windows case-insensitive walk delegated an exact-name
miss to `lookup_casefold`, but ext4 and nearly every other case-sensitive
backend returned `ENOSYS`; VFS translated that directly to `ENOENT`. Mixed-case
DLL and DOS-drive components therefore failed on the staged ext4 root.

Commit `24441c993` already repaired the personality boundary. The VFS first
performs the ordinary exact lookup. A filesystem with its own folding lookup
may answer through that existing operation; otherwise VFS scans the directory
once for the stored spelling under Unicode simple folding and re-enters the
backend's ordinary exact lookup with that spelling. The scan is bounded at
65,536 entries, excludes empty/dot components, and is paid only after an exact
miss.

This does not add a second ext4 namespace. Ordinary ext4 directories retain
byte-exact names and one ext4 lookup implementation; the Windows personality
only discovers the stored spelling through the directory iteration contract.
An ext4 directory carrying `EXT4_CASEFOLD_FL` continues to use ext4's native
Unicode/hash semantics in its normal lookup path, implemented by `af9a601ff`
and corrected for indexed hashing by `c1852699c`. The generic Windows fallback
does not replace or compete with that on-disk rule.

The shape matches the required division of responsibility: the filesystem
owns its stored namespace and any native casefold index, while a
case-insensitive personality layered over a case-sensitive filesystem resolves
an exact miss by enumerating stored names. No alternate dentry table, ext4
shadow index or lowercased pathname cache is introduced.

Focused verification on B3698:

- The historical helper tests already cover ASCII and non-ASCII folding,
  prefix inequality, stored-spelling selection, dot rejection and the scan
  bound.
- The shared writable-directory conformance fixture had no `iterate` method,
  so it could not validate this real fallback. B3698 supplies the fixture's
  directory iteration from its existing canonical child map; it creates no
  second test state.
- `cargo test -q -p vfs --test windows_drive_symlink -- --test-threads=1`
  passed 3/3. The new case resolves
  `/WINDOWS/C/WINDOWS/SYSTEM32/IMM32.DLL` through the actual VFS walk and
  staged symlink tree on a case-sensitive backend.
- `cargo test -q -p ext4 --test indexed_casefold -- --test-threads=1` passed
  1/1. It creates 240 Unicode names in an indexed casefold directory, finds
  every normalization/case alias after splits, and obtains checker-clean
  media.

The production fixing source is `24441c993`; `af9a601ff` and `c1852699c` are
the separate native ext4 casefold implementation and indexed-hash correction.
B3698 changes only missing end-to-end test coverage and the ledger/matrix.
