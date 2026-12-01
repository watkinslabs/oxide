# Ext4 correctness work

C1598 fixes KI-0022 at 2a629342d. Cache admission rejects nojournal/error-marked root and home media. VFS performs final-name lookup under the parent `i_rwsem`; non-exclusive O_CREAT converges on the winner; ext4 rejects duplicate canonical/casefold names at the guarded byte mutation. Final smoke passed x86 in 11s and ARM in 23s. After forced stops from known KI-0675, all four root/home images replayed their journals without structural repair and passed a second read-only e2fsck. Critical and missing behavior precedes performance.

Next command: push C1598, open and merge its PR, fast-forward main, remove the finished worktree, then claim the next critical or missing ext4 ledger item.
