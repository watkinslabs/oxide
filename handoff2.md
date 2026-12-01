# Ext4 correctness work

C1598 owns KI-0022. Cache admission rejects nojournal/error-marked root and home media. The x86-home damage was seven active `fontconfig` names in one directory: Oxide checked absence before taking the parent lock, and ext4 selected directory slack without rechecking the name. The repair now performs the final lookup under the VFS parent `i_rwsem`, preserves non-exclusive O_CREAT convergence, and makes ext4 reject duplicate canonical/casefold names at the guarded byte mutation. Focused concurrent mkdir/O_CREAT and casefold tests pass on both kernel targets. Critical and missing behavior precedes performance.

Next command: commit the source repair, then run the single final dual-architecture boot and independently inspect all four disposable root/home images after journal replay. Close KI-0022 only if no structural repair is required.
