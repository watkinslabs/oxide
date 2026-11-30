# Deleted-branch claim reconciliation

Reconciliation checks existing production ownership and recorded named results. No full suite rerun; original fixing commits are verified ancestors of canonical main. Historical passes are not current whole-system qualification.

| Status | Branch | Id | Fixing source / owner | Recorded proof |
|---|---|---|---|---|
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-0934 | f6a97bde6: fstests run/prepare and ext4-matrix paired_results | both merge-paired guest check logs pass ext4/039,generic/471,generic/755; inventory revision789ca0383 |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-0981 | d4698b889: Mount::open_with_behaviour | clean_and_physical_readonly_mount_sync_and_close_issue_no_writes; readonly_recovery_on_writable_media_clears_recover_without_mount_stamp |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-0990 | d4698b889: Mount::orphan_add | nojournal_unlink_preserves_open_fd_until_eviction_without_persistent_record; repeated_orphan_add_at_tail_keeps_chain_acyclic |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-0992 | d4698b889: Mount::commit_batch_for | ordered_submission_admits_truncate_and_next_generation_while_other_fsync_waits |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-1001 | b626cb681: mnt_want_write/sb_start_pagefault/mmap_page_mkwrite | metadata_mount_writer_delays_freeze_until_drop; pagefault_admission_stays_open_while_write_stage_drains; shared_fault_waits_for_thaw_and_releases_its_admission |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-1003 | b626cb681: File/MountPin | open_description_keeps_detached_mount_alive_until_final_close; B3668 owning-path guest controls strengthen the retained-owner contract |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-1006 | 3de9b716c: start_readonly_change/apply_remount/mnt_get_write_access | paused_readonly_backend_closes_aliases_and_rollback_restores_admission |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-1008 | 4628f94dd: rmdir/plain_rename/evict_orphan | open_directory_survives_rmdir_until_last_close; open_directory_survives_overwrite_until_last_close |
| FIXED-RECONCILED | B3668-owning-vfs-paths | KI-1009 | 4628f94dd: optional_victim/rename_sides/plain_rename | failed_rename_lookup_or_victim_inode_read_preserves_both_names |
| OPEN | B3668-owning-vfs-paths | KI-1004 | writeback_idxs / Conversion / batch_frame_rollback | Original single-writer control not qualified after4628f94dd; overlapping/partial cases are distinct |
| OPEN | B3668-owning-vfs-paths | KI-1007 | publish_prepared_metadata / batch_frame_rollback | Remaining shared-metadata callers retain per-handle before-images / last-writer restore; allocation-path repair did not migrate them |

Specific preserved evidence: `/tmp/B3658-owner-combined.log`, `/home/nd/ai/ext4-current/vfs-freeze-final.log`, `vfs-final-remaining.log`, `dir-orphan-disksize-final.log`, both `merge-paired-*.log`, and the migration section in `scratch/C1583-ext4-compatibility.md`. Old disposable comparison disk copies were removed; the runner, inventory, logs and clean external reference remain. Reprovisioning a new selected run is separate from claiming the whole upstream population passes.
