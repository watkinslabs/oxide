# Shared metadata publication

| Status | Branch | Requirement | Evidence / next change |
|---|---|---|---|
| REPRODUCED | B3669-shared-metadata-rollback | Completed nested writeback survives enclosing handle error KI-1004 | Named image test fails: mapped sectors become0 after completed 1KiB writeback; delayed claim already retired |
| REPRODUCED | B3669-shared-metadata-rollback | Completed neighbor survives shared inode-table mutation KI-1007 | Named image test fails: neighbor uid122 becomes0 after outer context writes again and errors |
| PENDING | B3669-shared-metadata-rollback | Remove per-handle whole-block undo; handle admission retains depth only, running transaction owns published metadata | Audit operation-specific prepare/publish/unwind before removing frames; do not simply disable rollback and leave partial operations visible |
| PENDING | B3669-shared-metadata-rollback | Verify caller-owned compensation and final media | Allocation publishes bitmap/GDT/SB atomically; inode extents stage path+inode. Remaining metadata_write callers include orphan, inode allocation, directory, rename, truncate and quota. Map publication/error ordering and add named fault controls |

Reference inspected: local7.2-rc4. Nested handles share a handle; stop retires its reference and reports errors, without whole-buffer operation undo. Running transaction owns dirty metadata. Operation preparation and explicit cleanup remain separate from journal stop.

Current fault mechanism: publish_prepared_metadata captures first shadow image in each context frame, marks buffer transaction_owner with last writer. batch_frame_commit merges nested before-images upward. batch_frame_rollback restores entire blocks if that context wrote last. This loses completed child work even without contention, and a later outer write makes it restore over another completed inode in the same block. Last-writer filtering does not establish operation ownership.

Two new independent image regressions in handle_publication_image.rs fail on unchanged production source. Exact log /home/nd/ai/ext4-current/B3669-publication-before.log. No production repair yet, no full suite, no guest rerun. Preserve this red baseline; next source change must fix ownership and audit affected unwind paths, not add another undo registry.
