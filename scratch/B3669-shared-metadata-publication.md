# Shared metadata publication

| Status | Branch | Requirement | Evidence / remaining work |
|---|---|---|---|
| FOCUSED-PASS | B3669-shared-metadata-rollback | Completed nested writeback survives enclosing handle error KI-1004 | Original control failed0vs1024bytes; corrected batch/immediate contract passes, commits retained work, independent e2fsck0 and reopen payload check |
| FOCUSED-PASS | B3669-shared-metadata-rollback | Completed neighbor survives shared inode-table mutation KI-1007 | Original neighbor uid122 became0; current shared transaction retains completed neighbor |
| IMPLEMENTED | B3669-shared-metadata-rollback | One running transaction owns dirty metadata | Removed handle before-image maps and last-writer identity; nested handle depth only. Immediate boundary commits published work even when enclosing operation returns an error |
| FOCUSED-PASS | B3669-shared-metadata-rollback | Orphan enrollment/removal/final deletion prepare all linked state before publication | Seven named controls pass including late final head/middle failure and directory accounting; recovery splice/deletionstamp/inodebitmap/GDT/SB compose in one publication |
| FOCUSED-PASS | B3669-shared-metadata-rollback | Extent and legacy-indirect truncate prepare mapping and block returns together | Second-block-return failure leaves old mapping/counts/payload in batch+immediate modes; exact old quota truncate control now passes |
| FOCUSED-PASS | B3669-shared-metadata-rollback | New inode owns pre-publication cleanup | Initial inode failure across five create families, initialized mkdir allocation failure and slow symlink data failure pass; typed directory allocation/free owns used_dirs |
| FOCUSED-PASS | B3669-shared-metadata-rollback | Prepared namespace edits and mkdir parent linkage | Four namespace controls, four canonical mkdir controls and eight rename-overwrite controls pass; same-leaf edits compose. Stale cache observer fixture now uses Arc observer rather than counted hold |
| FOCUSED-PASS | B3669-shared-metadata-rollback | Physical-stage quota retirement across failed final deletion | Rootfs final deletion inode-only; truncate/external detach release actual completed block quota. Three named controls pass with injection before actual final put, bitmap/orphan checks and retry only while still allocated |
| OPEN | B3669-shared-metadata-rollback | Complete remaining caller migration before merge/guest qualification | Whiteout preparation, absent-dest rename/source removal, victim inode/orphan metadata, htree structural error publication, legacy punch/shift/xattr/EA paths and canonical postdirty error policy remain. See namespace map and KI-1081/1082/1083 |

Reference inspected: local7.2-rc4. Handle stop is not operation undo. Mutator preparation/explicit resource cleanup and filesystem error handling are separate from journal stop. No second undo store, namespace lock or quota-usage mirror added.

Logs /home/nd/ai/ext4-current/B3669-*. No full suite, release builds or guest runs for this candidate. Main remains B3668-qualified d1f78788c; B3669 is NOT ready for merge. Fresh-media error persistence in the owning-path control does not establish power-cut/reuse/discard safety (KI-1081) or retained desktop disk consistency.
