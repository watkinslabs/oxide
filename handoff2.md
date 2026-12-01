# Ext4 correctness work

C1599 reconciles and closes stale critical KI-0017 against verified main `47673f886`. Its 2026-08-31 journal/EIO premise predates the journalled-image, allocation-recovery, checkpoint, credit-admission, and namespace repairs. Current dual-architecture smoke passed x86 in 11s and ARM in 23s; a separate x86-only confirmation passed in 11s on a `has_journal` root. Forced-stop journal recovery left every checked root/home image structurally clean. Critical and missing behavior precedes performance.

Next command: commit and merge the KI-0017 ledger reconciliation, then reconcile overlapping stale KI-0023 before selecting the next missing ext4 implementation.
