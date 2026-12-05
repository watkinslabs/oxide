# B3939 — shared fd-table lookup cost

Issue: KI-1682

Goal: remove the fd-table writer spinlock from the common descriptor lookup used by roughly 140 syscall call sites, while preserving replacement/close lifetime safety.

- [x] Audit high-fan-out syscall dependencies and Big-O shapes.
- [x] Identify fd lookup as the broadest unjustified serialized read path.
- [x] Replace locked slot cloning with RCU-protected atomic publication.
- [x] Keep metadata mutation and descriptor allocation under the existing writer lock.
- [x] Add a retirement/grace-period lifetime test and prove its positive control fails with immediate retirement.
- [x] Pass focused fd-table tests.
- [x] Pass x86_64 and aarch64 release checks.
- [x] Pass fd-table integration tests after invalid-fd boundary correction.
- [x] Confirm the known `file_f_mode_derivation` full-suite failure is unchanged from main (KI-1255/KI-1658).
- [ ] Measure all 16 syscall survey rows against B3938; reject the change if broad wins do not justify the fixed slot-array memory cost.
- [ ] Record results, close KI-1682 only if validated, and merge from fresh main.
