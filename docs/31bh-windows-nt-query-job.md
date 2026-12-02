# Windows NT Query Job Object

Status: FROZEN

Date: 2026-12-01

## Contract

| Class | Minimum length | Record |
|---|---|---|
| `>= MaxJobObjectInfoClass` (53) | — | `STATUS_INVALID_PARAMETER` |
| BasicAccounting (1) | 48 | zero times; `TotalProcesses`, `ActiveProcesses`; return length 48 written even on a handle failure |
| BasicProcessIdList (3) | 16 | assigned count, listed count, pointer-sized pids (nested jobs first); `STATUS_MORE_ENTRIES` when slots < active |
| BasicLimit (2) / ExtendedLimit (9) | 64 / 144 | the stored limits |
| other | — | `STATUS_NOT_IMPLEMENTED` |

A zero handle names the caller's own job. Limit queries validate the handle and return the stored limits rather than zeros (KI ledger row records this deliberate difference from Wine).
