# Windows NT API-set query boundary

FROZEN 2026-09-01. Dep: 01,02,31fg,31p,52,53. Exposes validated
`ApiSetQueryApiSetPresenceEx` handling.

The native boundary copies the counted UTF-16 name and answers from the
process namespace owner (`pe::apiset`, `31p`§4).

| Input | Status | `in_schema` | `present` |
|---|---|---|---|
| name contains `.` | `STATUS_INVALID_PARAMETER` | — | — |
| ≤4 units, or prefix not `api-`/`ext-` (case-insensitive) | `STATUS_INVALID_PARAMETER` | — | — |
| process has no namespace, or hash prefix not found | success | 0 | 0 |
| hash prefix found, stored name differs in length or text | success | 0 | 0 |
| stored name matches exactly | success | 1 | default value has a host |
