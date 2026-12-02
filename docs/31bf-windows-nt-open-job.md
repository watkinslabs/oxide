# Windows NT Open Job Object

Status: FROZEN

Date: 2026-12-01

## Contract

| Item | Rule |
|---|---|
| Service | `NtOpenJobObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)`, selector 110 |
| Order | output handle zeroed; attributes required and admitted as `31ba§Contract`; named job looked up in the object namespace |
| Results | found → handle with the mapped access (`STATUS_ACCESS_DENIED` when it maps to nothing); absent name → `STATUS_OBJECT_NAME_NOT_FOUND`; no name → `STATUS_OBJECT_TYPE_MISMATCH` |

A Linux process group, file descriptor or pathname is never a job object.
