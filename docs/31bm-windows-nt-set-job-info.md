# Windows NT Set Job Object Information

Status: FROZEN

Date: 2026-12-01

## Contract

| Class | Length | Effect |
|---|---|---|
| `>= MaxJobObjectInfoClass` (53) | any | `STATUS_INVALID_PARAMETER` |
| BasicLimit (2) | exactly 64 | flags outside `0xff` refused; limits stored (`JOB_OBJECT_SET_ATTRIBUTES`) |
| ExtendedLimit (9) | exactly 144 | flags outside `0x7fff` refused; limits stored |
| AssociateCompletionPort (7) | exactly 16 | `{key, port}`; null port clears; a second port is `STATUS_INVALID_PARAMETER`; port needs `IO_COMPLETION_MODIFY_STATE`; a first port receives `JOB_OBJECT_MSG_NEW_PROCESS` for every running member, nested jobs first |
| BasicUIRestrictions (4) | any | success, no state |
| other | any | `STATUS_NOT_IMPLEMENTED` |

Order: class, length, record flags, job handle. Packets carry key = association key, value = pid, information = message.
