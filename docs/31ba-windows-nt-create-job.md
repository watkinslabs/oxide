# Windows NT Create Job Object

Status: FROZEN

Date: 2026-12-01

## Contract

| Item | Rule |
|---|---|
| Service | `NtCreateJobObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)`, selector 104 |
| Order | output handle zeroed; attributes admitted (absent allowed; `Length` 48; WCHAR-aligned name buffer, even name length, root needs a name); name decides |
| Access | generic rights map through the job mapping (`JOB_OBJECT_ALL_ACCESS` = `0x1f003f`); no right is refused at create |
| Unnamed | fresh job, `STATUS_SUCCESS` |
| Named, free | published in the object namespace; `OBJ_PERMANENT` keeps the name past the last handle |
| Named, held | same type + `OBJ_OPENIF` → handle, `STATUS_OBJECT_NAME_EXISTS`; other type + `OBJ_OPENIF` → `STATUS_OBJECT_TYPE_MISMATCH`; without `OBJ_OPENIF` → `STATUS_OBJECT_NAME_COLLISION`; missing parent → `STATUS_OBJECT_NAME_NOT_FOUND` |
| Owner | job state in `sched::nt_object::job`; the shim is `syscalls::nt_job`, decisions in `syscalls::nt_job_abi` |
| Wait | a job object is waitable (single and multiple waits); it signals when a termination of the job completes |

Linux process groups, cgroups and scheduler groups are never substituted for jobs.
