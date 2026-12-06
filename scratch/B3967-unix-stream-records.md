# B3967 AF_UNIX stream records

## Result

AF_UNIX streams now retain one record per non-empty write. Each record owns its transferred payload allocation, writer identity and SCM_RIGHTS state. The ordinary one-record receive inspects and dequeues that record directly, and retiring a plain record performs no empty-rights allocation.

## Correctness

- The queue no longer derives a boundary from the preceding record.
- Reads stop after a descriptor-bearing write and at writer-identity changes when credential passing is active.
- A missing credential and a present credential are distinct writers.
- Focused suites passed: stream 25/25, control boundaries 5/5, receive transactions 13/13, credentials 19/19.
- Positive control: removing the record-owned payload assignment fails `control_free_owned_payload_queues_one_plain_record`; restoration passes.
- Full AF_UNIX run passed 199 tests with one ignored benchmark; the five SCM collector failures are the pre-existing KI-1710 set reproduced on pristine main.
- x86_64 and AArch64 production target checks passed. AArch64 retained the existing unused `nt_debug_object::exception` warning.
- Final x86_64 and AArch64 smokes passed userspace liveness and serial RX on attempt 1.

## Performance

Pinned workload: 80 rows, zero errors, `STAT_COST_DONE`, KVM Haswell-v4, CPUs 2-5, unchanged base image and survey source.

| Shape | sendmsg/recvmsg median normalized to gettid |
|---|---:|
| Boundary-dropping prechange, median of five boots | 19.5035x |
| Correct separate record queue | 20.9912x |
| Record owns payload | 20.4233x |
| Record owns payload + allocation-free direct retirement | 19.5990x |

The final correct shape is 0.49% above the old unsafe normalized median, within host noise. Its absolute median was 1327.63 ns versus the pinned Linux 441.832 ns (3.00x), so the remaining gap is below the record model rather than a reason to omit boundaries.

Artifacts: `/home/nd/ai/perf/B3967-unix-records`, `/home/nd/ai/perf/B3967-inline-record`, `/home/nd/ai/perf/B3967-inline-record-v2`.
