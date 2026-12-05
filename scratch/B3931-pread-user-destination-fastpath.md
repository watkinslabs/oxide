# B3931 pread user-destination fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3931-pread-user-destination-fastpath | Trace buffered `pread64` ownership, fault, and partial-read semantics against the reference before changing the copy path. | The old resident path allocates `Vec(cnt)`, copies page cache to the vector, then copies the vector to userspace. The reference copies cache folios to the destination iterator and returns a successful prefix when a later destination byte faults; the focused test now pins that partial-read contract. |
| DONE | B3931-pread-user-destination-fastpath | Replace the count-sized bounce allocation and cache-to-bounce-to-user copies with a user-destination read sink. | `ReadDestination` lets ext4 copy locked cache bytes directly with no-fault usercopy; a fault releases the cache lock, prefaults the writable destination, and retries, avoiding same-page recursion. Generic and direct-I/O backends retain their bounce fallback. The seven focused tests and all 712 ext4 tests pass. Forcing the generic dispatcher makes the direct-path assertion fail 0 != 1; restored dispatch passes. Both target checks pass. |
| DONE | B3931-pread-user-destination-fastpath | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds on the same bounded image report `pread_4k` 331.3 ns versus 444.5 ns before (-25.5%, 2.49x Linux). Untouched medians moved from -0.9% to +3.5%; normalized to `gettid`, `pread_4k` improved 26.1%. |

Issue: KI-1659.

The complete final medians in nanoseconds (ratio to the matched Linux run) are:
`gettid` 59.2 (1.36x), `getpid` 58.4 (1.37x), `getuid` 86.2 (2.02x),
`clock_gettime_syscall` 155.7 (2.20x), `newfstatat_fd` 198.0 (1.70x),
`newfstatat_path` 485.7 (1.97x), `openat_close` 1210.6 (2.77x),
`dup_close` 212.3 (1.84x), `pread_4k` 331.3 (2.49x), `pwrite_4k` 838.3
(4.62x), `writev_null` 218.6 (2.78x), `mmap_munmap_4k` 2147.4 (2.43x),
`mprotect_pair` 474.8 (1.27x), `madvise_dontneed` 494.6 (4.20x),
`sendmsg_recvmsg_256` 1475.8 (3.34x), and `poll_empty` 110.9 (1.47x).

Pinned inputs: survey source SHA-256
`32cc629210a156d6f4096f92666459f4669f99769f5789e7a68d3e70779672cd`, bounded
base-image SHA-256 `cbee874e0930a307122238ae8d225ca52d829609b1f80a9917eab8a3866bd94d`,
and final measured kernel SHA-256
`04f3cbd3be72ba0b5e40c34236770977d9a5949f01d2afb38f2521dbed72ebd2`.
