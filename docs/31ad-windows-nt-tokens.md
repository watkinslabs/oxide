# Windows native NT tokens

Status: FROZEN  
Frozen: 2026-08-31

## Contract

- `NtOpenProcessToken` and `NtOpenThreadToken` expose current-task primary-token snapshots through process-local NT handles.
- The token snapshots the existing task effective UID/GID and supplementary groups; Linux credential ownership and capability checks remain in the Linux/security layers.
- Its user SID, groups and privileges are the shared NT identity of those credentials (`31ac§3`): uid 0 holds Administrators and LocalSystem, a member of the administrators group (`wheel`) holds Administrators, and both hold the security, take-ownership, backup and restore privileges; non-root accounts hold Users, Interactive, Authenticated Users, Everyone and their uid/gid SIDs; every token holds change-notify. A uid or gid SID is the local non-unique domain's relative id `S-1-5-21-0-0-0-<id>` (28 bytes), and token user and group SIDs are held and reported at their full length. `NtAccessCheck` runs the same NT access check the registry service runs, against the token's current groups and privileges.
- `NtAdjustGroupsToken` can replace the bounded group list or restore the default group, without mutating Linux credentials.
- `NtAdjustPrivilegesToken` supports bounded privilege-state updates, disable-all, prior-state output, and `STATUS_NOT_ALL_ASSIGNED` for unknown LUIDs.
- `NtAllocateLocallyUniqueId` returns process-independent monotonic 64-bit LUID values through a validated one-pointer ABI.
- `NtAdjustGroupsToken` rejects previous-state and return-length output buffers.
- `NtQueryInformationToken` supports the native basic UID/GID view and primary-token type view with exact output-length validation.
- Token handles require `TOKEN_QUERY` for queries and retain their own access mask and generation lifetime.

## Tests

- current process/thread targets and access masks are validated before a token handle is published;
- token objects retain immutable credential snapshots and reject stale or wrong-type handles;
- query output lengths, pointers, and supported information classes are validated;
- native NTDLL exports and append-only selectors are checked on both kernel architectures.
- group replacement preserves the UID/GID snapshot while changing NT membership state;
- a token's identity equals the shared identity of its credentials, and adjusted groups reach the access check;
- malformed group counts, SID pointers, and lengths are rejected before mutation.
