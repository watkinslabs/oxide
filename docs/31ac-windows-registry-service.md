# Windows registry service

FROZEN 2026-09-06. Dep:`01`,`03`,`29a`,`31ab`,`31ad`,`31x`,`52`,`53`. Provides: one userspace registry owner for the initial Windows runtime.

## 1 Contract

- `userspace/probes/windows-registry` owns registry state; kernel NT objects carry handles and synchronization only. The NT ABI records for the handoff are specified in `31d`.
- Roots are HKLM, HKCU, and HKCR. HKCU state is the account service's database; the kernel connects a start to the token user's endpoint (`31e§4`).
- The owner exposes opaque 64-bit process-local key handles; predefined root handles cannot be closed and closed allocated handles become invalid.
- Key, value and class names are any UTF-16 unit sequence, unpaired surrogates included; the service, both wire codecs and the database carry them as WTF-8 (`syscall::registry_name`). Lookup is case-insensitive unit by unit through the NLS casing table's lower-case map and retains first-created display spelling; enumeration sorts by the folded UTF-16 units.
- Values retain Windows type tags and opaque byte payloads; UTF-16 conversion belongs to the Win32/advapi32 layer.
- Persistence uses a versioned bounded file format, synced temporary-file replacement, and a synced containing directory. Format 6 stores each key's self-relative security descriptor, class, write time and flags (link), every name WTF-8 and every Unix-id SID in the domain-relative form (`31ad`); formats 1-5 (format 4: UTF-8 names; format 5: `S-1-5-21-<id>` SIDs, whose upgrade rewrites them in descriptors, key path elements and link targets) are upgraded at open and rewritten before the store serves; a format-1 file is upgraded at open (descriptors assigned by inheritance below the hive roots) and rewritten before the store serves. A malformed file is rejected rather than treated as an empty registry.
- A runtime session opens one per-user database, marks mutations dirty, and flushes that same canonical owner explicitly; read-only sessions perform no write.
- The typed service interface routes root and relative open/create, set, query, enumerate-keys, enumerate-values, descriptor query/set, and close through that session; opens and creates carry the desired access (a create also the creator's descriptor), and their responses carry the opaque 64-bit handle and the rights granted; other responses carry bounded result vectors or an explicit error.
- Native NT key objects retain the service handle in the scheduler object; the
  service `CLOSE` is sent only when the final duplicated NT handle is removed,
  matching Wine's reference-counted server object lifetime.
- The supported `NtNotifyChangeKey` value-mutation watch is owned by the key
  object, issuing TID, and IOSB; matching cancellation and final-object close
  complete the event and IOSB before removing the watch.
  An asynchronous request completes the caller's event; a synchronous one
  waits on a private event and returns the IOSB status, the caller's event
  unused. A subscription fires once, on any matching change by any writer,
  NT or not: the service pushes its id on the connection's notification
  stream, a second connection paired by a `NOTIFY_TOKEN` token through
  `NOTIFY_ATTACH` and attached before the first subscription; the kernel
  drains it from a work item the stream's readiness wake schedules. An
  account service relays its machine subscriptions from the system
  service's stream, tagged.
- Hive transactions use a bounded, versioned export/import envelope owned by
  the same service. Export records are subtree-scoped; import validates and
  stages the decoded snapshot before committing it to the target key.
- `NtFlushKey` validates its full 64-bit syscall argument before converting it
  to the native table handle; null, closed, wrong-kind, and unrepresentable
  values return `STATUS_INVALID_HANDLE` and never reach the registry owner.
- The userspace `Advapi` adapter exposes the initial `RegOpenKeyExW`, `RegCreateKeyExW`, `RegQueryValueExW`, `RegGetValueW`, `RegSetValueExW`, `RegDeleteValueW`, `RegEnumKeyExW`, `RegEnumValueW`, and `RegCloseKey` behavior over the client; it preserves query-size probes, short-buffer `ERROR_MORE_DATA`, default values, no-more-item results, type restrictions, string termination, and reserved-argument validation. `RegQueryInfoKeyW` maps the same canonical key metadata to Windows character and byte units.
- `registryd` exposes that interface over a bounded length-prefixed Unix stream. Mutations commit atomically (whole database) on a client's flush, at its session end, every lazy interval, and on the service manager's stop (`SIGTERM`), after which the service exits; framing errors never become registry success.
- Kernel exchange (`nt_registry_exchange`): one request/reply per endpoint gate. A signal interrupting the send or reply wait fails only that call; its unsent request tail and owed reply stay on the endpoint and the next exchange sends and drains them before its own request. Only a stream error (EOF, bad length, socket failure) tears the endpoint.
- The native Notepad smoke starts one `registryd` instance for the runtime
  session and exposes its endpoint as `OXIDE_REGISTRY_SOCKET`; the database path
  is `OXIDE_REGISTRY_DATABASE` and remains owned by the service.
- The registry has one source of truth; no kernel shadow database or alternate string-key side channel is permitted.
- Explicit configured database/socket paths take precedence. Default mutable paths are per-user: state-home/oxide/registry.db and runtime-dir/oxide/registry.sock. The state home uses absolute XDG_STATE_HOME or HOME/.local/state; a relative XDG value is ignored. The configuration directory is the machine's (`31x§2`), never per-user. Runtime directory requires absolute XDG_RUNTIME_DIR, user ownership and private permissions, with no global /run or /var/lib fallback. Path selection is configuration, not an authority grant.
- Runtime initialization validates ownership/type/permissions before use, creates private user directories, preserves existing databases and rejects malformed state. An absent machine database is created holding the predefined roots and `System\CurrentControlSet` as a link to `\Registry\Machine\System\ControlSet001`, as the object server makes a new machine hive, and is filled by machine setup (`31x§2`); an absent per-account database is created from the Default user hive (§3). The service seeds no value of its own. Initialization must not overwrite a concurrent owner's database.
- One canonical daemon serves a selected database/socket pair across application lifetimes. Launchers never unlink its live socket or terminate it because one application exits. Only an exclusive database-lock owner may reclaim its stale socket. Socket existence alone is not readiness; clients verify the live service. Concurrent clients must not monopolize acceptance while idle.
- Native registry admission consumes the selected endpoint through canonical caller filesystem/network namespace and socket security checks (`24§9`). No root-credential lookup, guessed endpoint or initial-namespace fallback authorizes a user launch.
- Listener admits at most128 live client workers by default. Every worker shares the same RegistryStore through a sleeping userspace mutex; request read/decode and response encode/write occur outside that mutex, execute/durable flush inside. Idle or partial-frame clients cannot monopolize the database owner or listener. Excess clients close without a success response; worker spawn failure releases the stream and admission permit. Only EOF before a new header is a clean disconnect; truncated headers/payloads fail framing.

## 2 Tests

- root creation, nested keys, case-insensitive lookup, and display spelling;
- typed value byte preservation;
- stable key and value enumeration through the framed service;
- Win32 adapter nested-key and query-buffer behavior;
- Win32 `RegGetValueW` subkey lookup, type filtering, string termination, and zero-on-failure behavior;
- Win32 adapter key metadata counts, length units, and argument validation;
- persistence round-trip;
- a first-run database holds only empty predefined roots;
- malformed-file rejection;
- access check per handle grant, create below an inheritable grant, descriptor query/set, descriptor persistence and format-1 upgrade, Default hive copy re-secured;
- normal `windows-compat-test` execution.

## 3 Machine hive

- One machine hive (HKLM, HKCR = `HKLM\Software\Classes`, and the user hive
  list HKU = `\Registry\User` holding `.Default`, kept present at every
  open) shared by every account, owned by the system registry service (root) at
  `/var/lib/oxide/windows/machine.db`, endpoint
  `/run/oxide/windows/registry.sock`. Per-account databases hold HKCU only.
- Every key carries a self-relative security descriptor (owner, group,
  DACL, SACL). Caller identity is the token the shared NT identity derives
  from the connecting peer's effective uid, gid and supplementary groups, the
  same derivation as the kernel's NT token (`31ad`): uid 0 holds
  Administrators and LocalSystem; a member of the administrators group
  (`wheel`, gid 10) holds Administrators; both hold the security,
  take-ownership, backup and restore privileges enabled (no elevation
  filtering, deliberate deviation KI-1517); every other account is a
  standard user. Non-root accounts hold Users, Interactive, Authenticated
  Users, Everyone and their uid/gid SIDs.
- The kernel encloses every NT caller's request with the calling thread's
  effective token (impersonation token, else process token; `AS_SUBJECT`).
  The service runs it with that token when the connection's own identity
  may assert it: one holding the TCB privilege any token, otherwise a token
  of the same user whose groups and privileges are among its own (the
  `SCM_CREDENTIALS` rule); else `ERROR_ACCESS_DENIED`. The account service
  forwards the enclosure to the system service, which checks it against its
  own connection. Requests without an enclosure run as the connection.
- An open runs the NT access check of the desired access (key generic
  mapping; `MAXIMUM_ALLOWED` grants every allowed right) against the key's
  descriptor and records the granted rights on the handle. A predefined root
  handle is checked against the root key's descriptor at each use.

| Operation through a handle | Needs |
|---|---|
| set value, delete value | `KEY_SET_VALUE` |
| query value, enumerate values | `KEY_QUERY_VALUE` |
| enumerate subkeys | `KEY_ENUMERATE_SUB_KEYS` |
| watch | `KEY_NOTIFY` |
| delete key | `DELETE` |
| rename | `KEY_WRITE` |
| query owner/group/DACL; SACL | `READ_CONTROL`; `ACCESS_SYSTEM_SECURITY` |
| set owner/group; DACL; SACL | `WRITE_OWNER`; `WRITE_DAC`; `ACCESS_SYSTEM_SECURITY` |
| hive save; hive load | backup privilege; restore privilege |
| query key information, flush, close | none |

- A name is looked up element by element. A create makes only the last
  element: a missing intermediate refuses it (`STATUS_OBJECT_NAME_NOT_FOUND`);
  Win32 callers (`Advapi`, `Client::create_path`) create element by element
  as kernelbase does. A create of a missing key needs `KEY_CREATE_SUB_KEY` on
  its parent; the new key is the creator's.
- Symbolic-link keys: `REG_OPTION_CREATE_LINK` creates one (persisted flag;
  a link create of an existing name is `STATUS_OBJECT_NAME_COLLISION`); it
  holds only `SymbolicLinkValue` of type `REG_LINK` (anything else is
  `STATUS_ACCESS_DENIED`). A lookup crossing a link, or ending at one without
  `REG_OPTION_OPEN_LINK`/`OBJ_OPENLINK`, answers `RESPONSE_REPARSE` (the
  link's absolute target, the elements after it); the caller classifies
  target then rest as an absolute key path and repeats the request, at most
  32 times, then `STATUS_INVALID_PARAMETER`. A link with no absolute target
  names nothing. A link that is the last element of a create reparses, so
  the target's last element may be created. Enumeration reports a link
  subkey's own facts. Each new key's
  descriptor follows the NT inheritance rules: owner and group from the
  creator's descriptor, else the token; a DACL the creator names (not
  defaulted) as given; else the parent's inheritable ACEs (generic rights
  mapped, CREATOR OWNER/GROUP replaced, `INHERITED_ACE` set); else the
  token's default DACL. The creator is granted its desired access. A create
  of an existing key is an open. A set of owner requires an owner the caller
  may assign.
- Machine hive root: owner Administrators; protected, inherited DACL granting
  Administrators and LocalSystem full control, CREATOR OWNER full control on
  subkeys, Users `KEY_READ`. Account hive root: owner the account; protected,
  inherited DACL granting the account, LocalSystem and Administrators full
  control and restricted code `KEY_READ`.
- Machine setup secures the audio endpoint store
  `HKLM\Software\Microsoft\Windows\CurrentVersion\MMDevices\Audio`:
  Users hold `KEY_READ | KEY_WRITE` inherited below it, so each session's
  audio stack writes its own endpoints (deliberate deviation, KI-1514).
- The per-account service is the account's single endpoint (`31d`): it
  serves HKCU and routes HKLM/HKCR roots, their handles and watches to the
  system service over a connection opened with the account's credentials.
  Routed handles carry a hive tag; no machine key is cached or copied.
- `\Registry\User\<SID>` selects the caller's own hive when `<SID>` is its
  account SID, `\Registry\User\.Default` the default user hive in HKU, and
  any other selector nothing (`STATUS_OBJECT_NAME_NOT_FOUND`), as the object
  server serves only its own user. `windows-profile` registers each account
  as `HKU\<SID>`, a link to `\Registry\User\<SID>`, so HKU enumerates
  `.Default` and the registered accounts and a lookup through the
  registration reaches the caller's own hive.
- Machine setup (`31x§2`) is the only writer of first-run machine values; the
  system service seeds only the control-set link.
- The Default user hive (`/var/lib/oxide/windows/default-user.hive`) is the
  setup account's HKCU exported by machine setup after a completed install,
  less `Volatile Environment` (rewritten per logon) and `Software\Microsoft\
  Windows\CurrentVersion\Explorer\Shell Folders` (expanded paths naming the
  setup account's profile; each logon rebuilds it from `User Shell
  Folders`), with every other `REG_SZ`/`REG_EXPAND_SZ` value whose
  text is the setup account's profile directory or lies below it rewritten
  as `REG_EXPAND_SZ` `%USERPROFILE%<rest>` (the setup shell's expanded
  `Environment` `TEMP`/`TMP`); an absent per-account database is created from it and
  re-secured for its account: the root takes the account root descriptor
  and every key below it the descriptor inheritance assigns.
- Logon: the account service's hive load is the account's logon. Before
  serving any caller it replaces HKCU `Volatile Environment` with a volatile
  key holding `APPDATA`, `CLIENTNAME`, `USERPROFILE`, `HOMEPATH`, `HOMEDRIVE`,
  `USERNAME`, `HOMESHARE`, `LOCALAPPDATA`, `USERDOMAIN`, `LOGONSERVER` and
  `SESSIONNAME`, from the account's profile record, its `User Shell Folders`
  (`%USERPROFILE%` expanded; absent folders `AppData\Roaming` and
  `AppData\Local` below the profile) and `ActiveComputerName`. It is the
  key's only writer; every process environment reads it (`31e§5`). The same
  logon writes HKCU `Shell Folders` (`REG_SZ`) for every `User Shell
  Folders` value: `REG_SZ` text and `REG_EXPAND_SZ` text not starting with
  `%` verbatim, `%USERPROFILE%`-prefixed text expanded; other variables are
  left to shell folder resolution, which rewrites a value whenever it
  resolves that folder. A new account's cache is complete before its first
  program runs.
- The system endpoint is socket-activated: the service manager owns
  `/run/oxide/windows/registry.sock` (mode 0666) and passes the listener;
  `registryd --machine` binds it itself only when none is passed.
- Hosted tests: routing by root/handle/watch, tag round-trip, Users read and
  administrator write of the machine hive, create-existing as open, handle
  grant per operation, inherited descriptors, descriptor query/set, privilege
  for hive load, no machine value in a per-account database, first-run copy
  of the Default hive and its re-securing, Default hive exclusions, logon
  shell folder cache of a new account, audio
  endpoint store descriptor, activation variables.
