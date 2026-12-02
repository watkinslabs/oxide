# Windows registry service

FROZEN 2026-09-06. Dep:`01`,`03`,`29a`,`31ab`,`31x`,`52`,`53`. Provides: one userspace registry owner for the initial Windows runtime.

## 1 Contract

- `userspace/probes/windows-registry` owns registry state; kernel NT objects carry handles and synchronization only. The NT ABI records for the handoff are specified in `31d`.
- Roots are HKLM, HKCU, and HKCR. HKCU state is selected by the launcher’s per-user database path.
- The owner exposes opaque 64-bit process-local key handles; predefined root handles cannot be closed and closed allocated handles become invalid.
- Key and value lookup is case-insensitive and retains first-created display spelling.
- Values retain Windows type tags and opaque byte payloads; UTF-16 conversion belongs to the Win32/advapi32 layer.
- Persistence uses a versioned bounded file format, synced temporary-file replacement, and a synced containing directory. A malformed file is rejected rather than treated as an empty registry.
- A runtime session opens one per-user database, marks mutations dirty, and flushes that same canonical owner explicitly; read-only sessions perform no write.
- The typed service interface routes root and relative open/create, set, query, enumerate-keys, enumerate-values, and close through that session; responses carry the same opaque 64-bit handle, bounded result vectors, or an explicit error.
- Native NT key objects retain the service handle in the scheduler object; the
  service `CLOSE` is sent only when the final duplicated NT handle is removed,
  matching Wine's reference-counted server object lifetime.
- The supported `NtNotifyChangeKey` value-mutation watch is owned by the key
  object, issuing TID, and IOSB; matching cancellation and final-object close
  complete the event and IOSB before removing the watch.
- Hive transactions use a bounded, versioned export/import envelope owned by
  the same service. Export records are subtree-scoped; import validates and
  stages the decoded snapshot before committing it to the target key.
- `NtFlushKey` validates its full 64-bit syscall argument before converting it
  to the native table handle; null, closed, wrong-kind, and unrepresentable
  values return `STATUS_INVALID_HANDLE` and never reach the registry owner.
- The userspace `Advapi` adapter exposes the initial `RegOpenKeyExW`, `RegCreateKeyExW`, `RegQueryValueExW`, `RegGetValueW`, `RegSetValueExW`, `RegDeleteValueW`, `RegEnumKeyExW`, `RegEnumValueW`, and `RegCloseKey` behavior over the client; it preserves query-size probes, short-buffer `ERROR_MORE_DATA`, default values, no-more-item results, type restrictions, string termination, and reserved-argument validation. `RegQueryInfoKeyW` maps the same canonical key metadata to Windows character and byte units.
- `registryd` exposes that interface over a bounded length-prefixed Unix stream. Each successful mutation is atomically committed before its response is sent, and the same store is flushed again at client-session end; framing errors never become registry success.
- The native Notepad smoke starts one `registryd` instance for the runtime
  session and exposes its endpoint as `OXIDE_REGISTRY_SOCKET`; the database path
  is `OXIDE_REGISTRY_DATABASE` and remains owned by the service.
- The registry has one source of truth; no kernel shadow database or alternate string-key side channel is permitted.
- Explicit configured database/socket paths take precedence. Default mutable paths are per-user: state-home/oxide/registry.db and runtime-dir/oxide/registry.sock. The state home uses absolute XDG_STATE_HOME or HOME/.local/state; a relative XDG value is ignored. The configuration directory is the machine's (`31x§2`), never per-user. Runtime directory requires absolute XDG_RUNTIME_DIR, user ownership and private permissions, with no global /run or /var/lib fallback. Path selection is configuration, not an authority grant.
- Runtime initialization validates ownership/type/permissions before use, creates private user directories, preserves existing databases and rejects malformed state. An absent machine database is created holding only the predefined roots and is filled by machine setup (`31x§2`); an absent per-account database is created from the Default user hive (§3). The service seeds no value of its own. Initialization must not overwrite a concurrent owner's database.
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
- normal `windows-compat-test` execution.

## 3 Machine hive

- One machine hive (HKLM, HKCR = `HKLM\Software\Classes`) shared by every
  account, owned by the system registry service (root) at
  `/var/lib/oxide/windows/machine.db`, endpoint
  `/run/oxide/windows/registry.sock`. Per-account databases hold HKCU only.
- Caller identity is the connecting peer's credentials, as a key's security
  descriptor grants administrators write and users read. Root mutates; other
  callers open, query, enumerate and watch. A non-root create of a missing
  key, set, delete, rename or hive load fails `ACCESS_DENIED`; a create of an
  existing key requesting read rights opens it.
- The per-account service is the account's single endpoint (`31d`): it
  serves HKCU and routes HKLM/HKCR roots, their handles and watches to the
  system service over a connection opened with the account's credentials.
  Routed handles carry a hive tag; no machine key is cached or copied.
- Machine setup (`31x§2`) is the only writer of first-run machine values; the
  system service seeds nothing.
- The Default user hive (`/var/lib/oxide/windows/default-user.hive`) is the
  setup account's HKCU exported by machine setup after a completed install,
  less `Volatile Environment` (rewritten per logon) and `Software\Microsoft\
  Windows\CurrentVersion\Explorer\Shell Folders` (expanded paths naming the
  setup account's profile; shell folder resolution rebuilds it from `User
  Shell Folders`); an absent per-account database is created from it.
- The system endpoint is socket-activated: the service manager owns
  `/run/oxide/windows/registry.sock` (mode 0666) and passes the listener;
  `registryd --machine` binds it itself only when none is passed.
- Hosted tests: routing by root/handle/watch, tag round-trip, root versus
  account mutation outcome, create-existing as open, no machine value in a
  per-account database, first-run copy of the Default hive, Default hive
  exclusions, activation variables.
