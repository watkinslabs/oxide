# Windows runtime module catalog

FROZEN 2026-08-31. Dep:`01`,`02`,`31a`,`31h`,`52`,`53`. Provides: explicit owned DLL catalog and catalog-backed PE process construction.

## 1 Contract

- The native NT loader owns DLL search policy: it builds the ordered Windows search path from process state and probes each candidate through the canonical VFS.
- A runtime may seed the same catalog with validated PE blobs during process handoff; filesystem probing adds missing modules to that catalog.
- Catalog insertion validates PE32+ format, rejects empty and duplicate names, and preserves insertion order.
- Dependency discovery is case-insensitive and first-seen; cycles are accepted and each module is loaded once.
- Native NTDLL bootstrap modules may be marked built-in and resolved by the fallback resolver without a duplicate blob.
- Catalog-backed process construction maps the discovered graph transactionally, builds loader metadata for every mapped module, and rolls back all mapped images on environment or entry failure.
- Contract names resolve through the process API-set namespace (§4) before catalog lookup, in the launcher, discovery, binding, initializer ordering and `LdrLoadDll`.
- Linux ELF loading and its search policy remain separate from the NT loader.

## 2 Tests

- invalid and duplicate catalog entries fail before ownership changes;
- recursive catalog discovery preserves owned dependency blobs;
- built-in NTDLL exclusion works with native stub fallback;
- a catalog-backed PE process maps its root image, ordinary Wine DLLs, and the native NTDLL ABI page together;
- native NTDLL exports take precedence for implemented services; the launcher never supplies a second `ntdll.dll` image that could shadow that page;
- the installed Wine Notepad import/DLL contract remains covered by the normal debug suite.
- contract resolution per §4 against an encoded namespace and the staged schema module (skipped, loudly, when unstaged).
- filesystem probing preserves candidate order, maps only an absolute `Z:` path into the VFS, rejects malformed PE bytes, and retains the resolved path for loader metadata;
- an alternate Unix `.so` lookup cannot satisfy an NT DLL request.

## 3 Runtime-module substitution

An image section (`NtCreateSection` with `SEC_IMAGE`, and the kernel's filesystem probe) lays out the file it was given or the runtime module of the same name; the decision is made once, when the section's bytes are chosen.

| File's DOS-stub mark (32 bytes after the DOS header, NUL included) | Location | Laid out |
|---|---|---|
| `Wine placeholder DLL` | any | runtime module; none found fails `STATUS_DLL_NOT_FOUND` (`STATUS_NOT_SUPPORTED` when a marked candidate is no loadable image) |
| `Wine builtin DLL` | any | runtime module, else the file |
| none | directly in `C:\windows\system32` | runtime module unless it carries `PREFER_NATIVE` (DllCharacteristics `0x0010`), else the file |
| none | elsewhere | the file |

- Lookup name: for a marked file its export directory's module name, else the file's base name; ASCII-lowercased; a non-ASCII name finds nothing.
- Runtime directory: parent of the exec handoff's runtime Unix module directory when that ends in `/x86_64-unix`, else that directory. Candidates in order: `<dir>/x86_64-windows/<name>`, `<dir>/<name>`. Only a candidate carrying the `Wine builtin DLL` mark is a runtime module. A process without a handoff directory finds none.
- The file that is itself the first candidate is laid out without a second read.
- The section and every view describe the laid-out module (`SectionImageInformation` included); the placeholder's own headers are never parsed.
- Not yet derived: per-module load-order overrides and the version-resource order for unmarked files outside the system directory (KI-1232); substitution at section creation rather than view mapping is KI-1233.
- Hosted tests: mark detection (terminator, magic, window length); lookup name; directory derivation and candidates; each table row; unmarked candidate skipped; `PREFER_NATIVE`; no reread of the runtime file.

## 4 API-set namespace

One owner: `pe::apiset` over the `.apiset` section (schema version 6) of the catalog's `apisetschema.dll`, read by file offset (`VirtualSize` bytes). No other contract table exists.

| Consumer | Host argument |
|---|---|
| launcher closure, owned discovery, graph binding, initializer order | importer base name |
| forwarder target | importer whose import is being bound |
| `LdrLoadDll` bare name, presence query | none (default value) |

- Import name: trailing spaces dropped; `.dll` appended when no `.`; non-contract or not-found names load as written.
- Hash: `h = h * HashFactor + lower(c)` over units before the last `-` preceding any `.`; binary search on sorted hash entries; match also requires `HashedLength` and case-insensitive prefix equality, so the final version component does not select.
- Value: entry with `ValueCount == 0`, or selected value with `ValueOffset == 0`, is hostless: `STATUS_DLL_NOT_FOUND`, reported as the contract name missing. Value 0 is the default; values 1.. are selected when their name equals the host exactly (case-insensitive).
- Catalog admits `apisetschema.dll` only with a valid namespace; a catalog without one gives the process no namespace and resolves no contract.
- Process map: the namespace bytes mapped verbatim, read-only, page-rounded, at their own address; `PEB.ApiSetMap` (`+0x68`) names it, zero when absent.
