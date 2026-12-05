# Windows NT Winelib module load

FROZEN 2026-09-03. Dep:`31e`,`31h`,`52`,`53`. Provides: the Unix-call answer to
`unix_load_so_dll`, which names a Winelib module (an ELF library carrying a PE
builtin).

## 1

The request carries an embedded `UNICODE_STRING` at offset zero and an output
module pointer at offset `16`; malformed lengths or pointers are
`STATUS_INVALID_PARAMETER`. The NT personality maps PE modules only (`31e§1`)
and the runtime module's own loader maps every PE DLL; the kernel keeps no
second loader. A name that resolves to no file is `STATUS_DLL_NOT_FOUND`; an
existing file is never a loadable Winelib module and is
`STATUS_INVALID_IMAGE_FORMAT`, which the runtime loader reports as
`STATUS_INVALID_IMAGE_NOT_MZ`.

## 2

Hosted: request envelope and name admission; the status for a missing and an
existing file (`nt_wine_unix` tests).
