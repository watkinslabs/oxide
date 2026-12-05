# Windows NT I/O completion callback

FROZEN 2026-12-05. Dep:`01`,`02`,`06`,`13`,`31d`,`31f`,`31g`,`31h`,`31aa`,`31cn`,`52`,`53`.

`RtlSetIoCompletionCallback` is a user-mode routine of the shipped runtime
module: its threadpool binds the file through `FileCompletionInformation`
(`31aa`) to a port it drains itself, and runs the callback from that port's
packets. The kernel serves no `RtlSetIoCompletionCallback` service and keeps
no per-process hidden completion port; file-to-port association has one owner,
the `FileCompletionInformation` path.

Tests: `exec` `nt_service_names::tests::library_routines_and_unknown_names_select_nothing`.
