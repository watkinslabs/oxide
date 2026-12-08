// Module manifest: native NT information-class services (query/set ×
// process/thread/system). One class table per service decides every class;
// one gated executor per service runs it.
//   status            — NTSTATUS values these services answer
//   contract          — shared length/null/handle check order (`decide`)
//   handle            — handle admission order and implied rights
//   records           — process and thread record layouts
//   system_records    — system record layouts and size rules
//   system_process    — process-list and process-id records
//   system_handles    — every process's handle list (classes 16, 64)
//   firmware_table    — firmware-table provider requests (class 76)
//   arch              — x86 brand string and feature word, or their refusal
//   process_query / process_set / thread_query / thread_set /
//   system_query / system_set — the class tables
//   exec_common       — caller admission, handle→task, record transfer
//   *_exec            — the per-service executors; dispatch routes to them
#[path = "nt_info/status.rs"] pub(crate) mod status;
#[path = "nt_info/contract.rs"] pub(crate) mod contract;
#[path = "nt_info/handle.rs"] pub(crate) mod handle;
#[path = "nt_info/records.rs"] pub(crate) mod records;
#[path = "nt_info/system_records.rs"] pub(crate) mod system_records;
#[path = "nt_info/system_process.rs"] pub(crate) mod system_process;
#[path = "nt_info/system_handles.rs"] pub(crate) mod system_handles;
#[path = "nt_info/firmware_table.rs"] pub(crate) mod firmware_table;
#[path = "nt_info/process_query.rs"] pub(crate) mod process_query;
#[path = "nt_info/process_set.rs"] pub(crate) mod process_set;
#[path = "nt_info/thread_query.rs"] pub(crate) mod thread_query;
#[path = "nt_info/thread_set.rs"] pub(crate) mod thread_set;
#[path = "nt_info/system_query.rs"] pub(crate) mod system_query;
#[path = "nt_info/system_set.rs"] pub(crate) mod system_set;
#[cfg(target_arch = "x86_64")] #[path = "nt_info/arch_x86.rs"] pub(crate) mod arch;
#[cfg(not(target_arch = "x86_64"))] #[path = "nt_info/arch_other.rs"] pub(crate) mod arch;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/exec_common.rs"] mod exec_common;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/process_query_exec.rs"] mod process_query_exec;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/process_image_exec.rs"] mod process_image_exec;
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))] pub(crate) use process_image_exec::image_information;
#[cfg(target_os = "oxide-kernel")] pub(crate) use process_image_exec::image_stack;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/process_set_exec.rs"] mod process_set_exec;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/thread_query_exec.rs"] mod thread_query_exec;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/thread_set_exec.rs"] mod thread_set_exec;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/system_query_exec.rs"] mod system_query_exec;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/system_list_exec.rs"] mod system_list_exec;
#[cfg(target_os = "oxide-kernel")] #[path = "nt_info/dispatch.rs"] mod dispatch;
#[cfg(target_os = "oxide-kernel")] pub(crate) use dispatch::dispatch;
#[cfg(test)] #[path = "nt_info/tests/mod.rs"] mod tests;
