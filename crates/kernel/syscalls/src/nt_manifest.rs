// Module manifest: NT personality adapters and shared hosted ABI contracts.
mod nt_info;
mod nt_process_parameters;
mod nt_process_policy;
mod nt_thread_lifecycle;
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_rtl/native_thread/mod.rs"]
pub(crate) mod nt_native_thread;
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_rtl/native_gdi/mod.rs"]
pub(crate) mod nt_native_gdi;
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_rtl/native_loader/mod.rs"]
pub(crate) mod nt_native_loader;
mod nt_directory_abi;
pub(crate) mod nt_callback_fp_layout;
pub(crate) mod nt_callback_frame;
#[path = "nt_wine_window/dc_raw.rs"]
mod nt_dc_raw;
#[path = "nt_wine_window/pen_raw.rs"]
mod nt_pen_raw;
#[path = "nt_wine_window/dc_state_raw.rs"]
mod nt_dc_state_raw;
#[path = "nt_wine_window/xform_raw.rs"]
mod nt_xform_raw;
#[path = "nt_wine_window/draw_raw.rs"]
mod nt_draw_raw;
#[path = "nt_wine_window/print_raw.rs"]
mod nt_print_raw;
pub(crate) mod nt_file_policy;
pub(crate) mod nt_file_info;
pub(crate) mod nt_token_pseudo;
pub(crate) mod nt_file_status;
pub(crate) mod nt_file_args;
pub(crate) mod nt_file_sig;
pub(crate) mod nt_dir_query;
pub(crate) mod nt_file_trace;
pub(crate) mod wintrace;
pub(crate) mod nt_object_name;
mod nt_file_async_policy;
// Regular-file read/write start offset and reporting rules.
#[cfg(target_os = "oxide-kernel")]
mod nt_file_rw;
mod nt_file_rw_policy;
mod nt_file_scatter_policy;
mod nt_file_gather_policy;
mod nt_file_volume_abi;
// Completion-port binding and notification modes of a file or pipe end:
// the ungated status ladder and the gated set-information arm.
pub(crate) mod nt_file_completion_policy;
// NtQueryIoCompletion class and length admission.
mod nt_completion_query;
#[cfg(target_os = "oxide-kernel")]
mod nt_file_completion;
pub(crate) mod nt_registry_policy;
pub(crate) mod nt_registry_endpoint;
pub(crate) mod nt_registry_exchange;
// The registry notification stream: attach handshake, record reassembly,
// ids fired before their watch registered.
pub(crate) mod nt_registry_notify;
pub(crate) mod nt_registry_reply;
pub(crate) mod nt_registry_frames;
pub(crate) mod nt_locale;
// The loader's known-module directory and the generic-rights translation its
// two opens need. The call sites are the named-object opens (the directory
// open and the section opens beneath it), which this crate keeps elsewhere.
#[allow(dead_code)]
pub(crate) mod nt_known_dlls;
pub(crate) mod nt_desktop_names;
// The session desktop every start and the session's display owner join (`31e§6`).
#[cfg(any(test, target_os = "oxide-kernel"))]
pub(crate) mod nt_session_desktop;
// Desktop-process policy (`31fl§6`): launch inputs, waits and the desktop procedure.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) mod nt_desktop_process;
// nt_process_create (its sole real caller) is x86-64-only (KI-0713: no
// AArch64 NtCreateUserProcess yet); kept hosted-testable on every host arch.
#[cfg(any(test, target_arch = "x86_64"))]
pub(crate) mod nt_process_membership;
// PS_ATTRIBUTE_LIST decoding and creation admission; same caller and gating.
#[cfg(any(test, target_arch = "x86_64"))]
pub(crate) mod nt_process_create_attrs;
// Cross-architecture process-parent reporting from stored scheduler identity.
pub(crate) mod nt_process_parent;
pub(crate) mod nt_process_naming;
pub(crate) mod nt_ulong;
// Argument positions, ULONG widths and refusals of the virtual-memory and
// section services; ungated so each decision is answerable by a test. The
// recorded positions of the arguments no decision reads are what makes the
// arity checkable, so the module keeps them whether or not code names them.
#[allow(dead_code)]
pub(crate) mod nt_memory_args;
pub(crate) mod nt_ldr_list;
pub(crate) mod nt_obj_sig;
// `NtQueryObject` type record layout; ungated for hosted tests.
mod nt_object_type_info;
// ObjectHandleFlagInformation record and admission (query and set).
mod nt_handle_flag_info;
// NtPrivilegeCheck entry stride, verdict and write-back.
mod nt_privilege_check;
// Address space a completion's user writes go to.
mod nt_io_route;
// Truncation refusal of a user-mapped file.
mod nt_file_mapped;
pub(crate) mod nt_atom_name;
pub(crate) mod nt_registry_request;
pub(crate) mod nt_directory_notify_policy;
mod nt_path;
#[cfg(target_os = "oxide-kernel")]
mod nt_reparse_path;
// NtQueryDirectoryFile search snapshot, 8.3 aliases and record emission,
// and its directory-reading adapter.
mod nt_dir_listing;
#[cfg(target_os = "oxide-kernel")]
mod nt_dir_enum;
// NtQuery(Full)AttributesFile by name.
#[cfg(target_os = "oxide-kernel")]
mod nt_file_attributes;
// NT file-name element syntax checked before every file-name lookup.
mod nt_file_name_syntax;
mod nt_dos_drive;
mod nt_dos_links;
mod nt_mount_mgr;
// Owner of a device control by handle, ungated; `nt_device_io` applies it.
mod nt_device_control;
#[cfg(target_os = "oxide-kernel")]
mod nt_device_io;
#[cfg(target_os = "oxide-kernel")]
mod nt_physical_drive;
#[cfg(target_os = "oxide-kernel")]
mod nt_volume_device;
// Windows socket server (`\Device\Afd` sockets): ABI ungated, server gated.
mod nt_afd;
mod nt_condrv_policy;
#[cfg(target_os = "oxide-kernel")]
mod nt_condrv;
// Driver-owned devices: caller-side IRP submit, wait and report (`31gi`).
#[cfg(target_os = "oxide-kernel")]
mod nt_driver_io;
mod nt_file_name;
#[cfg(target_os = "oxide-kernel")]
mod nt_file_name_vfs;
// PE resource-directory walk (type/name/language) shared by the loader's
// resource services; ungated so `cargo test` exercises it.
// Registry service connections: a child's request connection (x86-64, as
// nt_process_create) and every connection's notification stream.
#[cfg(target_os = "oxide-kernel")]
mod nt_registry_connect;
#[cfg(target_os = "oxide-kernel")]
mod nt_file;
// Overlapped I/O delivery shared by pipes and driver-host IRPs.
#[cfg(target_os = "oxide-kernel")]
mod nt_io_report;
// Named pipes: `nt_pipe` is the service shim, `nt_pipe_io` issues and
// reports operations, `nt_pipe_name` decodes names and wait requests.
#[cfg(target_os = "oxide-kernel")]
mod nt_pipe;
#[cfg(target_os = "oxide-kernel")]
mod nt_pipe_io;
mod nt_pipe_name;
// Name, standard and pipe information records of a pipe end.
mod nt_pipe_info;
// Information every file handle answers whatever owns its object.
#[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
mod nt_file_default_info;
// Mailslots: `nt_mailslot` is the service shim, `nt_mailslot_policy` its
// ungated decisions.
#[cfg(target_os = "oxide-kernel")]
mod nt_mailslot;
#[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
mod nt_mailslot_policy;
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
mod nt_process_image;
#[cfg(target_os = "oxide-kernel")]
mod nt_file_scatter;
#[cfg(target_os = "oxide-kernel")]
mod nt_file_gather;
#[cfg(target_os = "oxide-kernel")]
mod nt_file_volume;
#[cfg(target_os = "oxide-kernel")]
mod nt_file_lock;
// Disposition, rename and hard-link classes of NtSetInformationFile.
mod nt_file_disposition;
mod nt_duplicate_policy;
#[cfg(target_os = "oxide-kernel")]
mod nt_duplicate;
#[cfg(target_os = "oxide-kernel")]
mod nt_process_handles;
mod nt_process_vm_counters;
mod nt_process_command_line;
// Parentless process start decisions (`31e§5`), ungated.
#[cfg(any(test, target_arch = "x86_64"))]
pub(crate) mod nt_process_start;
#[cfg(any(test, target_os = "oxide-kernel"))]
#[path = "nt_gdi/frame.rs"]
mod nt_gdi_frame;
// The flush trace is a diagnostic: `debug-winframe` selects the reporting
// implementation, and its absence selects the empty one, so no call site
// carries the feature test.
#[cfg(any(test, target_os = "oxide-kernel"))]
#[path = "nt_gdi/frame_trace.rs"]
mod nt_gdi_frame_trace_on;
#[cfg(any(test, target_os = "oxide-kernel"))]
#[path = "nt_gdi/frame_trace_off.rs"]
mod nt_gdi_frame_trace_off;
#[cfg(all(any(test, target_os = "oxide-kernel"), feature = "debug-winframe"))]
pub(crate) use nt_gdi_frame_trace_on as nt_gdi_frame_trace;
// Every real call site (nt_gdi::output::snapshot's callers, nt_compositor::worker)
// is behind target_os = "oxide-kernel"; a hosted `cargo test -p syscalls --lib`
// cannot reach it.
#[cfg(all(any(test, target_os = "oxide-kernel"), not(feature = "debug-winframe")))]
#[allow(unused_imports)]
pub(crate) use nt_gdi_frame_trace_off as nt_gdi_frame_trace;
#[cfg(any(test, target_os = "oxide-kernel"))]
#[path = "nt_compositor/mod.rs"]
mod nt_compositor;
/// Group-dead desktop detach, installed as `sched::live::set_desktop_detach_hook`:
/// display connections, then the desktop close (`31fl§6`).
#[cfg(target_os = "oxide-kernel")]
pub use nt_window::desktop::close::process_exit as nt_desktop_detach;
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
pub(crate) mod nt_process_create;
// The one Windows process-build owner (`31e§2`).
pub(crate) mod nt_process_build;
mod nt_process_memory;
mod nt_process_memory_policy;
mod nt_vulkan_policy;
mod nt_client_surface;
mod nt_system_time;
#[cfg(target_os = "oxide-kernel")]
mod nt_timer;
#[cfg(target_os = "oxide-kernel")]
mod nt_completion;
#[cfg(target_os = "oxide-kernel")]
mod nt_signal_wait;
// Native waits run through the one select owner (`sched::nt_object::Select`).
#[cfg(target_os = "oxide-kernel")]
mod nt_wait;
#[cfg(target_os = "oxide-kernel")]
mod nt_token;
mod nt_token_query;
#[cfg(target_os = "oxide-kernel")]
mod nt_registry;
#[cfg(target_os = "oxide-kernel")]
mod nt_descriptor_capture;
#[cfg(target_os = "oxide-kernel")]
mod nt_directory_notify;
#[cfg(target_os = "oxide-kernel")]
mod nt_wine_window;
#[cfg(all(test, not(target_os = "oxide-kernel")))]
mod hosted_contracts;
#[cfg(all(test, not(target_os = "oxide-kernel")))]
pub(crate) use hosted_contracts::*;
#[path = "nt_wine_window/paint_open.rs"]
mod nt_wine_paint_open;
#[path = "nt_gdi/text_callback_policy.rs"]
mod nt_gdi_text_policy;
#[path = "nt_window/retrieval_policy.rs"]
mod nt_retrieval_policy;
mod nt_win32_long_error;
mod nt_user_callback;
// Large window-system kernel stack and stack-margin refusals (`31fd§8`).
mod nt_kstack;
#[path = "nt_wine_window/message_call_abi.rs"]
mod nt_message_call_abi;
#[path = "nt_wine_window/font_query_raw.rs"]
mod nt_wine_font_query_contract;
#[path = "nt_wine_window/gdi_bitmap_shape.rs"]
mod nt_gdi_bitmap_shape;

#[path = "nt_wine_window/font_family_raw.rs"]
mod nt_wine_font_family_contract;
#[path = "nt_wine_window/system_color_raw.rs"]
mod nt_system_color_raw;
#[path = "nt_wine_window/nonclient_raw.rs"]
mod nt_nonclient_raw;
#[path = "nt_wine_window/visibility_raw.rs"]
mod nt_visibility_raw;
#[path = "nt_wine_window/region_raw.rs"]
mod nt_region_raw;
#[path = "nt_wine_window/gdi_shape_raw.rs"]
pub(crate) mod nt_wine_gdi_shape;
#[path = "nt_wine_window/set_rect_rgn_raw.rs"]
mod nt_set_rect_rgn_raw;
#[path = "nt_wine_window/dc_query_raw.rs"]
mod nt_dc_query_raw;
#[path = "nt_wine_window/message_params.rs"]
mod nt_message_params;
#[cfg(test)]
#[path = "nt_wine_window/object_raw.rs"]
mod nt_wine_object_contract;
mod nt_milestone;
pub(crate) mod nt_status_dos;
