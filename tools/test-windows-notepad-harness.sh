#!/usr/bin/env bash
# Static contract gate for the Notepad acceptance harness.
# A PE commit only installs the first user frame; it is not application
# readiness. Keep smoke admission tied to the user-entry event and require
# every W1-W5 boundary to have an executable positive and negative contract.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
makefile="$root/Makefile"
exec_source="$root/crates/kernel/syscalls/src/nt_process_build/exec.rs"
binprm_source="$root/crates/kernel/exec/src/binprm.rs"
execve_source="$root/crates/kernel/syscalls/src/059_execve/x86_64.rs"
start_tests="$root/crates/kernel/syscalls/src/tests/nt_process_start"
wine_window_source="$root/crates/kernel/syscalls/src/nt_wine_window/dispatch.rs"
wine_window_owner="$root/crates/kernel/syscalls/src/nt_wine_window.rs"
raw_class_source="$root/crates/kernel/syscalls/src/nt_wine_window/raw_class.rs"
wine_unix_source="$root/crates/kernel/syscalls/src/nt_wine_unix.rs"
user32_source="$root/userspace/probes/windows-user32/src/lib.rs"
loader_tests="$root/crates/kernel/exec/src/tests/pe_loader.rs"
handover_tests="$root/crates/kernel/exec/src/pe_runtime_loader/tests.rs"
wrapper_source="$root/tools/xtask/src/rootfs_disks/windows_notepad.rs"
runtime_source="$root/tools/xtask/src/rootfs_disks/windows_notepad/runtime.rs"
smoke_source="$root/tools/boot-smoke.sh"
acceptance_source="$root/tools/windows-notepad-acceptance.py"
fixture="${OXIDE_WINE_NOTEPAD_FIXTURE:-}"

# The overview decision is a pixel rule over the guest's own frames; a rule
# that can never fire makes leaving the overview a step that always reports
# success. Run its unit test here so the gate exercises it.
python3 "$root/tools/perf/test_gnome_overview.py" >/dev/null
# The runtime builder publishes only a tree the runtime gate passes; a stale
# or stock catalog packaged instead broke every DXVK game (KI-2300).
wine_gate=$(python3 "$root/tools/perf/test_wine_runtime_cache.py" 2>&1) || { echo "$wine_gate" >&2; echo "windows-notepad-harness: FAIL (Wine runtime builder gate)" >&2; exit 1; }

require_text() {
    local label="$1" file="$2" needle="$3"
    if [[ ! -f "$file" ]]; then
        echo "windows-notepad-harness: FAIL ($label: missing $file)" >&2
        exit 1
    fi
    if ! grep -Fq -- "$needle" "$file"; then
        echo "windows-notepad-harness: FAIL ($label: missing '$needle' in $file)" >&2
        echo "windows-notepad-harness: nearby declarations:" >&2
        rg -n -- "(test|fn|pub fn|SMOKE|notepad|import|environment|window|PE)" "$file" | head -n 12 >&2 || true
        exit 1
    fi
}

require_test() {
    local label="$1" file="$2" name="$3"
    require_text "$label" "$file" "fn $name"
    require_text "$label test" "$file" "#[test]"
}

if [[ -z "$fixture" ]]; then
    for candidate in /usr/lib64/wine/x86_64-windows/notepad.exe /usr/lib/wine/x86_64-windows/notepad.exe; do
        if [[ -f "$candidate" ]]; then fixture="$candidate"; break; fi
    done
fi
if [[ ! -f "$fixture" ]]; then
    echo "windows-notepad-harness: FAIL (missing declared 64-bit Wine Notepad fixture)" >&2
    exit 1
fi
fixture_size="$(stat -c '%s' "$fixture")"
fixture_mz="$(dd if="$fixture" bs=1 count=2 status=none | od -An -tx1 | tr -d ' \n')"
if [[ "$fixture_size" -lt 64 || "$fixture_mz" != 4d5a ]]; then
    echo "windows-notepad-harness: FAIL (fixture is not a readable DOS image: $fixture)" >&2
    exit 1
fi
fixture_offset="$(od -An -tu4 -j60 -N4 "$fixture" | tr -d ' ')"
if [[ ! "$fixture_offset" =~ ^[0-9]+$ || "$fixture_offset" -ge "$fixture_size" ]]; then
    echo "windows-notepad-harness: FAIL (fixture has an invalid PE header offset: $fixture)" >&2
    exit 1
fi
fixture_pe="$(dd if="$fixture" bs=1 skip="$fixture_offset" count=4 status=none | od -An -tx1 | tr -d ' \n')"
fixture_machine="$(dd if="$fixture" bs=1 skip=$((fixture_offset + 4)) count=2 status=none | od -An -tx1 | tr -d ' \n')"
fixture_optional="$(dd if="$fixture" bs=1 skip=$((fixture_offset + 24)) count=2 status=none | od -An -tx1 | tr -d ' \n')"
if [[ "$fixture_mz" != 4d5a || "$fixture_pe" != 50450000 || "$fixture_machine" != 6486 || "$fixture_optional" != 0b02 ]]; then
    echo "windows-notepad-harness: FAIL (fixture is not a PE32+ AMD64 image: $fixture)" >&2
    exit 1
fi

require_text "smoke admission" "$makefile" "SMOKE_MARKER='[WINDOWS-PE-START] entry='"
require_text "desktop bridge staging" "$runtime_source" 'let compositor = bin("windows-compositor", "windows-compositor")?;'
require_text "native side staging" "$runtime_source" '(NT_HOST, &host)'
require_text "image-owned ELF dependency closure" "$wrapper_source" 'verify_elf_dependencies(root_img, &layout.binaries)?;'
require_text "raw DC lease release routing" "$wine_window_source" 'if ordinal == WINE_RELEASE_DC { return Some(release_window_dc(args.a0, args.a1)); }'
require_text "descriptor DC lease release routing" "$wine_window_source" 'WINE_RELEASE_DC => release_window_dc(args[0], args[1]),'
require_text "DC release BOOL conversion" "$wine_window_owner" 'win_bool(crate::nt_gdi::release_window_dc_for_current(hwnd, dc))'
require_text "raw GDI execution routing" "$wine_window_source" 'if let Some(result) = gdi_route::raw(ordinal, args) { return Some(result); }'
require_text "descriptor GDI execution routing" "$wine_window_source" 'if let Some(result) = gdi_route::descriptor(ordinal, &args) { return result; }'
require_text "descriptor brush execution routing" "$wine_window_source" 'if let Some(operation) = brush_raw::decode(ordinal, &args) { return brush_raw::kernel::dispatch(operation); }'
require_text "raw brush execution routing" "$wine_window_source" 'return Some(brush_raw::kernel::dispatch(operation));'
require_text "raw message retrieval continuation" "$wine_window_source" 'if ordinal == WINE_GET_MESSAGE { return Some(crate::nt_window::retrieve_raw(NtCall { service: NtService::GetMessage, args })); }'
require_text "PFN shared GDI publication" "$wine_window_source" 'if crate::nt_gdi::initialize_client_for_current().is_err() {'
require_text "descriptor logical object query" "$wine_window_source" 'if let Some(query) = object_raw::decode(ordinal, &args) { return object_raw::kernel::dispatch(query); }'
require_text "raw logical object query" "$wine_window_source" 'return Some(object_raw::kernel::dispatch(query));'
require_text "thread HWND revocation" "$root/crates/kernel/syscalls/src/060_exit.rs" 'crate::nt_window::cleanup_thread_at_exit(task);'
require_text "raw client rectangle routing" "$wine_window_source" 'return Some(hwnd_param::dispatch_get_window_rects(args.a0, args.a1));'
require_text "descriptor client rectangle routing" "$wine_window_source" 'return hwnd_param::dispatch_get_window_rects(args[0], args[1]);'
require_text "smoke liveness" "$makefile" "SMOKE_ALIVE_MARKER='[WINDOWS-PE-START] entry='"
require_text "smoke workload" "$makefile" "SMOKE_ALIVE_CMD=/windows/c/windows/system32/notepad.exe"
for marker in \
    "[WINDOWS-NT-UNIX] entry" \
    "[WINDOWS-NT-SERVER] entry" \
    "[WINDOWS-USER32] create-window" \
    "[WINDOWS-USER32] get-message" \
    "[WINDOWS-GDI] begin-paint" \
    "[WINDOWS-GDI] present"; do
    require_text "ordered runtime milestone $marker" "$makefile" "$marker"
done
require_text "ordered marker gate" "$smoke_source" "required_markers_present"
require_text "visible acceptance runner" "$acceptance_source" "OXIDE_QEMU_QMP_SOCK"
require_text "visible acceptance no retry" "$acceptance_source" "attempts=1"
require_text "visible acceptance screenshot" "$acceptance_source" "screendump"
require_text "visible acceptance rendered desktop" "$acceptance_source" "wait_for_rendered_desktop"
require_text "visible acceptance input" "$acceptance_source" "send-key"
require_text "visible acceptance OCR" "$acceptance_source" "tesseract"
require_text "visible acceptance clean exit" "$acceptance_source" "status = wait_exit(uart, reader, deadline, guest)"
require_text "visible acceptance exit status gate" "$acceptance_source" "if status != 0:"
require_text "fresh Oxide image composition" "$acceptance_source" "gnome-x86_64"
require_text "Oxide image identity gate" "$acceptance_source" "ID=oxide"
require_text "UART finding audit wired" "$acceptance_source" "from notepad_uart_audit import audit as uart_audit"
require_text "UART audit runs even on a clean A1-A5 pass" "$acceptance_source" "result = run_uart_audit()"
require_text "UART audit fails the run on any finding" "$acceptance_source" "if not result.passed:"
require_text "UART audit runs on early die() too" "$acceptance_source" "run_uart_audit()"
require_text "UART audit evidence file" "$acceptance_source" 'AUDIT_MD = OUT / f"audit-{RUN}.md"'
require_text "marker gate admission" "$smoke_source" 'if required_markers_present && grep -qF "$MARKER"'
if grep -Fq "SMOKE_MARKER='[WINDOWS-PE-COMMIT] success'" "$makefile"; then
    echo "windows-notepad-harness: commit marker must not admit readiness" >&2
    exit 1
fi

start_line="$(grep -nF '[WINDOWS-PE-START] entry=' "$exec_source" | cut -d: -f1 | head -n1)"
commit_line="$(grep -nF '[WINDOWS-PE-COMMIT] success' "$exec_source" | cut -d: -f1 | head -n1)"
test -n "$start_line" -a -n "$commit_line"
test "$start_line" -lt "$commit_line"
# No launcher, wrapper or binfmt_misc rule: staging removes the retired path.
require_text "retired launcher removal" "$wrapper_source" '"/usr/lib/binfmt.d/oxide-windows.conf"'
if grep -Fq -- "--launch" "$wrapper_source"; then
    echo "windows-notepad-harness: staging still names the retired launcher" >&2
    exit 1
fi

# W1/W2: a PE is a built-in exec format claimed before any registered
# handler, and execve hands it to the one process-build owner.
require_text "built-in PE claim" "$binprm_source" "if env.built_in(&bprm.file) { return Ok(()); }"
require_text "exec door" "$execve_source" "crate::nt_process_build::exec::exec_image(cur, &bprm, &envp_vec)"
require_test "built-in PE positive" "$root/crates/kernel/exec/src/binprm/tests.rs" "a_built_in_pe_is_claimed_before_any_registered_handler"
require_test "foreign PE negative" "$root/crates/kernel/exec/src/tests/format.rs" "other_pe_images_and_bare_mz_are_not_built_in"
require_text "runtime-module loader" "$handover_tests" "let handover = load("
require_test "runtime handover" "$handover_tests" "the_handover_maps_two_images_and_enters_the_runtimes_initialization_thunk"
require_test "missing runtime negative" "$handover_tests" "a_catalog_without_the_runtime_module_cannot_hand_over"
require_test "missing import negative" "$loader_tests" "default_loader_rejects_imports_without_an_nt_runtime"

# W2/W3: make the process environment observable and reject invalid launch
# configuration rather than allowing a host environment to leak into PE state.
require_text "environment build" "$root/crates/kernel/syscalls/src/nt_process_build/start.rs" "let mut env = Environment::from_host(unix);"
require_test "environment positive" "$start_tests/environment.rs" "registry_layer_expands_against_earlier_entries_and_appends_path"
require_test "environment launch variables" "$start_tests/environment.rs" "the_unix_environment_is_envp_with_the_launch_variables_applied"
require_text "PEB/TEB publication" "$exec_source" "cur.set_nt_peb(process.environment.peb.as_u64())"
require_text "entry state" "$handover_tests" "assert_eq!(handover.entry.rcx, handover.context.as_u64());"

# W4/W5: require the user32 class-to-window path and its deterministic
# malformed/unknown-class coverage; a symbol-only check is not sufficient.
require_text "user32 class registration" "$wine_window_source" "if ordinal == WINE_REGISTER_CLASS_EX { return Some(raw_class::register_class(args)); }"
require_text "user32 registered-message ordinal" "$root/crates/kernel/syscalls/src/nt_wine_window/chain/tail.rs" "RegisterWindowMessage = 0x1507,"
require_text "user32 registered-message admission" "$root/crates/kernel/syscalls/src/nt_wine_window/chain/legacy.rs" "Legacy::RegisterWindowMessage =>"
require_text "user32 creation dispatch" "$wine_window_source" "if ordinal == WINE_CREATE_WINDOW_EX { return Some(raw_class::create_window(args)); }"
require_text "user32 class implementation" "$raw_class_source" "pub(super) fn register_class(args: SyscallArgs)"
require_text "user32 window implementation" "$raw_class_source" "pub(super) fn create_window(args: SyscallArgs)"
require_text "user32 client creation" "$user32_source" "pub fn create_window_ex_w"
require_text "user32 native creation" "$user32_source" "user32.create_window(parent, class.wndproc)"
require_test "user32 creation positive" "$user32_source" "classes_bind_procedures_without_duplicating_native_windows"
require_test "user32 creation negative" "$user32_source" "class_lookup_rejects_non_case_name_changes_and_malformed_termination"

# Wine's Unix request IDs are part of the W4 loader/runtime contract.
require_text "Wine mapping create" "$wine_unix_source" "const SERVER_REQ_CREATE_MAPPING: u32 = 63;"
require_text "Wine mapping open" "$wine_unix_source" "const SERVER_REQ_OPEN_MAPPING: u32 = 64;"
require_text "Wine select" "$wine_unix_source" "const SERVER_REQ_SELECT: u32 = 29;"
if grep -Fq "const SERVER_REQ_SELECT: u32 = 23;" "$wine_unix_source"; then
    echo "windows-notepad-harness: stale Wine select request ID 23" >&2
    exit 1
fi
for contract in \
    "const SERVER_REQ_GET_MAPPING_INFO: u32 = 65;" \
    "const SERVER_REQ_GET_IMAGE_MAP_ADDRESS: u32 = 66;" \
    "const SERVER_REQ_MAP_VIEW: u32 = 67;" \
    "const SERVER_REQ_MAP_IMAGE_VIEW: u32 = 68;" \
    "const SERVER_REQ_GET_IMAGE_VIEW_INFO: u32 = 70;" \
    "const SERVER_REQ_UNMAP_VIEW: u32 = 71;"; do
    require_text "Wine image mapping" "$wine_unix_source" "$contract"
done
for contract in \
    "fn server_create_mapping(" \
    "fn server_get_mapping_info(" "fn server_get_image_map_address(" \
    "fn server_map_image_view(" "fn server_get_image_view_info(" \
    "fn server_map_view(" "fn server_unmap_view("; do
    require_text "Wine image mapping" "$root/crates/kernel/syscalls/src/nt_wine_unix/mapping.rs" "$contract"
done
echo "windows-notepad-harness: PASS (W1-W5 built-in PE, exec door, environment, user32/GDI contracts, overview decision, and ordered runtime milestones verified)"
