use super::*;

#[test]
fn service_program_and_dll_have_distinct_paths() {
    assert_eq!(testlist_rel("ntoskrnl.exe"), "dlls/ntoskrnl.exe/tests/testlist.c");
    assert_eq!(testlist_rel("sc.exe"), "programs/sc/tests/testlist.c");
    assert_eq!(test_exe_rel("sc.exe"), "programs/sc/tests/x86_64-windows/sc.exe_test.exe");
    assert_eq!(testlist_rel("advapi32"), "dlls/advapi32/tests/testlist.c");
    assert_eq!(test_exe_rel("advapi32"), "dlls/advapi32/tests/x86_64-windows/advapi32_test.exe");
}

const LIST: &str = r#"/* generated */
extern void func_atom(void);
extern void func_file(void);
const struct test winetest_testlist[] =
{
    { "atom", func_atom },
    { "file", func_file },
    { 0, 0 }
};
"#;

#[test]
fn units_follow_list_order_and_skip_terminator() {
    assert_eq!(testlist_units(LIST), vec!["atom".to_string(), "file".to_string()]);
}

#[test]
fn extern_declarations_are_not_units() {
    assert!(testlist_units("extern void func_atom(void);\n").is_empty());
}

#[test]
fn manifest_names_module_exe_and_unit() {
    let rows = manifest_rows("ntdll", &["atom".into(), "file".into()]);
    assert_eq!(rows, "ntdll\tntdll_test.exe\tatom\nntdll\tntdll_test.exe\tfile\n");
    assert_eq!(test_exe_rel("ntdll"), "dlls/ntdll/tests/x86_64-windows/ntdll_test.exe");
}
