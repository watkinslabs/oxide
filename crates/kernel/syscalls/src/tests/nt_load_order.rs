use super::*;
use pe::builtin::Mark;
use pe::version_res::Company;
use alloc::collections::BTreeMap;

#[test]
fn an_order_value_is_at_most_two_tokens_and_empty_is_disabled() {
    assert_eq!(parse("n"), LoadOrder::Native);
    assert_eq!(parse("b"), LoadOrder::Builtin);
    assert_eq!(parse("n,b"), LoadOrder::NativeBuiltin);
    assert_eq!(parse("b, n"), LoadOrder::BuiltinNative);
    assert_eq!(parse("native,builtin"), LoadOrder::NativeBuiltin);
    assert_eq!(parse(""), LoadOrder::Disabled);
    assert_eq!(parse("x"), LoadOrder::Disabled);
    assert_eq!(parse("n,n"), LoadOrder::Native);
}

#[test]
fn the_variable_sets_several_names_per_order_and_a_later_set_wins() {
    let env = EnvOverrides::parse("d3d11,dxgi=n;d3d9.dll=b,n;;bad;*gdi32=;dxgi=b");
    assert_eq!(env.get("d3d11"), Some(LoadOrder::Native));
    assert_eq!(env.get("DXGI"), Some(LoadOrder::Builtin));
    assert_eq!(env.get("d3d9"), Some(LoadOrder::BuiltinNative));
    assert_eq!(env.get("*gdi32"), Some(LoadOrder::Disabled));
    assert_eq!(env.get("bad"), None);
}

#[derive(Default)]
struct Reg { app: BTreeMap<String, LoadOrder>, standard: BTreeMap<String, LoadOrder>, asked: Vec<String> }
impl RegistryOverrides for Reg {
    fn app(&mut self, module: &str) -> Option<LoadOrder> { self.asked.push(alloc::format!("app:{module}")); self.app.get(module).copied() }
    fn standard(&mut self, module: &str) -> Option<LoadOrder> { self.asked.push(alloc::format!("std:{module}")); self.standard.get(module).copied() }
}

#[test]
fn the_variable_precedes_the_application_key_which_precedes_the_account_key() {
    let mut reg = Reg::default();
    reg.app.insert("d3d11".into(), LoadOrder::Builtin);
    reg.standard.insert("d3d11".into(), LoadOrder::Native);
    let sys = "\\??\\C:\\windows\\system32\\d3d11.dll";
    assert_eq!(configured(sys, true, &EnvOverrides::default(), &mut reg), Some(LoadOrder::Builtin));
    assert_eq!(configured(sys, true, &EnvOverrides::parse("d3d11=n,b"), &mut reg), Some(LoadOrder::NativeBuiltin));
    reg.app.clear();
    assert_eq!(configured(sys, true, &EnvOverrides::default(), &mut reg), Some(LoadOrder::Native));
}

#[test]
fn a_system_folder_module_is_named_by_its_base_name_then_the_wildcard() {
    let mut reg = Reg::default();
    reg.standard.insert("*d3d11".into(), LoadOrder::Native);
    let sys = "\\??\\C:\\windows\\system32\\d3d11.dll";
    assert_eq!(configured(sys, true, &EnvOverrides::default(), &mut reg), Some(LoadOrder::Native));
    assert_eq!(reg.asked, ["app:d3d11", "std:d3d11", "app:*d3d11", "std:*d3d11"]);
    assert_eq!(configured(sys, true, &EnvOverrides::default(), &mut Reg::default()), None, "nothing configured");
}

#[test]
fn an_explicit_path_is_named_by_its_path_then_the_wildcard_then_its_base_name() {
    let mut reg = Reg::default();
    reg.standard.insert("d3d11".into(), LoadOrder::Native);
    let app = "\\??\\C:\\Games\\x\\d3d11.dll";
    assert_eq!(configured(app, false, &EnvOverrides::default(), &mut reg), Some(LoadOrder::Native));
    assert_eq!(reg.asked, ["app:C:\\Games\\x\\d3d11", "std:C:\\Games\\x\\d3d11", "app:*d3d11", "std:*d3d11", "app:d3d11", "std:d3d11"]);
}

fn named(name: &str) -> Company { Company::Name(name.encode_utf16().collect()) }

#[test]
fn an_unconfigured_module_takes_the_default_in_the_system_directory_or_when_marked() {
    let never = || -> Company { panic!("version read") };
    assert_eq!(unconfigured(Mark::Placeholder, false, false, never), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Builtin, false, true, never), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Native, true, true, never), LoadOrder::Default);
}

#[test]
fn a_main_image_outside_the_system_folder_runs_native_first_whatever_its_vendor() {
    assert_eq!(unconfigured(Mark::Native, false, true, || -> Company { panic!("version read") }), LoadOrder::NativeBuiltin);
}

#[test]
fn any_other_unconfigured_module_takes_the_order_its_vendor_implies() {
    assert_eq!(unconfigured(Mark::Native, false, false, || named("Microsoft Corporation")), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Native, false, false, || named("MICROSOFT")), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Native, false, false, || named("Twain Working Group, Inc")), LoadOrder::Builtin);
    assert_eq!(unconfigured(Mark::Native, false, false, || named("Micro")), LoadOrder::NativeBuiltin);
    assert_eq!(unconfigured(Mark::Native, false, false, || named("Valve")), LoadOrder::NativeBuiltin);
    assert_eq!(unconfigured(Mark::Native, false, false, || Company::Absent), LoadOrder::NativeBuiltin);
    assert_eq!(unconfigured(Mark::Native, false, false, || Company::Unknown), LoadOrder::Default);
}
