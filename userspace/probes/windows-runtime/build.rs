// The bootstrap image exports the Unix side of NTDLL (`native_ntdll`): the
// service and export forwarders and the helpers it implements, so a Unix
// library's references bind to them ahead of the attached `ntdll.so`: the
// executable is first in the global lookup scope.
const EXPORTS: [&str; 7] = ["Nt*", "RtlDowncaseUnicodeChar", "RtlUpcaseUnicodeChar", "PsCreateSystemThread",
    "PsTerminateSystemThread", "KeUserModeCallback", "ntdll_wcsicmp"];

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
        for name in EXPORTS {
            println!("cargo:rustc-link-arg-bin=windows-runtime=-Wl,--export-dynamic-symbol={name}");
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
}
