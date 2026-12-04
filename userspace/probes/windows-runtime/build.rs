// The bootstrap image exports the Unix-side NT service forwarders
// (`native_ntdll`) so a Unix library's references bind to them ahead of the
// attached `ntdll.so`: the executable is first in the global lookup scope.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
        println!("cargo:rustc-link-arg-bin=windows-runtime=-Wl,--export-dynamic-symbol=Nt*");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
