// nt-host is the main program of every NT process, so its initial link set is
// the process's global symbol scope. Code JIT-compiled in the process (Mesa's
// software Vulkan driver through LLVM MCJIT) binds the C math routines its
// half-float lowering calls (`sincosf`, `exp2f`, ...) against that scope only;
// a routine missing from it is bound to address 0. `--as-needed` would drop
// libm because nt-host calls none of it, so it is linked unconditionally.
fn main() {
    println!("cargo:rustc-link-arg-bin=nt-host=-Wl,--push-state,--no-as-needed,-lm,--pop-state");
}
