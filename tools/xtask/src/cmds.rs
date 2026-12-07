// Command dispatch helpers + spec-lint/test/doc-check subcommands.
// Split out of main.rs to keep both files under the 1000-line cap
// (`docs/08§7`). All items here are crate-private; main.rs reaches
// them via `use crate::cmds::*`.

use std::process::Command;

// ---------------------------------------------------------------------------
// spec-lint
// ---------------------------------------------------------------------------

pub(crate) fn cmd_spec_lint(rest: &[String]) -> Result<(), u8> {
    // Pass-through to the spec-lint binary.
    let mut c = Command::new("cargo");
    c.args(["run", "--quiet", "-p", "spec-lint", "--", "all"]);
    for a in rest { c.arg(a); }
    run(c)
}

// ---------------------------------------------------------------------------
// kernel
// ---------------------------------------------------------------------------

pub(crate) fn cmd_kernel(rest: &[String]) -> Result<(), u8> {
    let arch = parse_arg(rest, "--arch").ok_or_else(|| {
        eprintln!("xtask kernel: --arch <x86_64|aarch64> required");
        2u8
    })?;
    let id = parse_arg(rest, "--id");
    if let Some(ref id) = id { crate::buildns::validate(id)?; }
    // `--check`: type-check only (`cargo check`), no codegen, no link, no ELF
    // snapshot, no rootfs. Purpose is the feature-gated COMPILE gate — code
    // inside `#[cfg(feature = …)]` blocks is invisible to a default build, so
    // the routine gate needs a cheap way to compile it on both arches.
    let check_only = rest.iter().any(|a| a == "--check");
    // The syscalls build script owns per-target vDSO generation. Kernel
    // compilation consumes no guest disk; image/grub stage media separately.
    let profile = parse_arg(rest, "--profile").unwrap_or("release".into());
    let features = parse_arg(rest, "--features");
    let target = match arch.as_str() {
        "x86_64"  => "./targets/x86_64-unknown-oxide-kernel.json",
        "aarch64" => "./targets/aarch64-unknown-oxide-kernel.json",
        other => { eprintln!("xtask kernel: unsupported arch `{other}`"); return Err(2); }
    };
    let (boot_pkg, bin_pkg) = match arch.as_str() {
        "x86_64"  => ("boot-x86_64",  "kernel-bin-x86_64"),
        "aarch64" => ("boot-aarch64", "kernel-bin-aarch64"),
        _ => unreachable!(),
    };
    // `--clean-kernel`: `cargo clean -p <pkg>` the kernel packages in this
    // lane+architecture target so they recompile from scratch (rules out stale
    // artifacts). Default absent reuses valid Cargo artifacts without cleaning.
    let clean_kernel = rest.iter().any(|a| a == "--clean-kernel");
    if clean_kernel {
        let repo = crate::image_qemu::repo_root();
        let mut k = crate::lane_build::cargo(&repo, &arch)?;
        k.args([
            "clean",
            "-Z", "unstable-options",
            "-Z", "json-target-spec",
            "--target", target,
            "--profile", &profile,
            "-p", "kmain",
            "-p", boot_pkg,
            "-p", bin_pkg,
        ]);
        run(k)?;
    }
    // One writable target per lane+architecture: concurrent arch builds make
    // real progress, and another worktree can never poison this lane's state.
    let repo = crate::image_qemu::repo_root();
    let mut c = crate::lane_build::cargo(&repo, &arch)?;
    c.args([
        if check_only { "check" } else { "build" },
        "-Z", "build-std=core,compiler_builtins,alloc",
        "-Z", "build-std-features=compiler-builtins-mem",
        "-Z", "unstable-options",
        "-Z", "json-target-spec",
        "--target", target,
        "--profile", &profile,
        "-p", "kmain",
        "-p", boot_pkg,
        "-p", bin_pkg,
    ]);
    if let Some(f) = features.as_ref() {
        c.args(["--features", f.as_str()]);
    }
    run(c)?;
    if check_only { return Ok(()); }
    // Snapshot: copy the freshly built ELF from the lane cargo build location
    // into the build's namespace (`target/builds/<id-or-"default">/...`) so a
    // running instance boots a stable ISO decoupled from later builds that reuse
    // its writable target. C90: EVERY build snapshots, incl. no-id `default`.
    {
        let prof_dir = if profile == "dev" { "debug" } else { profile.as_str() };
        let src = crate::lane_build::kernel_elf(&repo, &arch, prof_dir)?;
        let dst = crate::buildns::kernel_elf(&repo, id.as_deref(), &arch, prof_dir);
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p).map_err(|e| { eprintln!("xtask: snapshot mkdir failed: {e}"); 1u8 })?;
        }
        let mut clone = Command::new("cp");
        clone.arg("--reflink=auto").arg("-f").arg(&src).arg(&dst);
        run(clone).map_err(|code| {
            eprintln!("xtask: snapshot clone {} -> {} failed", src.display(), dst.display());
            code
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// test
// ---------------------------------------------------------------------------

pub(crate) fn cmd_test(rest: &[String]) -> Result<(), u8> {
    let mode = rest.iter().map(|s| s.as_str()).find(|s| s.starts_with("--")).unwrap_or("--hosted");
    match mode {
        "--hosted" => {
            let mut c = Command::new("cargo");
            c.args(["test", "--workspace"]);
            run(c)
        }
        "--loom" => cmd_test_loom(rest),
        "--kernel" | "--miri" | "--proptest" => {
            eprintln!("xtask test {mode}: not yet implemented (awaiting `42` freeze + first kernel crate)");
            Err(64)
        }
        other => { eprintln!("xtask test: unknown mode `{other}`"); Err(2) }
    }
}

fn cmd_test_loom(rest: &[String]) -> Result<(), u8> {
    let mut c = Command::new("cargo");
    c.args(["test", "-p", "network-namespace", "-p", "net"]);
    for a in rest { if a != "--loom" { c.arg(a); } }

    let flags = std::env::var("RUSTFLAGS").unwrap_or_default();
    let flags = if flags.is_empty() { "--cfg loom".into() }
                else { format!("{flags} --cfg loom") };
    c.env("RUSTFLAGS", flags);
    if std::env::var_os("LOOM_MAX_PREEMPTIONS").is_none() {
        c.env("LOOM_MAX_PREEMPTIONS", "6");
    }
    run(c)
}

// ---------------------------------------------------------------------------
// doc-check
// ---------------------------------------------------------------------------

pub(crate) fn cmd_doc_check(_rest: &[String]) -> Result<(), u8> {
    // Equivalent to `spec-lint manifest + xref` per 02§6 + 02§5.
    let mut c = Command::new("cargo");
    c.args(["run", "--quiet", "-p", "spec-lint", "--", "manifest"]);
    run(c.clone_for_xref())?;
    let mut c = Command::new("cargo");
    c.args(["run", "--quiet", "-p", "spec-lint", "--", "xref"]);
    run(c)
}

// Quick shim because Command isn't Clone. We just rebuild it.
trait CommandExt { fn clone_for_xref(&mut self) -> Command; }
impl CommandExt for Command {
    fn clone_for_xref(&mut self) -> Command {
        let mut c = Command::new(self.get_program());
        for a in self.get_args() { c.arg(a); }
        c
    }
}

// ---------------------------------------------------------------------------
// shared
// ---------------------------------------------------------------------------

pub(crate) fn run(mut c: Command) -> Result<(), u8> {
    let status = c.status().map_err(|e| { eprintln!("xtask: spawn failed: {e}"); 1u8 })?;
    if status.success() { Ok(()) }
    else { Err(status.code().unwrap_or(1) as u8) }
}

pub(crate) fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter().enumerate();
    while let Some((_, a)) = iter.next() {
        if a == flag {
            if let Some((_, v)) = iter.next() { return Some(v.clone()); }
        }
        if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}
