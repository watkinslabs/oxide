// xtask: CI entry, 07§8.
use std::process::ExitCode;
mod buildns;
mod artifacts;
mod cmds;
mod gc;
mod conformance;
mod image_qemu;
mod lane_build;
mod path;
mod stats;
mod rootfs;
mod rootfs_cache;
mod rootfs_glibc;
mod rootfs_disks;
mod winetest;
mod windows_setup_image;
use crate::cmds::{cmd_doc_check, cmd_kernel, cmd_spec_lint, cmd_test, parse_arg, run};
use crate::rootfs::cmd_rootfs;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() { return usage(); }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let res = match cmd {
        "spec-lint" => cmd_spec_lint(rest),
        "kernel"    => cmd_kernel(rest),
        "test"      => cmd_test(rest),
        "conformance" => conformance::cmd_conformance(rest),
        "rootfs"    => cmd_rootfs(rest),
        "image"     => image_qemu::cmd_image(rest),
        "grub"      => image_qemu::cmd_grub(rest),
        "qemu-cpu"  => image_qemu::cmd_qemu_cpu(rest),
        "doc-check" => cmd_doc_check(rest),
        "stats"     => stats::cmd_stats(rest),
        "gc"        => gc::cmd_gc(rest),
        "path"      => path::cmd_path(rest),
        "artifacts" => artifacts::cmd_artifacts(rest),
        "windows-runtime" => rootfs_disks::cmd_windows_runtime(rest),
        "winetest-units"  => winetest::cmd_winetest_units(rest),
        "winetest-report" => winetest::cmd_winetest_report(rest),
        "-h" | "--help" => return usage(),
        _ => { eprintln!("xtask: unknown subcommand `{cmd}`"); return usage(); }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: xtask <kernel|image|grub|qemu-cpu|rootfs|artifacts|windows-runtime|test|conformance|winetest-units|winetest-report|gc|path|spec-lint|doc-check|stats> [args]");
    ExitCode::from(2)
}
