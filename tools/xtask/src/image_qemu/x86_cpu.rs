// QEMU x86 CPU model selection (`20§2.4` regression matrix). Sole owner of the
// `-cpu` policy: `xtask grub` uses it directly; shell and Python launchers
// (`tools/run-smokes.sh`, `tools/qemu-mcp`) ask `xtask qemu-cpu`.

/// Environment override naming the `-cpu` model.
pub(super) const CPU_ENV: &str = "OXIDE_QEMU_CPU";
/// TCG cannot pass the host through; it emulates this model.
pub(super) const TCG_DEFAULT_CPU: &str = "Haswell-v4";
/// Environment switch forcing TCG on a KVM-capable host.
const TCG_ENV: &str = "OXIDE_QEMU_TCG";
/// KVM device node; absent means TCG.
const KVM_DEV: &str = "/dev/kvm";

/// `-cpu` model: a non-empty `OXIDE_QEMU_CPU` wins; else the host CPU
/// under KVM, else the TCG default.
pub(super) fn x86_cpu_model(env: Option<&str>, accel: &str) -> String {
    match env.map(str::trim).filter(|s| !s.is_empty()) {
        Some(model) => model.to_string(),
        None if accel == "kvm" => "host".to_string(),
        None => TCG_DEFAULT_CPU.to_string(),
    }
}

/// Accelerator `xtask grub` launches with: KVM when the device node exists
/// and `OXIDE_QEMU_TCG` is unset (a glibc GNOME root is impractically slow
/// under TCG); TCG otherwise.
pub(super) fn default_accel() -> &'static str {
    if std::env::var_os(TCG_ENV).is_none() && std::path::Path::new(KVM_DEV).exists() { "kvm" } else { "tcg" }
}

/// `xtask qemu-cpu [--accel kvm|tcg]`: print the `-cpu` model for `accel`
/// (default: `default_accel`), honouring `OXIDE_QEMU_CPU`.
pub(crate) fn cmd_qemu_cpu(rest: &[String]) -> Result<(), u8> {
    let accel = crate::parse_arg(rest, "--accel");
    let accel = match accel.as_deref() {
        None => default_accel(),
        Some("kvm") => "kvm",
        Some("tcg") => "tcg",
        Some(other) => { eprintln!("xtask qemu-cpu: --accel must be kvm or tcg (got {other})"); return Err(2); }
    };
    println!("{}", x86_cpu_model(std::env::var(CPU_ENV).ok().as_deref(), accel));
    Ok(())
}
