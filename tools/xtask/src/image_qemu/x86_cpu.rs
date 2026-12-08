// QEMU x86 CPU model selection (`20§2.4` regression matrix).

/// Environment override naming the `-cpu` model.
pub(super) const CPU_ENV: &str = "OXIDE_QEMU_CPU";
/// TCG cannot pass the host through; it emulates this model.
pub(super) const TCG_DEFAULT_CPU: &str = "Haswell-v4";

/// `-cpu` model: a non-empty `OXIDE_QEMU_CPU` wins; else the host CPU
/// under KVM, else the TCG default.
pub(super) fn x86_cpu_model(env: Option<&str>, accel: &str) -> String {
    match env.map(str::trim).filter(|s| !s.is_empty()) {
        Some(model) => model.to_string(),
        None if accel == "kvm" => "host".to_string(),
        None => TCG_DEFAULT_CPU.to_string(),
    }
}
