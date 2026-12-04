// Host backend of the guest sound devices' audiodev `snd0`.
//
// `OXIDE_QEMU_AUDIO` unset keeps `none` (the devices exist, the host hears
// nothing). `wav:<path>` records the mixed guest output to a host WAV file;
// `pipewire` / `pa` play it on the host. The devices themselves never change.

/// Audiodev id the launch's sound devices name.
pub const AUDIODEV_ID: &str = "snd0";

/// `-audiodev` value for `OXIDE_QEMU_AUDIO`. # C: O(value)
pub fn audiodev_from(value: Option<&str>) -> Result<String, String> {
    match value {
        None | Some("") => Ok(format!("none,id={AUDIODEV_ID}")),
        Some(backend @ ("pipewire" | "pa")) => Ok(format!("{backend},id={AUDIODEV_ID}")),
        Some(other) => match other.strip_prefix("wav:") {
            // A comma would start another QEMU option inside the path.
            Some(path) if path.starts_with('/') && !path.contains(',') => Ok(format!("wav,id={AUDIODEV_ID},path={path}")),
            _ => Err(format!("OXIDE_QEMU_AUDIO={other}: expected `wav:<absolute path without ','>`, `pipewire`, `pa` or unset")),
        },
    }
}

/// `-audiodev` value from the environment; exit code 2 for an invalid one. # C: O(value)
pub fn audiodev_from_env() -> Result<String, u8> {
    audiodev_from(std::env::var("OXIDE_QEMU_AUDIO").ok().as_deref()).map_err(|e| { eprintln!("xtask qemu: {e}"); 2u8 })
}

#[cfg(test)]
#[path = "audio_tests.rs"]
mod tests;
