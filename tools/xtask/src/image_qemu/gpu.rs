// virtio-gpu device, display and guest-memory plan for one QEMU launch.
//
// `OXIDE_QEMU_GPU=venus` selects the 3D device that forwards Vulkan to the
// host GPU (virglrenderer Venus): blob resources, a host-visible window of
// `OXIDE_QEMU_GPU_HOSTMEM` (default 1G), a shared memfd guest RAM backend,
// and a GL-capable display (`egl-headless` headless, `gtk,gl=on` otherwise).
// Unset keeps the 2D device and the ordinary display.

/// Default virtio-gpu scanout size the guest is powered on with. The 2D
/// backend copies every presented pixel through the guest CPU, so keep the
/// interactive default within its software-render budget. Override with
/// `OXIDE_GPU_XRES`/`OXIDE_GPU_YRES` when validating a larger mode.
pub const DEFAULT_GPU_XRES: u32 = 1280;
pub const DEFAULT_GPU_YRES: u32 = 800;
/// Host-visible window a Venus device exposes for mappable blobs.
pub const DEFAULT_GPU_HOSTMEM: &str = "1G";
/// QEMU object id of the shared guest-RAM backend a Venus device needs.
const MEM_BACKEND_ID: &str = "oxmem0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuKind { Plain, Venus }

/// Parse `OXIDE_QEMU_GPU`. # C: O(1)
pub fn gpu_kind_from(value: Option<&str>) -> Result<GpuKind, String> {
    match value {
        None | Some("") => Ok(GpuKind::Plain),
        Some("venus") => Ok(GpuKind::Venus),
        Some(other) => Err(format!("OXIDE_QEMU_GPU={other}: expected `venus` or unset")),
    }
}

/// Launch-wide GPU choices; `mem_object`/`machine_suffix` re-back guest RAM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GpuPlan {
    pub device: String,
    pub display: &'static str,
    pub mem_object: Option<String>,
    pub machine_suffix: String,
}

/// Use the per-user renderer installed by tools/build-venus-renderer.sh
/// only for Venus. Keep the caller's library directories after it and leave
/// the system loader configuration alone. # C: O(library path length)
pub fn configure_venus(cmd: &mut std::process::Command, plan: &GpuPlan) -> Result<(), u8> {
    let Some(object) = &plan.mem_object else { return Ok(()); };
    cmd.args(["-object", object]);
    let Some(home) = std::env::home_dir() else { return Ok(()); };
    let dir = home.join(".local/lib/oxide/venus");
    if dir.join("libvirglrenderer.so.1").is_file() {
        if !dir.join("libexec/virgl_render_server").is_file() {
            eprintln!("xtask qemu: missing Venus render server under {}, rerun bash tools/build-venus-renderer.sh", dir.display());
            return Err(2);
        }
        let inherited = std::env::var_os("LD_LIBRARY_PATH");
        let path = renderer_path(&dir, inherited.as_deref())
            .map_err(|err| { eprintln!("xtask qemu: Venus library path: {err}"); 2u8 })?;
        cmd.env("LD_LIBRARY_PATH", path);
        eprintln!("xtask qemu: Venus renderer directory {}", dir.display());
    }
    Ok(())
}

fn renderer_path(dir: &std::path::Path, inherited: Option<&std::ffi::OsStr>)
    -> Result<std::ffi::OsString, std::env::JoinPathsError> {
    let rest = inherited.filter(|value| !value.is_empty()).into_iter().flat_map(std::env::split_paths);
    std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(rest))
}

/// Visible Venus window: GL is required for the blob scanout, and the window
/// is never scaled, so the absolute tablet maps 1:1 onto guest pixels.
const VENUS_WINDOW: &str = "gtk,gl=on,zoom-to-fit=off";
/// The same window opened full-screen (`OXIDE_QEMU_FULLSCREEN=1`); the scanout
/// is sized to the host monitor, so it still maps 1:1. Ctrl+Alt+F leaves it.
const VENUS_FULLSCREEN: &str = "gtk,gl=on,zoom-to-fit=off,full-screen=on";

/// Venus display for a launch. # C: O(1)
pub fn venus_display(headless: bool, fullscreen: bool) -> &'static str {
    if headless { "egl-headless" } else if fullscreen { VENUS_FULLSCREEN } else { VENUS_WINDOW }
}

/// # C: O(1)
pub fn gpu_plan(kind: GpuKind, xres: u32, yres: u32, headless: bool, memory: &str, hostmem: &str) -> GpuPlan {
    match kind {
        GpuKind::Plain => GpuPlan {
            device: format!("virtio-gpu-pci,id=gpu0,bus=pcie.0,xres={xres},yres={yres}"),
            display: if headless { "none" } else { "gtk" },
            mem_object: None,
            machine_suffix: String::new(),
        },
        GpuKind::Venus => GpuPlan {
            device: format!("virtio-gpu-gl-pci,id=gpu0,bus=pcie.0,xres={xres},yres={yres},\
                blob=true,venus=true,hostmem={hostmem}"),
            display: venus_display(headless, false),
            mem_object: Some(format!("memory-backend-memfd,id={MEM_BACKEND_ID},size={memory},share=on")),
            machine_suffix: format!(",memory-backend={MEM_BACKEND_ID}"),
        },
    }
}

/// Plan from the environment for a launch with guest RAM `memory`; exit code
/// 2 for an unknown `OXIDE_QEMU_GPU`. # C: O(1)
pub fn gpu_plan_from_env(headless: bool, memory: &str) -> Result<GpuPlan, u8> {
    let kind = gpu_kind_from(std::env::var("OXIDE_QEMU_GPU").ok().as_deref())
        .map_err(|e| { eprintln!("xtask qemu: {e}"); 2u8 })?;
    let hostmem = std::env::var("OXIDE_QEMU_GPU_HOSTMEM").ok().filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_GPU_HOSTMEM.to_string());
    let mut plan = gpu_plan(kind, env_dim("OXIDE_GPU_XRES", DEFAULT_GPU_XRES),
        env_dim("OXIDE_GPU_YRES", DEFAULT_GPU_YRES), headless, memory, &hostmem);
    if kind == GpuKind::Venus {
        plan.display = venus_display(headless, std::env::var("OXIDE_QEMU_FULLSCREEN").as_deref() == Ok("1"));
    }
    Ok(plan)
}

/// `-vnc` arguments for `OXIDE_QEMU_VNC=<unix socket path>`: a display
/// with a 2D surface beside a GL scanout, so `egl-headless` reads each frame
/// back and QMP `screendump` has pixels. Unset or empty adds none. # C: O(1)
pub fn vnc_args(value: Option<&str>) -> Option<[String; 2]> {
    let path = value.filter(|path| !path.is_empty())?;
    Some(["-vnc".to_string(), format!("unix:{path}")])
}

/// # C: O(1)
pub fn vnc_args_from_env() -> Option<[String; 2]> { vnc_args(std::env::var("OXIDE_QEMU_VNC").ok().as_deref()) }

fn env_dim(key: &str, dflt: u32) -> u32 {
    std::env::var(key).ok().and_then(|v| v.parse::<u32>().ok()).filter(|v| *v > 0).unwrap_or(dflt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderer_is_scoped_to_venus_and_preserves_the_library_search_path() {
        let dir = std::path::Path::new("/home/test user/venus");
        assert_eq!(renderer_path(dir, None).unwrap(), dir.as_os_str());
        assert_eq!(renderer_path(dir, Some("".as_ref())).unwrap(), dir.as_os_str());
        assert_eq!(renderer_path(dir, Some("/one:/two".as_ref())).unwrap(), "/home/test user/venus:/one:/two");
        let mut command = std::process::Command::new("qemu");
        configure_venus(&mut command, &gpu_plan(GpuKind::Plain, 1, 1, true, "4G", "1G")).unwrap();
        assert_eq!(command.get_envs().count(), 0);
        assert_eq!(command.get_args().count(), 0);
        configure_venus(&mut command, &gpu_plan(GpuKind::Venus, 1, 1, true, "4G", "1G")).unwrap();
        assert_eq!(command.get_args().count(), 2);
    }

    #[test]
    fn unset_keeps_the_2d_device_and_ordinary_display() {
        assert_eq!(gpu_kind_from(None), Ok(GpuKind::Plain));
        let plan = gpu_plan(GpuKind::Plain, 1280, 800, true, "4G", "1G");
        assert_eq!(plan.device, "virtio-gpu-pci,id=gpu0,bus=pcie.0,xres=1280,yres=800");
        assert_eq!((plan.display, plan.mem_object, plan.machine_suffix.as_str()), ("none", None, ""));
        assert_eq!(gpu_plan(GpuKind::Plain, 1, 1, false, "4G", "1G").display, "gtk");
    }

    #[test]
    fn venus_needs_blob_hostmem_shared_ram_and_a_gl_display() {
        assert_eq!(gpu_kind_from(Some("venus")), Ok(GpuKind::Venus));
        assert!(gpu_kind_from(Some("virgl")).is_err());
        let plan = gpu_plan(GpuKind::Venus, 1280, 800, true, "4G", "2G");
        assert!(plan.device.starts_with("virtio-gpu-gl-pci,"));
        for part in ["blob=true", "venus=true", "hostmem=2G"] { assert!(plan.device.contains(part), "{part}"); }
        assert_eq!(plan.display, "egl-headless");
        assert_eq!(plan.mem_object.as_deref(), Some("memory-backend-memfd,id=oxmem0,size=4G,share=on"));
        assert_eq!(plan.machine_suffix, ",memory-backend=oxmem0");
        assert_eq!(gpu_plan(GpuKind::Venus, 1, 1, false, "4G", "1G").display, "gtk,gl=on,zoom-to-fit=off");
        assert_eq!(venus_display(false, true), "gtk,gl=on,zoom-to-fit=off,full-screen=on");
        assert_eq!(venus_display(true, true), "egl-headless");
    }

    #[test]
    fn vnc_adds_a_unix_socket_display_only_when_named() {
        assert_eq!(vnc_args(None), None);
        assert_eq!(vnc_args(Some("")), None);
        assert_eq!(vnc_args(Some("/tmp/x/vnc.sock")), Some(["-vnc".to_string(), "unix:/tmp/x/vnc.sock".to_string()]));
    }
}
