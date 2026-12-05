use super::*;
use crate::test_exec::{forking, write_executable};
use std::fs;

fn session(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-boot-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn launch_args() -> Vec<OsString> {
    ["/cat/notepad.exe", r"C:\windows\system32\notepad.exe", r"C:\windows\system32\notepad.exe", "x86_64", "/pfx", "/rt", "/cat", "/unix", "/nls/locale.nls", "/run/oxide/registry.sock", "/db"]
        .into_iter().map(OsString::from).collect()
}

#[test]
fn setup_launch_is_the_shipped_setup_image_with_the_same_session_inputs() {
    let launch = launch_args();
    let args = setup_arguments(&launch).unwrap();
    assert_eq!(args[0], BOOT_FLAG);
    assert_eq!(args[1], "/cat/wineboot.exe");
    assert_eq!(args[2], WINEBOOT_WINDOWS_PATH);
    assert_eq!(args[3], r#""C:\windows\system32\wineboot.exe" --init"#);
    assert_eq!(&args[4..], &launch[3..]);
    assert_eq!(args.len(), launch.len() + 1);
    assert!(setup_arguments(&launch[..5]).is_none());
}

#[test]
fn setup_process_runs_in_bootstrap_mode_and_its_end_is_awaited() {
    let dir = session("run");
    let script = dir.join("launcher");
    let seen = dir.join("seen");
    write_executable(&script, &format!("#!/bin/sh\nprintf '%s %s' \"$WINEBOOTSTRAPMODE\" \"$1\" > {}\nexit 3\n", seen.display()));
    let args = setup_arguments(&launch_args()).unwrap();
    assert_eq!(run(&script, &args, Some(Duration::from_secs(10))), SetupOutcome::Exited(Some(3)));
    assert_eq!(fs::read_to_string(&seen).unwrap(), format!("1 {BOOT_FLAG}"));
    let slow = dir.join("slow");
    write_executable(&slow, "#!/bin/sh\nexec sleep 5\n");
    assert_eq!(run(&slow, &args, Some(Duration::from_millis(100))), SetupOutcome::TimedOut);
    assert!(matches!(run(&dir.join("absent"), &args, Some(Duration::from_secs(1))), SetupOutcome::SpawnFailed(_)));
    fs::remove_dir_all(dir).unwrap();
}

/// The fixture lock is held shared across the fork, so no test thread is
/// writing an executable a forked child could inherit.
fn run(launcher: &Path, args: &[OsString], wait: Option<Duration>) -> SetupOutcome {
    let _fork = forking();
    run_setup(launcher, args, wait)
}

#[test]
fn only_a_successful_setup_completed() {
    use super::SetupOutcome::*;
    assert!(setup_completed(&Exited(Some(0))));
    for outcome in [Exited(Some(1)), Exited(None), TimedOut, SpawnFailed(std::io::ErrorKind::NotFound)] {
        assert!(!setup_completed(&outcome), "{outcome:?} is not a completed setup");
    }
}

#[test]
fn only_a_setup_process_may_run_without_the_desktop_bridge() {
    assert!(binds_desktop(false, true) && binds_desktop(true, true), "a display is always bound");
    assert!(binds_desktop(false, false), "an application launch with no display still fails at the bridge");
    assert!(!binds_desktop(true, false), "machine setup has no session display");
}

#[test]
fn an_unbounded_setup_wait_returns_at_exit() {
    let dir = session("unbounded");
    let script = dir.join("launcher");
    write_executable(&script, "#!/bin/sh\nsleep 0.2\nexit 0\n");
    assert_eq!(run(&script, &setup_arguments(&launch_args()).unwrap(), None), SetupOutcome::Exited(Some(0)));
    fs::remove_dir_all(dir).unwrap();
}
