use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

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
fn setup_runs_once_per_session_before_the_launch() {
    assert_eq!(decide(false), Step::RunSetup);
    assert_eq!(decide(true), Step::AlreadyBooted);
    let dir = session("once");
    let first = SessionBoot::acquire(&dir).unwrap();
    assert_eq!(first.step(), Step::RunSetup);
    first.mark_done().unwrap();
    drop(first);
    assert_eq!(SessionBoot::acquire(&dir).unwrap().step(), Step::AlreadyBooted);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_concurrent_launcher_waits_for_the_running_setup() {
    let dir = session("wait");
    let first = SessionBoot::acquire(&dir).unwrap();
    let waiter = { let dir = dir.clone(); std::thread::spawn(move || SessionBoot::acquire(&dir).unwrap().step()) };
    std::thread::sleep(Duration::from_millis(100));
    assert!(!waiter.is_finished(), "a second launcher must block while setup runs");
    first.mark_done().unwrap();
    drop(first);
    assert_eq!(waiter.join().unwrap(), Step::AlreadyBooted);
    fs::remove_dir_all(dir).unwrap();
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
    fs::write(&script, format!("#!/bin/sh\nprintf '%s %s' \"$WINEBOOTSTRAPMODE\" \"$1\" > {}\nexit 3\n", seen.display())).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let args = setup_arguments(&launch_args()).unwrap();
    assert_eq!(run_setup(&script, &args, Some(Duration::from_secs(10))), SetupOutcome::Exited(Some(3)));
    assert_eq!(fs::read_to_string(&seen).unwrap(), format!("1 {BOOT_FLAG}"));
    let slow = dir.join("slow");
    fs::write(&slow, "#!/bin/sh\nexec sleep 5\n").unwrap();
    fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(run_setup(&slow, &args, Some(Duration::from_millis(100))), SetupOutcome::TimedOut);
    assert!(matches!(run_setup(&dir.join("absent"), &args, Some(Duration::from_secs(1))), SetupOutcome::SpawnFailed(_)));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_a_completed_setup_records_the_session() {
    use super::SetupOutcome::*;
    assert!(records_session(&Exited(Some(0))));
    for outcome in [Exited(Some(1)), Exited(None), TimedOut, SpawnFailed(std::io::ErrorKind::NotFound)] {
        assert!(!records_session(&outcome), "{outcome:?} must leave the setup to run again");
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
    fs::write(&script, "#!/bin/sh
sleep 0.2
exit 0
").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(run_setup(&script, &setup_arguments(&launch_args()).unwrap(), None), SetupOutcome::Exited(Some(0)));
    fs::remove_dir_all(dir).unwrap();
}
