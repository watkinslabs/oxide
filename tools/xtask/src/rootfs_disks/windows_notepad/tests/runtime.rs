//! The runtime layout's units, presets and enablement agree, and the account
//! endpoint is the one the kernel connects to.
use super::*;

fn install_target(text: &str) -> Option<&str> {
    text.split("[Install]").nth(1)?.lines().find_map(|line| line.strip_prefix("WantedBy="))
}

/// Each preset-enabled unit names, in its own [Install] section, the target
/// whose `.wants` link the dev staging writes for it.
#[test]
fn every_enabled_unit_installs_where_its_preset_links_it() {
    let texts = [
        (Scope::System, machine::REGISTRY_SOCKET_UNIT, machine::socket_text()),
        (Scope::System, machine::SETUP_UNIT, machine::setup_text()),
        (Scope::User, ACCOUNT_REGISTRY_SOCKET_UNIT, account_socket_text()),
        (Scope::User, SESSION_DESKTOP_UNIT, session_desktop_text()),
    ];
    assert_eq!(ENABLED.len(), texts.len());
    for ((scope, unit, target), (text_scope, text_unit, text)) in ENABLED.iter().zip(texts) {
        assert_eq!((*scope, *unit), (text_scope, text_unit));
        assert_eq!(install_target(text), Some(*target), "{unit}");
    }
    assert_eq!(preset_text(Scope::System), "enable oxide-windows-registry.socket\nenable oxide-windows-setup.service\n");
    assert_eq!(preset_text(Scope::User), "enable oxide-windows-registry.socket\nenable oxide-windows-desktop.service\n");
    let links = enablement_links();
    assert!(links.contains(&("/etc/systemd/system/multi-user.target.wants/oxide-windows-setup.service".into(), "/usr/lib/systemd/system/oxide-windows-setup.service".into())));
    assert!(links.contains(&("/etc/systemd/user/graphical-session.target.wants/oxide-windows-desktop.service".into(), "/usr/lib/systemd/user/oxide-windows-desktop.service".into())));
    // The compose applies `*-oxide-*.preset` system policy files by name.
    assert!(SYSTEM_PRESET.rsplit('/').next().unwrap().contains("-oxide-") && SYSTEM_PRESET.ends_with(".preset"));
}

/// The account endpoint the units listen on is the one the kernel
/// connects an account's parentless start to.
#[test]
fn account_registry_units_listen_where_the_kernel_connects() {
    let mut out = [0u8; 64];
    let len = winlayout::account_registry_socket(1000, &mut out);
    let expected = std::str::from_utf8(&out[..len]).unwrap();
    assert_eq!(expected, format!("/run/user/1000/{}", winlayout::ACCOUNT_REGISTRY_SOCKET));
    assert!(account_socket_text().contains(&format!("ListenStream=%t/{}\n", winlayout::ACCOUNT_REGISTRY_SOCKET)));
    assert!(account_service_text().contains("ExecStart=/usr/local/bin/registryd %t/oxide/registry.sock %S/oxide/registry.db\n"));
}

/// One display owner per graphical session runs the staged owner.
#[test]
fn the_session_desktop_owner_starts_with_the_graphical_session() {
    let text = session_desktop_text();
    assert!(text.contains(&format!("ExecStart={SESSION_DESKTOP_BIN}\n")));
    assert!(text.contains("WantedBy=graphical-session.target\n") && text.contains("PartOf=graphical-session.target\n"));
    // Active means bound: a start ordered after the unit has a display.
    assert!(text.contains("[Service]\nType=notify\n"));
}

/// The owned directories come parents first, so each writer creates a
/// parent before its children.
#[test]
fn owned_directories_precede_their_children() {
    for (at, dir) in OWNED_DIRS.iter().enumerate() {
        for later in &OWNED_DIRS[at + 1..] { assert!(!dir.starts_with(&format!("{later}/")), "{dir} before its parent {later}"); }
    }
    assert_eq!(&OWNED_DIRS[..3], ["/windows", "/windows/c", "/windows/c/windows"]);
}
