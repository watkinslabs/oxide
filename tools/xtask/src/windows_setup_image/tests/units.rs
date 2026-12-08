use super::*;

#[test]
fn the_capture_waits_for_setup_without_requiring_it() {
    let service = service_text();
    assert!(service.contains("Wants=oxide-windows-setup.service\nAfter=oxide-windows-setup.service\n"));
    assert!(!service.contains("Requires="), "a failed setup must still reach the script");
    assert!(target_text().contains(&format!("Wants={MARK_SERVICE} {SERVICE}")));
    assert!(mark_text().contains("Before=oxide-windows-setup.service"));
}

#[test]
fn the_script_stops_both_registry_owners_before_archiving_every_output() {
    let script = script_text();
    let stop = script.find("systemctl stop oxide-windows-setup.service oxide-windows-registry.service").unwrap();
    let archive = script.find("tar --create --numeric-owner").unwrap();
    let done = script.find("> \"$share/DONE\"").unwrap();
    assert!(stop < archive && archive < done);
    for output in OUTPUTS { assert!(script[archive..].contains(output)); }
    assert!(script.contains("mount -t 9p") && script.contains(SHARE_TAG));
}

#[test]
fn the_script_keeps_the_setup_journal_before_reporting() {
    let script = script_text();
    let journal = script.find(&format!("-u oxide-windows-setup.service > \"$share/{SETUP_JOURNAL}\"")).unwrap();
    let done = script.find("> \"$share/DONE\"").unwrap();
    assert!(journal < done);
}

#[test]
fn the_debug_dropin_carries_only_a_plain_channel_spec() {
    assert_eq!(debug_dropin_text("+msi,fixme-all").as_deref(), Some("[Service]\nEnvironment=WINEDEBUG=+msi,fixme-all\n"));
    assert_eq!(debug_dropin_text(""), None);
    assert_eq!(debug_dropin_text("+msi\nExecStart=/bin/sh"), None);
    assert_eq!(debug_dropin_text("+msi \"x\""), None);
}
