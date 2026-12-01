#[path = "../src/init_image.rs"]
mod init_image;
use init_image::select;

#[test]
fn configured_image_precedes_installed_init() {
    let mut calls = 0;
    let (path, image) = select(Some(b"/probe"), |path| {
        calls += 1;
        assert_eq!(path, b"/probe");
        Some(7)
    }).unwrap();
    assert_eq!((path, image, calls), (b"/probe".as_slice(), 7, 1));
}

#[test]
fn missing_override_visits_each_fallback_in_order() {
    let mut calls = Vec::new();
    let selected = select(Some(b"/missing"), |path| {
        calls.push(path.to_vec());
        (path == b"/sbin/init").then_some(9)
    });
    assert_eq!(selected, Some((b"/sbin/init".as_slice(), 9)));
    assert_eq!(calls, [b"/missing".as_slice(), b"/init", b"/lib/systemd/systemd", b"/sbin/init"]);
}

#[test]
fn default_uses_first_installed_image_and_reports_empty_root() {
    assert_eq!(select(None, |_| Some(1)), Some((b"/init".as_slice(), 1)));
    assert_eq!(select(None, |_| None::<u8>), None);
}
