// Provenance: Linux virtio sound card naming — driver "virtio-snd", short
// name "VirtIO SoundCard", long name "VirtIO SoundCard at <bus>/<parent>/
// <device>", card id derived from the short name's last word, PCM device N
// named "VirtIO PCM N" with id "virtio-snd", mixer name and components empty.

use super::*;

fn s(field: &[u8]) -> &[u8] { let n = field.iter().position(|&b| b == 0).unwrap_or(field.len()); &field[..n] }

#[test]
fn the_card_reports_linux_virtio_sound_names() {
    assert_eq!(longname(None, "platform0", "virtio2"), "VirtIO SoundCard at platform0/virtio2");
    let ln = longname(Some("pci"), "0000:00:04.0", "virtio2");
    assert_eq!(ln, "VirtIO SoundCard at pci/0000:00:04.0/virtio2");
    let ident = card(ln.as_bytes());
    assert_eq!(s(&ident.driver), b"virtio-snd");
    assert_eq!(s(&ident.name), b"VirtIO SoundCard");
    assert_eq!(s(&ident.id), b"SoundCard");
    assert_eq!(s(&ident.longname), ln.as_bytes());
    assert_eq!(s(&ident.mixername), b"");
    assert_eq!(s(&ident.components), b"");
    assert_eq!(s(&ident.pcm_name), b"VirtIO PCM 0");
    assert_eq!(s(&ident.pcm_id), b"virtio-snd");
}
