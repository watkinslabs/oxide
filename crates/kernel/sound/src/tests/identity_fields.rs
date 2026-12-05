// Provenance: ALSA's snd_ctl_card_info / snd_pcm_info field widths and the
// NUL-padding userspace relies on when it prints a card name.

use super::*;

#[test]
fn identity_fields_truncate_to_the_alsa_widths() {
    let long = [b'x'; 200];
    let ident = CardIdentity::new(&long, &long, &long, &long, &long, &long, &long);
    assert_eq!(ident.id.len(), ID_WIDTH);
    assert_eq!(ident.name.len(), NAME_WIDTH);
    assert_eq!(ident.longname.len(), LONG_WIDTH);
    assert_eq!(ident.components.len(), COMPONENTS_WIDTH);
    assert!(ident.id.iter().all(|&b| b == b'x'));
}

#[test]
fn short_identity_fields_are_nul_padded_not_garbage() {
    let ident = CardIdentity::new(b"HDA", b"HDA Intel", b"HDA Intel PCH", b"HDA Intel PCH at 0xf000",
                                  b"Realtek ALC888", b"HDA:10ec0888", b"ALC888 Analog");
    assert_eq!(trim(&ident.id), b"HDA");
    assert_eq!(ident.id[3], 0);
    assert_eq!(trim(&ident.name), b"HDA Intel PCH");
    assert_eq!(trim(&ident.components), b"HDA:10ec0888");
}

#[test]
fn a_card_id_is_the_last_word_of_the_short_name() {
    assert_eq!(trim(&id_from_name(b"VirtIO SoundCard")), b"SoundCard");
    assert_eq!(trim(&id_from_name(b"HD-Audio Generic")), b"Generic");
    assert_eq!(trim(&id_from_name(b"HDA Intel PCH")), b"PCH");
    assert_eq!(trim(&id_from_name(b"Sound Blaster 16")), b"S16", "a leading digit takes the name's first letter");
    assert_eq!(trim(&id_from_name(b"USB-Audio")), b"USBAudio", "only letters and digits survive");
    assert_eq!(trim(&id_from_name(b"An Extremely-Long-Card-Name-Word")), b"ExtremelyLongCa", "at most 15 bytes");
}

#[test]
fn the_pcm_id_defaults_to_the_pcm_name() {
    let ident = CardIdentity::new(b"Generic", b"HDA-Intel", b"HD-Audio Generic", b"HDA", b"", b"", b"Generic Analog");
    assert_eq!(trim(&ident.pcm_id), b"Generic Analog");
    let ident = ident.with_pcm_id(b"virtio-snd");
    assert_eq!(trim(&ident.pcm_id), b"virtio-snd");
    assert_eq!(trim(&ident.pcm_name), b"Generic Analog");
}
