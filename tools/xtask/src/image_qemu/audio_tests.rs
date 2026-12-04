use super::*;

#[test]
fn unset_keeps_the_silent_backend() {
    assert_eq!(audiodev_from(None).as_deref(), Ok("none,id=snd0"));
    assert_eq!(audiodev_from(Some("")).as_deref(), Ok("none,id=snd0"));
}

#[test]
fn wav_records_to_an_absolute_host_path() {
    assert_eq!(audiodev_from(Some("wav:/home/x/out.wav")).as_deref(), Ok("wav,id=snd0,path=/home/x/out.wav"));
    assert_eq!(audiodev_from(Some("pipewire")).as_deref(), Ok("pipewire,id=snd0"));
    assert_eq!(audiodev_from(Some("pa")).as_deref(), Ok("pa,id=snd0"));
    for bad in ["wav:", "wav:out.wav", "wav:/x,id=evil", "alsa", "sdl"] { assert!(audiodev_from(Some(bad)).is_err(), "{bad}"); }
}
