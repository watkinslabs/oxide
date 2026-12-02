//! A desktop with no display is served by the null display driver: a window
//! control it receives completes having shown nothing, while an ended
//! connection still fails the control.
use crate::nt_compositor::TransportError;
use super::{shown, Shown};

#[test]
fn null_display_driver_accepts_a_control_and_shows_nothing() {
    assert_eq!(shown(Err(TransportError::NoDisplay)), Ok(Shown::NullDriver));
    assert_eq!(shown(Ok(())), Ok(Shown::Displayed));
}

#[test]
fn an_ended_or_refused_display_still_fails_the_control() {
    for error in [TransportError::Disconnected, TransportError::Timeout, TransportError::Invalid, TransportError::Full] {
        assert_eq!(shown(Err(error)), Err(error));
        assert!(!error.null_driver());
    }
}
