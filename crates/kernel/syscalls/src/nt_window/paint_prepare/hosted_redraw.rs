//! Production Erase lifetime; the redraw scan that calls it is not part of this fixture.
#[path="../redraw/erase.rs"]mod contract;
#[path="hosted_erase.rs"]pub(crate) mod erase;
