//! The virtual GDI display has one output LUT shared by the process's windows.
//! Source bitmaps stay uncorrected. Only pixels handed to the desktop change.
use super::{DcKind, GdiError, GdiManager, Rect, Vec};

const LEVELS: usize = 256;
const CHANNEL_BYTES: usize = LEVELS * 2;
pub const GAMMA_BYTES: usize = CHANNEL_BYTES * 3;
const SCALE: u16 = 257;

#[derive(PartialEq)]
pub struct GammaRamp(Vec<u8>);

impl GammaRamp {
    /// Decode red, green and blue WORD tables. Limit displacement to half
    /// the intensity range. Non-monotonic intermediate values are legal.
    /// # C: O(levels)
    pub fn decode(bytes: Vec<u8>) -> Result<Self,GdiError> {
        if bytes.len() != GAMMA_BYTES { return Err(GdiError::InvalidDimensions); }
        for channel in bytes.chunks_exact(CHANNEL_BYTES) {
            let sample = |i:usize| u16::from_le_bytes([channel[2*i],channel[2*i+1]]);
            let (low,high) = (sample(0),sample(LEVELS-1));
            if low >= high { return Err(GdiError::InvalidDimensions); }
            for i in 0..LEVELS {
                let value = sample(i);
                if value < low || value > high || value.abs_diff(i as u16 * SCALE) > 128 * SCALE {
                    return Err(GdiError::InvalidDimensions);
                }
            }
        }
        Ok(Self(bytes))
    }

    /// # C: O(1)
    pub fn bgra(&self, [b,g,r,a]: [u8;4]) -> [u8;4] {
        let map = |channel:usize, value:u8| self.0[channel*CHANNEL_BYTES + 2*value as usize + 1];
        [map(2,b),map(1,g),map(0,r),a]
    }

    fn identity(&self) -> bool {
        self.0.chunks_exact(2).enumerate().all(|(i,p)| p == [i as u8,i as u8])
    }
}

impl GdiManager {
    fn validate_display(&self, dc:u32) -> Result<(),GdiError> {
        if self.dc_kind(dc)? != DcKind::Display { return Err(GdiError::InvalidDimensions); }
        self.dc_attr(dc).map(|_| ())
    }

    /// # C: O(1)
    pub fn output_gamma(&self) -> Option<&GammaRamp> { self.gamma.as_ref() }

    /// # C: O(DCs + levels)
    pub fn read_gamma(&self, dc:u32, out:&mut [u8]) -> Result<(),GdiError> {
        self.validate_display(dc)?;
        if out.len() != GAMMA_BYTES { return Err(GdiError::InvalidDimensions); }
        if let Some(ramp) = &self.gamma { out.copy_from_slice(&ramp.0); }
        else {
            for (i,pair) in out.chunks_exact_mut(2).enumerate() { pair.fill(i as u8); }
        }
        Ok(())
    }

    /// Repaint retained windows on a change, including when returning to
    /// the identity fast path. # C: O(DCs + levels)
    pub fn set_gamma(&mut self, dc:u32, ramp:GammaRamp) -> Result<(),GdiError> {
        self.validate_display(dc)?;
        let next = (!ramp.identity()).then_some(ramp);
        if self.gamma == next { return Ok(()); }
        self.gamma = next;
        for (handle,state) in &mut self.dcs {
            if state.lease.is_none() && DcKind::of_handle(*handle) == Some(DcKind::Display) {
                state.pending_output.record(Some(Rect { left:0, top:0, right:state.width, bottom:state.height }));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn malformed_ramps_and_memory_dcs_are_rejected() {
        let mut g = GdiManager::new();
        let dc = g.create_dc(1,1).unwrap();
        let mut data = vec![0;GAMMA_BYTES];
        assert!(g.read_gamma(dc,&mut data).is_err());
        assert!(GammaRamp::decode(Vec::new()).is_err());
        assert!(GammaRamp::decode(data.clone()).is_err());
        let display = g.create_display_dc(1,1).unwrap();
        g.read_gamma(display,&mut data).unwrap();
        let ramp = GammaRamp::decode(data.clone()).unwrap();
        assert_eq!(ramp.bgra([1,2,3,4]), [1,2,3,4]);
        assert!(g.set_gamma(dc,ramp).is_err());
        data[4..6].fill(255);
        assert!(GammaRamp::decode(data).is_err());
        assert!(g.output_gamma().is_none());
    }
}
