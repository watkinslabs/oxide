//! Binding-owned writes preserve the live shared snapshot on lease reuse.
use super::*;
use crate::nt_gdi::client::{ClientBinding,ClientError};
use crate::nt_gdi::lifecycle::ClientGate;
impl Projection for ClientBinding {
    type Error=ClientError;
    type Gate=ClientGate;
    fn initialize(&self,gate:&ClientGate,dc:u32,pid:u16,state:TextState)->Result<(),ClientError>{self.publish_dc_state(gate,dc,pid,state)}
    fn geometry(&self,dc:u32,width:i32,height:i32)->Result<(),ClientError>{self.update_dc_dimensions(dc,width,height)}
}
