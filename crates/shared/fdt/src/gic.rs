//! Interrupt-controller node decode: the GIC programming model a node's
//! `compatible` names and its register frames, decoded with the parent bus's
//! cell widths.
//!
//! `reg` layout per binding: GICv2 model = `[distributor, cpu-interface, ...]`;
//! GICv3 model = `[distributor, redistributor region × #redistributor-regions,
//! ...]`. Frames past those (hypervisor/virtual CPU interface) are kept but
//! not interpreted here.

use crate::header::read_be_u32;
use crate::{contains_string, walk, Event, Flow};

/// GIC programming model selected by `compatible`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DtGicModel {
    /// Distributor + memory-mapped CPU interface.
    V2,
    /// Distributor + redistributors + system-register CPU interface.
    V3,
}

/// Compatibles that select the memory-mapped-CPU-interface model.
pub const GIC_V2_COMPATIBLES: &[&[u8]] = &[
    b"arm,gic-400", b"arm,arm11mp-gic", b"arm,arm1176jzf-devchip-gic", b"arm,cortex-a15-gic",
    b"arm,cortex-a9-gic", b"arm,cortex-a7-gic", b"qcom,msm-8660-qgic", b"qcom,msm-qgic2", b"arm,pl390",
];
/// Compatible that selects the redistributor model.
pub const GIC_V3_COMPATIBLE: &[u8] = b"arm,gic-v3";

/// `reg` tuples retained per node: distributor + eight redistributor regions.
pub const MAX_GIC_REGS: usize = 9;
/// Node nesting the decoder tracks; deeper nodes are skipped.
const MAX_DEPTH: usize = 16;
/// Spec defaults for a node that omits its cell-width properties.
const DEFAULT_ADDRESS_CELLS: u32 = 2;
const DEFAULT_SIZE_CELLS: u32 = 1;

/// One enabled GIC node.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DtGic {
    pub model: DtGicModel,
    /// `(base, size)` per `reg` tuple, in binding order.
    pub regs: [(u64, u64); MAX_GIC_REGS],
    pub nr_regs: usize,
    /// `#redistributor-regions`; 1 when absent.
    pub redist_regions: u32,
    /// `redistributor-stride`; 0 when absent (stride then follows the frame type).
    pub redist_stride: u64,
}

#[derive(Copy, Clone)]
struct Frame {
    /// Cell widths this node imposes on its children's `reg`.
    child_addr: u32,
    child_size: u32,
    model: Option<DtGicModel>,
    enabled: bool,
    gic: DtGic,
}

const EMPTY: DtGic = DtGic { model: DtGicModel::V2, regs: [(0, 0); MAX_GIC_REGS], nr_regs: 0,
    redist_regions: 1, redist_stride: 0 };
const FRAME: Frame = Frame { child_addr: DEFAULT_ADDRESS_CELLS, child_size: DEFAULT_SIZE_CELLS,
    model: None, enabled: true, gic: EMPTY };

fn cells(data: &[u8], count: u32) -> Option<u64> {
    if !(1..=2).contains(&count) || data.len() < count as usize * 4 { return None; }
    let mut value = 0u64;
    for cell in 0..count as usize { value = (value << 32) | read_be_u32(data, cell * 4).ok()? as u64; }
    Some(value)
}

fn model_of(compat: &[u8]) -> Option<DtGicModel> {
    if contains_string(compat, GIC_V3_COMPATIBLE) { return Some(DtGicModel::V3); }
    GIC_V2_COMPATIBLES.iter().any(|c| contains_string(compat, c)).then_some(DtGicModel::V2)
}

fn decode_reg(gic: &mut DtGic, data: &[u8], addr: u32, size: u32) {
    let stride = (addr + size) as usize * 4;
    if stride == 0 { return; }
    gic.nr_regs = 0;
    for tuple in data.chunks_exact(stride).take(MAX_GIC_REGS) {
        let (Some(base), Some(len)) = (cells(tuple, addr), cells(&tuple[addr as usize * 4..], size))
        else { return };
        gic.regs[gic.nr_regs] = (base, len);
        gic.nr_regs += 1;
    }
}

/// First enabled node whose `compatible` names a GIC model. A missing `status`
/// means enabled; any value other than `ok`/`okay` disables the node.
/// # C: O(struct_block_size)
pub fn gic_node(bytes: &[u8]) -> Option<DtGic> {
    let mut stack = [FRAME; MAX_DEPTH];
    let mut found = None;
    walk(bytes, |event| {
        match event {
            Event::BeginNode { depth, .. } => {
                if let Some(f) = stack.get_mut(depth as usize) { *f = FRAME; }
            }
            Event::Prop { name, data, depth } => {
                let d = depth as usize;
                if d >= MAX_DEPTH { return Flow::Continue; }
                let (pa, ps) = if d == 0 { (DEFAULT_ADDRESS_CELLS, DEFAULT_SIZE_CELLS) }
                    else { (stack[d - 1].child_addr, stack[d - 1].child_size) };
                let f = &mut stack[d];
                match name {
                    b"#address-cells" => f.child_addr = read_be_u32(data, 0).unwrap_or(0),
                    b"#size-cells" => f.child_size = read_be_u32(data, 0).unwrap_or(0),
                    b"compatible" => f.model = model_of(data),
                    b"status" => f.enabled = matches!(data.split(|b| *b == 0).next(), Some(b"okay" | b"ok")),
                    b"reg" => decode_reg(&mut f.gic, data, pa, ps),
                    b"#redistributor-regions" => f.gic.redist_regions = read_be_u32(data, 0).unwrap_or(1),
                    b"redistributor-stride" => f.gic.redist_stride = cells(data, (data.len() / 4) as u32).unwrap_or(0),
                    _ => {}
                }
            }
            Event::EndNode { depth } => {
                let Some(f) = stack.get(depth as usize) else { return Flow::Continue };
                if let (Some(model), true) = (f.model, f.enabled) {
                    if f.gic.nr_regs != 0 {
                        found = Some(DtGic { model, ..f.gic });
                        return Flow::Stop;
                    }
                }
            }
        }
        Flow::Continue
    }).ok()?;
    found
}

#[cfg(test)]
#[path = "tests/gic_tests.rs"]
mod tests;
