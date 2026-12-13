//! Lifetime-gated shared-state admission and canonical raster invocation.
use super::super::*;
use ipc::win32_gdi::{EmfPrimitive,Rect,GdiError,GdiManager,PenRasterState,Point,POLYLINE_TO,POLY_BEZIER,POLY_BEZIER_TO};

/// # C: O(processes + objects + clipped major-axis span)
pub(crate) fn pen_line_for_current(dc:u64,x:i32,y:i32)->u64{
    if let Some(ok) = dc_state::record_emf(dc, EmfPrimitive::LineTo(Point { x, y })) { return u64::from(ok); }
    draw(dc,Some((x,y)),|state,dc,shared|state.logical_line_to(dc,(x,y),shared))
}
/// # C: O(processes + objects + clipped area)
pub(crate) fn pen_rectangle_for_current(dc:u64,rect:Rect)->u64{
    if let Some(ok) = dc_state::record_emf(dc, EmfPrimitive::Rectangle(rect)) { return u64::from(ok); }
    draw(dc,None,|state,dc,shared|state.rectangle_with_pen(dc,rect,shared))
}

/// Share the same DC snapshot as LineTo, including the brush origin.
/// # C: O(processes + points + clipped area + pattern pixels per run)
pub(crate) fn pen_runs_for_current(dc:u32,points:&[Point],counts:&[u32],function:u32)->u64 {
    let end = match function {
        POLYLINE_TO | POLY_BEZIER | POLY_BEZIER_TO => points.last().map(|p| (p.x,p.y)),
        _ => None,
    };
    draw(u64::from(dc),end,|state,dc,shared|state.poly_poly_draw_with_pen(dc,points,counts,function,shared))
}

fn draw(dc:u64,end:Option<(i32,i32)>,paint:impl FnOnce(&mut GdiManager,u32,Option<PenRasterState>)->Result<(),GdiError>)->u64{
    let Ok(dc)=u32::try_from(dc)else{return 0;};
    let Ok(_gate)=lifecycle::ClientGate::acquire_current()else{return 0;};
    let Ok((_,binding))=text::snapshot_binding(u64::from(dc))else{return 0;};
    let (shared,page)=if let Some(binding)=binding{
        let Ok(bytes)=binding.read_text_attr(dc)else{return 0;};
        let Ok(state)=super::shared::decode(&bytes,dc)else{return 0;};(Some(state),Some(ipc::win32_gdi::PageAttr::decode(&bytes)))
    }else{(None,None)};
    let Some(current)=sched::live::current()else{return 0;};
    let result={let mut entries=GDI.lock();
        let Some(entry)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&current.thread_group)))else{return 0;};
        if let Some(page)=page { if entry.state.load_page(dc,page).is_err(){return 0;} }
        paint(&mut entry.state,dc,shared)
    };
    if result.is_err(){return 0;}
    if let (Some(binding),Some(end))=(binding,end){if binding.set_text_position(dc,end).is_err(){return 0;}}
    1
}
