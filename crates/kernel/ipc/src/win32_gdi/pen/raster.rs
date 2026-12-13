//! Stroke coverage consumes the canonical lease-aware raster target; 31fk§8.
use super::{GdiManager,GdiError,Pen,PS_NULL,PS_SOLID,PS_INSIDEFRAME,coverage,wide};
use crate::win32_window::{PaintRegion,WindowRect};
use crate::win32_gdi::{Rect, BrushStyle, SharedDcColors, brush::{Fill, StoredFill}};
use crate::win32_gdi::dc_lease::DcRaster;
use crate::win32_gdi::blt::rop2;
#[cfg(test)]
const RGB:u32=0xffffff;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct PenRasterState {
    pub position:(i32,i32),pub origin:(i64,i64),pub rop:u16,pub clockwise:bool,
    /// Logical COLORREFs until the selected objects are realized for drawing.
    pub text_color:u32, pub brush_origin:(i32,i32),
    pub pen_color:u32,pub brush_color:u32,pub background:u32,pub opaque:bool,
}
impl PenRasterState {
    fn device_point(self,point:(i32,i32))->Result<(i32,i32),GdiError>{
        let x=i32::try_from(i64::from(point.0).checked_add(self.origin.0).ok_or(GdiError::InvalidDimensions)?).map_err(|_|GdiError::InvalidDimensions)?;
        let y=i32::try_from(i64::from(point.1).checked_add(self.origin.1).ok_or(GdiError::InvalidDimensions)?).map_err(|_|GdiError::InvalidDimensions)?;
        Ok((x,y))
    }
}
impl GdiManager {
    /// Unbound DC defaults; bound callers supply admitted shared attributes. # C: O(DCs)
    pub fn pen_raster_state(&self,dc:u32)->Result<PenRasterState,GdiError>{
        let state=&self.dcs.iter().find(|(id,_)|*id==dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        let text=self.text_state(dc)?.attributes;
        Ok(PenRasterState{position:text.current_position,origin:(0,0),rop:state.attr.page.rop_mode as u16,clockwise:state.attr.page.arc_direction==crate::win32_gdi::AD_CLOCKWISE,
            text_color:text.foreground,brush_origin:(0,0),
            pen_color:state.dc_pen_color,brush_color:state.dc_brush_color,
            background:text.background,opaque:text.background_mode==2})
    }
    /// LineTo consumes logical points. Paths already record their own mapping.
    /// Keep the current position in logical units after a successful stroke.
    /// # C: O(DCs + pens + clipped span)
    pub fn logical_line_to(&mut self,dc:u32,end:(i32,i32),shared:Option<PenRasterState>)->Result<(),GdiError>{
        if self.path_recording(dc)? { return self.pen_line_to(dc,end,shared); }
        let mut state=shared.unwrap_or(self.pen_raster_state(dc)?);
        let map=crate::win32_gdi::RasterMap::new(self.dc_attr(dc)?,None).ok_or(GdiError::InvalidDimensions)?;
        state.position=map.point(state.position.0,state.position.1).ok_or(GdiError::InvalidDimensions)?;
        let device_end=map.point(end.0,end.1).ok_or(GdiError::InvalidDimensions)?;
        self.pen_line_to(dc,device_end,Some(state))?;
        if shared.is_none(){self.set_text_position(dc,end)?;}
        Ok(())
    }

    /// Endpoint position commits only after successful drawing; shared callers own their copyout.
    /// # C: O(DCs + pens + visible major-axis span)
    pub fn pen_line_to(&mut self,dc:u32,end:(i32,i32),shared:Option<PenRasterState>)->Result<(),GdiError>{
        // An open path records the segment instead of rasterizing it.
        if self.path_recording(dc)? { self.path_line_to(dc,end.0,end.1)?; return self.set_text_position_without_path(dc,end).map(|_|()); }
        let state=shared.unwrap_or(self.pen_raster_state(dc)?);
        let start=state.device_point(state.position)?;let device_end=state.device_point(end)?;
        // The run's bounds are added whatever the stroke itself achieves.
        let drawn=self.stroke_line(dc,state,start,device_end);
        self.accumulate_line_bounds(dc,state,&[start,device_end])?;
        drawn?;
        if shared.is_none(){self.set_text_position(dc,end)?;}
        Ok(())
    }
    fn stroke_line(&mut self,dc:u32,state:PenRasterState,start:(i32,i32),end:(i32,i32))->Result<(),GdiError>{
        let (pen,state,ink)=self.stroke_pen(dc,state)?;
        let plan=self.wide_plan(dc,&pen)?;
        let mut target=self.raster_dc(dc)?;
        let ink = ink.into_stored(&target);
        if let Some(plan)=plan{return paint_wide(&mut target,&ink,state,plan,&[start,end],false);}
        stroke(&mut target,&pen,&ink,state,start,end,0)
    }
    /// The wide stroke the selected pen draws in this context, if it is wide. # C: O(DCs)
    fn wide_plan(&self,dc:u32,pen:&Pen)->Result<Option<wide::WideStroke>,GdiError>{
        if pen.style==PS_NULL{return Ok(None);}
        let attr=self.dc_attr(dc)?;
        Ok(wide::plan(pen,wide::device_width(&attr,pen.width),attr.page.miter_limit))
    }
    /// Add a stroked run's reach, clipped to the visible raster, to the DC's
    /// accumulated bounds. # C: O(DCs + pens + N_points)
    pub(crate) fn accumulate_line_bounds(&mut self,dc:u32,state:PenRasterState,points:&[(i32,i32)])->Result<(),GdiError>{
        let index=self.dcs.iter().position(|(id,_)|*id==dc).ok_or(GdiError::NoSuchObject)?;
        let pen=self.pen_description(self.dcs[index].1.pen,state.pen_color)?;
        let reach=super::bounds::pen_reach(&pen.log,super::bounds::device_width(&pen.log,pen.style==PS_NULL));
        self.add_clipped_bounds(dc,super::bounds::line_run_bounds(reach,points))
    }
    /// Rectangle never changes current position. # C: O(DCs + objects + clipped area)
    pub fn pen_rectangle(&mut self,dc:u32,rect:Rect,shared:Option<PenRasterState>)->Result<(),GdiError>{
        // An open path records one closed figure instead of rasterizing the rectangle.
        if self.path_recording(dc)? {self.path_rectangle(dc,rect.left,rect.top,rect.right,rect.bottom)?;return Ok(());}
        let state=shared.unwrap_or(self.pen_raster_state(dc)?);
        let (pen,stroke_state,ink)=self.stroke_pen(dc,state)?;
        let brush=self.solid_foreground(dc,state)?;
        let state=stroke_state;
        let plan=self.wide_plan(dc,&pen)?;
        let (left,top)=state.device_point((rect.left,rect.top))?;
        let (right,bottom)=state.device_point((rect.right,rect.bottom))?;
        let rect=Rect{left,top,right,bottom};
        let (left,right)=(rect.left.min(rect.right),rect.left.max(rect.right));
        let (top,bottom)=(rect.top.min(rect.bottom),rect.top.max(rect.bottom));
        if left==right||top==bottom{return Ok(());}
        // The outline's corner pixels, widened by the pen's reach, are the bounds.
        let corners=if state.clockwise{[(right-1,bottom-1),(left,bottom-1),(left,top),(right-1,top)]}
            else{[(right-1,top),(left,top),(left,bottom-1),(right-1,bottom-1)]};
        self.accumulate_line_bounds(dc,state,&corners)?;
        let mut target=self.raster_dc(dc)?;
        let ink = ink.into_stored(&target);
        if let Some(plan)=plan{return wide_rectangle(&mut target,&pen,&ink,state,plan,brush,Rect{left,top,right,bottom});}
        let (right,bottom)=(right-1,bottom-1);
        let points=corners;
        let mut phase=0;
        for index in 0..4 {let a=points[index];let b=points[(index+1)%4];
            stroke(&mut target,&pen,&ink,state,a,b,phase)?;
            phase+=(i64::from(a.0)-i64::from(b.0)).abs().max((i64::from(a.1)-i64::from(b.1)).abs()) as u64;
        }
        if let BrushStyle::Solid(color)=brush {
            let inset=i32::from(pen.style!=PS_NULL);let clip=target.bounds();
            let (right,bottom)=if pen.style==PS_NULL{(right+1,bottom+1)}else{(right,bottom)};
            for y in (top+inset).max(clip.top)..bottom.min(clip.bottom){
                for x in (left+inset).max(clip.left)..right.min(clip.right){target.update_stored(x,y,|old|rop2(state.rop,color,old));}
            }
        }
        Ok(())
    }
    /// Stroke a point run with the selected pen, keeping one dash phase across
    /// the whole run and closing it back to the first point when asked.
    /// # C: O(DCs + objects + clipped major-axis span)
    pub fn pen_polyline(&mut self,dc:u32,points:&[(i32,i32)],close:bool,shared:Option<PenRasterState>)->Result<(),GdiError>{
        if points.len()<2 {return Ok(());}
        let state=shared.unwrap_or(self.pen_raster_state(dc)?);
        let (pen,state,ink)=self.stroke_pen(dc,state)?;
        let plan=self.wide_plan(dc,&pen)?;
        let mut target=self.raster_dc(dc)?;
        let ink = ink.into_stored(&target);
        for point in points {state.device_point(*point)?;}
        if let Some(plan)=plan{
            let mut device=alloc::vec::Vec::new();
            device.try_reserve_exact(points.len()).map_err(|_|GdiError::HandleLimit)?;
            for point in points {device.push(state.device_point(*point)?);}
            return paint_wide(&mut target,&ink,state,plan,&device,close);
        }
        let segments=if close{points.len()}else{points.len()-1};
        let mut phase=0;
        for index in 0..segments {
            let a=state.device_point(points[index])?;let b=state.device_point(points[(index+1)%points.len()])?;
            stroke(&mut target,&pen,&ink,state,a,b,phase)?;
            phase+=(i64::from(a.0)-i64::from(b.0)).abs().max((i64::from(a.1)-i64::from(b.1)).abs()) as u64;
        }
        Ok(())
    }

    /// Fill the interior of one closed point run with the selected brush.
    /// A null brush paints nothing. # C: O(DCs + objects + clipped area)
    pub fn brush_polygon(&mut self,dc:u32,points:&[crate::win32_gdi::Point],mode:u32,shared:Option<PenRasterState>)->Result<(),GdiError>{
        if self.path_recording(dc)? { return Ok(()); }
        let state=shared.unwrap_or(self.pen_raster_state(dc)?);
        let BrushStyle::Solid(color)=self.solid_foreground(dc,state)? else {return Ok(());};
        let mut mapped=alloc::vec::Vec::new();
        if state.origin!=(0,0){
            mapped.try_reserve_exact(points.len()).map_err(|_|GdiError::HandleLimit)?;
            for point in points {let(x,y)=state.device_point((point.x,point.y))?;mapped.push(crate::win32_gdi::Point{x,y});}
        }
        let points=if state.origin==(0,0){points}else{&mapped};
        let mut target=self.raster_dc(dc)?;
        let clip=target.bounds();
        crate::win32_gdi::draw::fill_polygon(points,clip,mode,|x,y|{target.update_stored(x,y,|old|rop2(state.rop,color,old));})
    }

    /// The selected pen as this destination draws it: its colour and the
    /// opaque dash gaps beside it resolved for the destination's depth
    /// (`bitmap/pixel_color.rs`). # C: O(DCs + pens + bitmaps + pattern pixels + palette)
    fn stroke_pen(&self,dc:u32,state:PenRasterState)->Result<(Pen,PenRasterState,Fill),GdiError>{
        if !(1..=16).contains(&state.rop){return Err(GdiError::InvalidDimensions);}
        let dc_state=&self.dcs.iter().find(|(id,_)|*id==dc).ok_or(GdiError::NoSuchObject)?.1;
        dc_state.ensure_active()?;
        let (pen, brush) = self.pen_and_brush(dc_state.pen, state.pen_color)?;
        let colorref = match self.stock_description(dc_state.pen) {
            Some(super::StockDescription::Pen(stock)) if stock.dc_color => state.pen_color,
            _ => pen.log.color,
        };
        let color = self.foreground_colorref(dc, colorref, state.background);
        let rgb = self.dc_rgb(dc, colorref);
        let bg = self.dc_rgb(dc, state.background);
        let background = self.dc_background(dc, rgb, bg);
        let colors = SharedDcColors { brush: state.brush_color, text: state.text_color,
            background: state.background, background_mode: if state.opaque { 2 } else { 1 },
            brush_origin: state.brush_origin };
        let ink = match brush {
            super::PenBrush::Solid => Fill::Stored { raw: self.foreground_pixel(dc, color, bg), color: rgb },
            super::PenBrush::Hatch(style) => self.realize_fill(dc,
                BrushStyle::Hatch { style: *style, color: rgb }, None, colors)?,
            super::PenBrush::Pattern(pattern) => self.realize_fill(dc, BrushStyle::Pattern, Some(pattern), colors)?,
        };
        Ok((pen,PenRasterState{background,..state},ink))
    }
    /// The selected brush with a solid colour resolved as this destination's
    /// drawing foreground. # C: O(DCs + brushes + bitmaps)
    fn solid_foreground(&self,dc:u32,state:PenRasterState)->Result<BrushStyle,GdiError>{
        let dc_state=&self.dcs.iter().find(|(id,_)|*id==dc).ok_or(GdiError::NoSuchObject)?.1;
        let handle=dc_state.brush.unwrap_or(self.stock_object(0).ok_or(GdiError::NoSuchObject)?.handle);
        Ok(match self.brush_style(handle,state.brush_color)? {
            BrushStyle::Solid(_)=>BrushStyle::Solid(self.foreground_pixel(dc,self.solid_color(dc,handle,state.brush_color,state.background)?,self.dc_rgb(dc,state.background))),other=>other})
    }
}
/// Paint one wide stroke's coverage once with the pen colour. # C: O(N_points * region rectangles + area)
fn paint_wide(target:&mut DcRaster<'_>,ink:&StoredFill,state:PenRasterState,plan:wide::WideStroke,points:&[(i32,i32)],close:bool)->Result<(),GdiError>{
    let region=wide::wide_lines(plan,points,close,window_rect(target.bounds()))?;
    paint_region(target,&region,state,ink);Ok(())
}
/// A wide-pen rectangle: an inside-frame pen shrinks the frame to keep its
/// stroke within the bounds, the brush fills the frame's interior the outline
/// does not cover, and the outline is painted over it. # C: O(region rectangles + area)
fn wide_rectangle(target:&mut DcRaster<'_>,pen:&Pen,ink:&StoredFill,state:PenRasterState,plan:wide::WideStroke,brush:BrushStyle,rect:Rect)->Result<(),GdiError>{
    let width=plan.width;
    let mut rect=rect;
    if pen.style==PS_INSIDEFRAME{rect.left+=width/2;rect.top+=width/2;rect.right-=(width-1)/2;rect.bottom-=(width-1)/2;}
    let (right,bottom)=(rect.right-1,rect.bottom-1);
    let points=if state.clockwise{[(right,bottom),(rect.left,bottom),(rect.left,rect.top),(right,rect.top)]}
        else{[(right,rect.top),(rect.left,rect.top),(rect.left,bottom),(right,bottom)]};
    let outline=wide::wide_lines(plan,&points,true,window_rect(target.bounds()))?;
    if let BrushStyle::Solid(color)=brush{
        if rect.left<right&&rect.top<bottom{
            let mut interior=PaintRegion::from_rect(WindowRect{left:rect.left,top:rect.top,right,bottom}).map_err(|_|GdiError::HandleLimit)?;
            interior.subtract(&outline).map_err(|_|GdiError::HandleLimit)?;
            paint_region(target,&interior,state,&StoredFill::solid(color));
        }
    }
    paint_region(target,&outline,state,ink);Ok(())
}
fn window_rect(rect:Rect)->WindowRect{WindowRect{left:rect.left,top:rect.top,right:rect.right,bottom:rect.bottom}}
fn paint_region(target:&mut DcRaster<'_>,region:&PaintRegion,state:PenRasterState,ink:&StoredFill){
    let clip=target.bounds();
    for rect in region.rects(){
        for y in rect.top.max(clip.top)..rect.bottom.min(clip.bottom){
            for x in rect.left.max(clip.left)..rect.right.min(clip.right) {
                if let Some(color) = ink.at(x,y) { target.update_stored(x,y,|old|rop2(state.rop,color,old)); }
            }
        }
    }
}
fn stroke(target:&mut DcRaster<'_>,pen:&Pen,ink:&StoredFill,state:PenRasterState,start:(i32,i32),end:(i32,i32),phase:u64)->Result<(),GdiError>{
    if pen.style==PS_NULL{return Ok(());}
    // Extended pens leave dash gaps untouched, even in opaque hatch mode.
    let gap = (state.opaque && !pen.log.ext).then(|| target.pixel_value(state.background));
    coverage::line(start,end,target.bounds(),|x,y,step|{
        let foreground=dash_on(pen,phase+step);
        let value = if foreground { ink.at(x,y) } else { gap };
        if let Some(color) = value { target.update_stored(x,y,|old|rop2(state.rop,color,old)); }
        Ok(())
    })
}
fn dash_on(pen:&Pen,step:u64)->bool{
    if pen.pattern.count!=0 {return pen.pattern.covers(step);}
    let pattern:&[u64]=match pen.style{PS_SOLID|PS_INSIDEFRAME=>return true,1=>&[18,6],2=>&[3,3],
        3=>&[9,6,3,6],4=>&[9,3,3,3,3,3],_=>return false};
    let mut phase=step%pattern.iter().sum::<u64>();
    for (index,length) in pattern.iter().enumerate(){if phase<*length{return index%2==0;}phase-=length;}
    false
}

#[cfg(test)]
#[path="tests/raster.rs"]
mod tests;
