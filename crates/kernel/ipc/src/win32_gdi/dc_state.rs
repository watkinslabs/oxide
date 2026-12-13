//! Device-context state services on the canonical GDI owner; 31fk§8.
//!
//! Module manifest:
//! - `save`: the save/restore stack and the state each level carries.
//! - `attrs`: attribute reads and writes the state ordinals project.
//! - `print`: document and page job results the null print driver reports.
//! - `client_obj`: opaque client-owned object handles.

use super::{GdiError, GdiManager, DcAttr, TextAttributes};

#[path = "dc_state/save.rs"]
mod save;
pub use save::SavedDc;
#[path = "dc_state/drawing.rs"]
mod drawing;
pub use drawing::SavedDrawing;
#[path = "dc_state/attrs.rs"]
mod attrs;
pub use attrs::GDI_ERROR;
#[path = "dc_state/print.rs"]
mod print;
pub use print::{SP_ERROR, START_PAGE_RESULT, JOB_RESULT, INIT_SPOOL_RESULT, SPOOL_MESSAGE_RESULT, EXT_ESCAPE_RESULT};
#[path = "dc_state/client_obj.rs"]
mod client_obj;

/// What a device context draws on. The kind is the handle's extended object
/// type, fixed at creation (`DcKind::handle_type`, `GdiManager::dc_kind`);
/// no other field records it. It decides bitmap selection, compatible-bitmap
/// shape and the object type the client table publishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DcKind { Display, Memory, EnhMetafile }
