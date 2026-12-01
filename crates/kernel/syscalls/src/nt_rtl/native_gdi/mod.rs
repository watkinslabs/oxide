//! Module manifest: service registers the backend; context enters it for text; measure/query/nonclient/menu_cells run and finish their queries.
mod service;
mod context;
mod measure;
mod measure_trace;
mod query;
mod nonclient;
mod menu_cells;
pub(crate) use nonclient::{begin_nonclient_at, begin_system_metric};
pub(crate) use service::{dispatch, has_font_backend};
pub(crate) use context::{begin, begin_kernel_text};
pub(crate) use measure::begin_measure;
pub(crate) use measure_trace::refused as measure_refused;
pub(crate) use query::begin_query;
pub(crate) use menu_cells::begin_menu_cells;
