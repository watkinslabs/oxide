//! Module manifest: service registers the backend; context enters it for text; measure/query/nonclient run and finish their queries; query_trace names refused font queries; face realizes a face's metrics into the realized-face table.
mod service;
mod context;
mod measure;
mod measure_trace;
mod query;
mod query_trace;
mod nonclient;
mod face;
pub(crate) use nonclient::{begin_nonclient_at, begin_system_metric};
pub(crate) use service::{dispatch, has_font_backend};
pub(crate) use context::{begin, begin_kernel_text};
pub(crate) use measure::begin_measure;
pub(crate) use measure_trace::refused as measure_refused;
pub(crate) use query_trace::snapshot_refused as query_snapshot_refused;
pub(crate) use query::begin_query_in;
pub(crate) use query::glyph_outline;
pub(crate) use face::{realize_face, menu_metrics_for_current, dialog_char_size};
