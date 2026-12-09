//! Module manifest: service registers the backend; context enters it for text; measure/query/nonclient run and finish their queries; face realizes a face's metrics into the realized-face table.
mod service;
mod context;
mod measure;
mod measure_trace;
mod query;
mod nonclient;
mod face;
pub(crate) use nonclient::{begin_nonclient_at, begin_system_metric};
pub(crate) use service::{dispatch, has_font_backend};
pub(crate) use context::{begin, begin_kernel_text};
pub(crate) use measure::begin_measure;
pub(crate) use measure_trace::refused as measure_refused;
pub(crate) use query::{begin_query, begin_query_in};
pub(crate) use face::{realize_face, menu_metrics_for_current, dialog_char_size};
