// Send-path test manifest.
// - `common`: target builders, control encoders, phase-recording `MessageIo`.
// - `batch`: `sendmmsg` per-entry division and the Linux entry cap.
// - `phases`: single-message ordering and target classification.
// - `vsock`: AF_VSOCK destination and transport answers.
// - `unix_scm`: AF_UNIX SCM_RIGHTS pinning across payload failure and fd reuse.
// - `family_ancillary`: WHICH ancillary rule each family runs, and its
//   destination and out-of-band answers.
// - `unix_dgram_pair`: a datagram socketpair end and a supplied destination.
// - `stream_source`: AF_UNIX stream writev copies one admitted record at a time.

mod common;
mod batch;
mod phases;
mod vsock;
mod unix_scm;
mod family_ancillary;
mod unix_dgram_pair;
mod sndflow;
mod stream_source;
