// Module manifest: `defkeymap` pins the compiled-in tables, `translate`
// drives key transitions through a private keyboard state, `ioctl` pins the
// KD* table/mode/LED semantics and error ordering.
mod defkeymap;
mod ioctl;
mod translate;
