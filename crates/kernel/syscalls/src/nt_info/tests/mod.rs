// Module manifest: hosted tests of the information-class tables.
//   coverage — every reference class has a decided contract, per service
//   ordering — the shared check order and handle admission order
//   tables   — per-class contracts the services depend on
//   layouts  — record encoders
#[path = "coverage.rs"] mod coverage;
#[path = "ordering.rs"] mod ordering;
#[path = "tables.rs"] mod tables;
#[path = "layouts.rs"] mod layouts;
