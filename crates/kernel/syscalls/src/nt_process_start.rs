//! Module manifest: decisions of a parentless process start (`31e§5`),
//! ungated so they run hosted. `environment` builds the native side's Unix
//! environment and the PEB's Windows block; `command_line` the image name and
//! command line from argv. Only the x86-64 exec door consumes them; the
//! module is declared for x86-64 and hosted tests.

#[path = "nt_process_start/environment.rs"]
pub mod environment;
#[path = "nt_process_start/command_line.rs"]
pub mod command_line;

#[cfg(test)]
#[path = "tests/nt_process_start/environment.rs"]
mod environment_tests;
#[cfg(test)]
#[path = "tests/nt_process_start/command_line.rs"]
mod command_line_tests;
