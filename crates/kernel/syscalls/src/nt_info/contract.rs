//! One class's contract and the check order every information service runs.
//!
//! Order per call: current-only refusal, length rule, null-buffer rule,
//! handle admission, record transfer, then the over-long `Fill` refusal,
//! which replaces whatever status the earlier steps produced.

use super::status::{ACCESS_VIOLATION, INFO_LENGTH_MISMATCH, INVALID_PARAMETER, SUCCESS};

/// How one class checks the caller's buffer length.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Length {
    /// Exactly `n`; otherwise LENGTH_MISMATCH with `n` reported.
    Exact(u32),
    /// Exactly `n`; otherwise LENGTH_MISMATCH before any length is reported.
    ExactEarly(u32),
    /// At least `n`; shorter reports `n`; longer transfers `n` then fails LENGTH_MISMATCH.
    Fill(u32),
    /// At least `n`; longer succeeds having transferred `n`.
    Minimum(u32),
    /// At most `n`; transfers and reports `length` bytes.
    Maximum(u32),
    /// Transfers `min(length, n)`; never a length error.
    Truncate(u32),
    /// Exactly `n`; otherwise INVALID_PARAMETER.
    ExactOrInvalid(u32),
    /// Short form `base` or long form `ext`; anything shorter than `base` reports
    /// `ext`; any other size transfers `min(length, ext)` then fails LENGTH_MISMATCH.
    Forms(u32, u32),
    /// The record's size is a property of its contents.
    Variable,
}

/// What a null buffer does once the length is accepted.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Null {
    /// Refuse with this status before the handle is consulted.
    Check(u64),
    /// Fault at transfer, after the handle is consulted.
    Fault,
    /// Fault on a null output without reporting a required length.
    FaultNoReport,
    /// Skip the transfer and succeed.
    Skip,
}

/// Which object the class answers for.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Target {
    /// Process-local state; the handle is not consulted.
    Local,
    /// The object named by the handle, admitted with these rights.
    Handle(u32),
    /// The caller itself only; any other handle is refused with this status.
    CurrentOnly(u64),
}

/// The decided contract of one class.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Contract {
    pub length: Length,
    pub null: Null,
    pub target: Target,
    /// The service reports the record length through its optional output.
    pub reports: bool,
}

/// What a call resolves to before the record is produced.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub status: u64,
    /// Value for the optional return-length output, when the service writes it.
    pub reported: Option<u32>,
    /// Bytes of the record to transfer; `None` transfers nothing.
    pub transfer: Option<u32>,
}

impl Decision {
    const fn fail(status: u64, reported: Option<u32>) -> Self { Self { status, reported, transfer: None } }
}

/// Run the shared check order for one call. `current` says the handle is the
/// caller's own pseudo handle; `admit` resolves the handle when the class
/// needs it. # C: O(1)
pub fn decide(contract: Contract, length: u32, info_null: bool, current: bool,
    admit: impl FnOnce(u32) -> Result<(), u64>) -> Decision {
    let report = |value: u32| if contract.reports { Some(value) } else { None };
    if let Target::CurrentOnly(status) = contract.target {
        if !current { return Decision::fail(status, report(0)); }
    }
    let (size, before) = match contract.length {
        Length::Exact(n) if length != n => return Decision::fail(INFO_LENGTH_MISMATCH, report(n)),
        Length::ExactEarly(n) if length != n => return Decision::fail(INFO_LENGTH_MISMATCH, None),
        Length::ExactOrInvalid(n) if length != n => return Decision::fail(INVALID_PARAMETER, None),
        Length::Fill(n) | Length::Minimum(n) if length < n => return Decision::fail(INFO_LENGTH_MISMATCH, report(n)),
        Length::Maximum(n) if length > n => return Decision::fail(INFO_LENGTH_MISMATCH, report(0)),
        Length::Forms(base, ext) if length < base => return Decision::fail(INFO_LENGTH_MISMATCH, report(ext)),
        Length::Exact(n) | Length::ExactEarly(n) | Length::ExactOrInvalid(n) => (n, n),
        Length::Fill(n) | Length::Minimum(n) => (n, 0),
        Length::Maximum(_) | Length::Variable => (length, 0),
        Length::Truncate(n) => (length.min(n), 0),
        Length::Forms(_, ext) => (length.min(ext), 0),
    };
    let over = |decision: Decision| match contract.length {
        Length::Fill(n) if length > n => Decision { status: INFO_LENGTH_MISMATCH, ..decision },
        Length::Forms(base, ext) if length != base && length != ext => Decision { status: INFO_LENGTH_MISMATCH, ..decision },
        _ => decision,
    };
    if info_null {
        match contract.null {
            Null::Check(status) => return over(Decision::fail(status, report(before))),
            Null::Skip => {
                if let Target::Handle(access) = contract.target {
                    if let Err(status) = admit(access) { return Decision::fail(status, None); }
                }
                return Decision { status: SUCCESS, reported: report(size), transfer: None };
            }
            Null::Fault | Null::FaultNoReport => {}
        }
    }
    if let Target::Handle(access) = contract.target {
        if let Err(status) = admit(access) {
            let reported = match contract.length {
                Length::Truncate(_) | Length::ExactEarly(_) => None,
                Length::Fill(n) => report(n),
                _ => report(before),
            };
            return over(Decision::fail(status, reported));
        }
    }
    if info_null && size != 0 {
        let reported = match contract.null { Null::FaultNoReport => None, _ => report(before) };
        return over(Decision::fail(ACCESS_VIOLATION, reported));
    }
    let reported = match contract.length { Length::Forms(base, ext) => if length == base { base } else { ext }, _ => size };
    over(Decision { status: SUCCESS, reported: report(reported), transfer: Some(size) })
}

/// One class-table entry. `R` names the producer the executor runs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Class<R> {
    /// The reference refuses the class with this status.
    Refused(u64),
    /// The reference implements the class but this kernel has no owner for
    /// the state it needs; the reference's unsupported status is answered and
    /// the gap is tracked in the issue ledger.
    Unsupported(u64),
    /// Run the shared check order, then the named producer.
    Decided(Contract, R),
}

/// Contract shorthand for the class tables. # C: O(1)
pub const fn query(length: Length, null: Null, target: Target) -> Contract {
    Contract { length, null, target, reports: true }
}

/// Contract shorthand for services without a return-length output. # C: O(1)
pub const fn set(length: Length, null: Null, target: Target) -> Contract {
    Contract { length, null, target, reports: false }
}
