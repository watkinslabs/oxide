// Access-mask contract per NT object type: the numeric mask each type answers
// for, the four generic expansions, and the requests a loader actually makes.

use super::*;

fn mapped(descr: &ObjectAccess, desired: u32) -> u32 { descr.map(desired) }
fn nobody() -> ntsec::Subject { ntsec::Subject::from_unix(1000, 1000, &[]) }

#[test]
fn standard_rights_are_the_published_numbers() {
    assert_eq!(STANDARD_RIGHTS_REQUIRED, 0x000f_0000);
    assert_eq!(READ_CONTROL, 0x0002_0000);
    assert_eq!(STANDARD_RIGHTS_READ, READ_CONTROL);
    assert_eq!(STANDARD_RIGHTS_WRITE, READ_CONTROL);
    assert_eq!(STANDARD_RIGHTS_EXECUTE, READ_CONTROL);
    assert_eq!(SYNCHRONIZE, 0x0010_0000);
    assert_eq!(MAXIMUM_ALLOWED, 0x0200_0000);
    assert_eq!((GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL),
               (0x8000_0000, 0x4000_0000, 0x2000_0000, 0x1000_0000));
}

#[test]
fn every_type_answers_for_its_published_all_access() {
    assert_eq!(EVENT_ALL_ACCESS, 0x001f_0003);
    assert_eq!(MUTANT_ALL_ACCESS, 0x001f_0001);
    assert_eq!(SEMAPHORE_ALL_ACCESS, 0x001f_0003);
    assert_eq!(TIMER_ALL_ACCESS, 0x001f_0003);
    assert_eq!(IO_COMPLETION_ALL_ACCESS, 0x001f_0003);
    assert_eq!(KEYEDEVENT_ALL_ACCESS, 0x000f_0003);
    assert_eq!(KEYED_EVENT.valid, 0x001f_0003);
}

#[test]
fn event_maps_the_four_generic_rights() {
    assert_eq!(mapped(&EVENT, GENERIC_READ), READ_CONTROL | EVENT_QUERY_STATE);
    assert_eq!(mapped(&EVENT, GENERIC_WRITE), READ_CONTROL | EVENT_MODIFY_STATE);
    assert_eq!(mapped(&EVENT, GENERIC_EXECUTE), READ_CONTROL | SYNCHRONIZE);
    assert_eq!(mapped(&EVENT, GENERIC_ALL), EVENT_ALL_ACCESS);
}

#[test]
fn mutant_maps_the_four_generic_rights() {
    assert_eq!(mapped(&MUTANT, GENERIC_READ), READ_CONTROL | MUTANT_QUERY_STATE);
    assert_eq!(mapped(&MUTANT, GENERIC_WRITE), READ_CONTROL);
    assert_eq!(mapped(&MUTANT, GENERIC_EXECUTE), READ_CONTROL | SYNCHRONIZE);
    assert_eq!(mapped(&MUTANT, GENERIC_ALL), MUTANT_ALL_ACCESS);
}

#[test]
fn semaphore_maps_the_four_generic_rights() {
    assert_eq!(mapped(&SEMAPHORE, GENERIC_READ), READ_CONTROL | SEMAPHORE_QUERY_STATE);
    assert_eq!(mapped(&SEMAPHORE, GENERIC_WRITE), READ_CONTROL | SEMAPHORE_MODIFY_STATE);
    assert_eq!(mapped(&SEMAPHORE, GENERIC_EXECUTE), READ_CONTROL | SYNCHRONIZE);
    assert_eq!(mapped(&SEMAPHORE, GENERIC_ALL), SEMAPHORE_ALL_ACCESS);
}

#[test]
fn timer_maps_the_four_generic_rights() {
    assert_eq!(mapped(&TIMER, GENERIC_READ), READ_CONTROL | TIMER_QUERY_STATE);
    assert_eq!(mapped(&TIMER, GENERIC_WRITE), READ_CONTROL | TIMER_MODIFY_STATE);
    assert_eq!(mapped(&TIMER, GENERIC_EXECUTE), READ_CONTROL | SYNCHRONIZE);
    assert_eq!(mapped(&TIMER, GENERIC_ALL), TIMER_ALL_ACCESS);
}

#[test]
fn completion_maps_the_four_generic_rights() {
    assert_eq!(mapped(&IO_COMPLETION, GENERIC_READ), READ_CONTROL | IO_COMPLETION_QUERY_STATE);
    assert_eq!(mapped(&IO_COMPLETION, GENERIC_WRITE), READ_CONTROL | IO_COMPLETION_MODIFY_STATE);
    assert_eq!(mapped(&IO_COMPLETION, GENERIC_EXECUTE), READ_CONTROL | SYNCHRONIZE);
    assert_eq!(mapped(&IO_COMPLETION, GENERIC_ALL), IO_COMPLETION_ALL_ACCESS);
}

#[test]
fn keyed_event_maps_the_four_generic_rights_and_grants_no_generic_wait() {
    assert_eq!(mapped(&KEYED_EVENT, GENERIC_READ), READ_CONTROL | KEYEDEVENT_WAIT);
    assert_eq!(mapped(&KEYED_EVENT, GENERIC_WRITE), READ_CONTROL | KEYEDEVENT_WAKE);
    assert_eq!(mapped(&KEYED_EVENT, GENERIC_EXECUTE), READ_CONTROL);
    assert_eq!(mapped(&KEYED_EVENT, GENERIC_ALL), KEYEDEVENT_ALL_ACCESS);
    for generic in [GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL] {
        assert_eq!(mapped(&KEYED_EVENT, generic) & SYNCHRONIZE, 0);
    }
    assert_eq!(handle_access(&KEYED_EVENT, SYNCHRONIZE), SYNCHRONIZE);
    assert_eq!(keyed_event_access(true), KEYEDEVENT_WAKE);
    assert_eq!(keyed_event_access(false), KEYEDEVENT_WAIT);
}

#[test]
fn directory_maps_the_four_generic_rights() {
    assert_eq!(DIRECTORY_ALL_ACCESS, 0x000f_000f);
    assert_eq!(mapped(&DIRECTORY, GENERIC_READ), READ_CONTROL | DIRECTORY_TRAVERSE | DIRECTORY_QUERY);
    assert_eq!(mapped(&DIRECTORY, GENERIC_WRITE), READ_CONTROL | DIRECTORY_CREATE_SUBDIRECTORY | DIRECTORY_CREATE_OBJECT);
    assert_eq!(mapped(&DIRECTORY, GENERIC_EXECUTE), READ_CONTROL | DIRECTORY_TRAVERSE | DIRECTORY_QUERY);
    assert_eq!(mapped(&DIRECTORY, GENERIC_ALL), DIRECTORY_ALL_ACCESS);
    // A right the type names no use for is kept on an open, not refused.
    assert_eq!(open_access(&DIRECTORY, SYNCHRONIZE), Ok(SYNCHRONIZE));
}

#[test]
fn no_generic_bit_survives_a_mapping() {
    let generics = GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL;
    for descr in [&EVENT, &MUTANT, &SEMAPHORE, &TIMER, &IO_COMPLETION, &KEYED_EVENT, &DIRECTORY] {
        assert_eq!(mapped(descr, generics) & generics, 0);
        assert_eq!(mapped(descr, MAXIMUM_ALLOWED) & (generics | MAXIMUM_ALLOWED), 0);
    }
}

#[test]
fn maximum_allowed_resolves_to_every_right_the_type_grants() {
    assert_eq!(mapped(&EVENT, MAXIMUM_ALLOWED), EVENT_ALL_ACCESS);
    assert_eq!(mapped(&MUTANT, MAXIMUM_ALLOWED), MUTANT_ALL_ACCESS);
    assert_eq!(mapped(&SEMAPHORE, MAXIMUM_ALLOWED), SEMAPHORE_ALL_ACCESS);
    assert_eq!(mapped(&TIMER, MAXIMUM_ALLOWED), TIMER_ALL_ACCESS);
    assert_eq!(mapped(&IO_COMPLETION, MAXIMUM_ALLOWED), IO_COMPLETION_ALL_ACCESS);
    assert_eq!(mapped(&KEYED_EVENT, MAXIMUM_ALLOWED), KEYEDEVENT_ALL_ACCESS);
}

#[test]
fn the_standard_rights_a_loader_asks_for_are_admitted() {
    // A request naming the standard rights together with synchronise is what
    // the runtime's own object creation carries; refusing it fails the load.
    let request = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE;
    for descr in [&EVENT, &MUTANT, &SEMAPHORE, &TIMER, &IO_COMPLETION, &KEYED_EVENT] {
        assert_eq!(handle_access(descr, request), request);
    }
}

#[test]
fn a_generic_write_handle_carries_the_specific_modify_right() {
    // The defect this guards: a granted mask that kept the generic bit could
    // not satisfy a later check for the specific right it stands for.
    assert_eq!(handle_access(&EVENT, GENERIC_WRITE) & EVENT_MODIFY_STATE, EVENT_MODIFY_STATE);
    assert_eq!(handle_access(&SEMAPHORE, GENERIC_WRITE) & SEMAPHORE_MODIFY_STATE, SEMAPHORE_MODIFY_STATE);
    assert_eq!(handle_access(&TIMER, GENERIC_WRITE) & TIMER_MODIFY_STATE, TIMER_MODIFY_STATE);
    assert_eq!(handle_access(&IO_COMPLETION, GENERIC_WRITE) & IO_COMPLETION_MODIFY_STATE, IO_COMPLETION_MODIFY_STATE);
    assert_eq!(handle_access(&MUTANT, GENERIC_READ) & MUTANT_QUERY_STATE, MUTANT_QUERY_STATE);
    assert_eq!(handle_access(&KEYED_EVENT, GENERIC_WRITE) & KEYEDEVENT_WAKE, KEYEDEVENT_WAKE);
}

#[test]
fn a_right_no_type_defines_is_kept_not_refused() {
    // Creates and opens keep every bit the mapping leaves; only a request
    // mapping to nothing is refused, and only by an open.
    let stray = 0x0000_0800;
    for descr in [&EVENT, &MUTANT, &SEMAPHORE, &TIMER, &IO_COMPLETION, &KEYED_EVENT, &DIRECTORY] {
        assert_eq!(handle_access(descr, stray), stray);
        assert_eq!(open_access(descr, stray), Ok(stray));
    }
    assert_eq!(open_access(&MUTANT, 0x0002), Ok(0x0002));
}

#[test]
fn a_key_answers_for_every_right_a_runtime_opens_one_with() {
    // Measured: the shipped runtime opens registry keys asking for all of
    // them at once, and a narrower admission refused every such open.
    const KEY_ALL: u32 = 0x000f_003f;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WRITE: u32 = 0x0002_0006;
    assert_eq!(open_access(&KEY, KEY_ALL), Ok(KEY_ALL));
    assert_eq!(open_access(&KEY, KEY_READ), Ok(KEY_READ));
    assert_eq!(open_access(&KEY, KEY_WRITE), Ok(KEY_WRITE));
    assert_eq!(open_access(&KEY, MAXIMUM_ALLOWED), Ok(KEY_ALL_ACCESS));
    assert_eq!(open_access(&KEY, GENERIC_READ), Ok(KEY_READ));
    assert_eq!(open_access(&KEY, GENERIC_WRITE), Ok(KEY_WRITE));
}

#[test]
fn a_key_admits_the_registry_view_a_request_selects() {
    // These bits pick which registry view the request means; a loader asks
    // for one alongside its rights, and refusing it fails a legal open.
    assert_eq!(open_access(&KEY, 0x0002_0019 | 0x0100), Ok(0x0002_0019 | 0x0100));
    assert_eq!(open_access(&KEY, 0x0002_0019 | 0x0200), Ok(0x0002_0019 | 0x0200));
    assert_eq!(open_access(&KEY, 0x0000_0800), Ok(0x0000_0800));
}

#[test]
fn a_generic_right_reaches_an_event_handle_only_as_the_rights_it_names() {
    // The three sites that create or open an event and a semaphore each
    // expanded GENERIC_ALL alone and passed every other generic right
    // through untouched, so a handle recorded the raw generic bit. Nothing
    // that later tests a handle's access looks for a generic bit, so the
    // right the caller asked for was absent from the mask it was granted.
    assert_eq!(handle_access(&EVENT, GENERIC_WRITE), (STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE));
    assert_eq!(handle_access(&EVENT, GENERIC_READ), (STANDARD_RIGHTS_READ | EVENT_QUERY_STATE));
    assert_eq!(handle_access(&EVENT, GENERIC_EXECUTE), (STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE));
    assert_eq!(handle_access(&EVENT, GENERIC_ALL), (EVENT_ALL_ACCESS));
    assert_eq!(handle_access(&SEMAPHORE, GENERIC_WRITE), (STANDARD_RIGHTS_WRITE | SEMAPHORE_MODIFY_STATE));
    assert_eq!(handle_access(&SEMAPHORE, GENERIC_ALL), (SEMAPHORE_ALL_ACCESS));
    for mask in [handle_access(&EVENT, GENERIC_ALL), handle_access(&EVENT, GENERIC_WRITE), handle_access(&SEMAPHORE, GENERIC_ALL)] {
        assert_eq!(mask & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL), 0);
    }
}

#[test]
fn setting_an_event_needs_a_right_a_generic_write_handle_now_carries() {
    // The failure this closes: NtOpenEvent for GENERIC_WRITE recorded
    // 0x4000_0000, and NtSetEvent tests the handle for EVENT_MODIFY_STATE,
    // which that mask does not contain — so the set was refused on a handle
    // whose whole purpose was to permit it.
    let granted = handle_access(&EVENT, GENERIC_WRITE);
    assert_eq!(granted & EVENT_MODIFY_STATE, EVENT_MODIFY_STATE);
    assert_eq!(GENERIC_WRITE & EVENT_MODIFY_STATE, 0);
}

#[test]
fn an_event_keeps_a_right_it_does_not_answer_for() {
    assert_eq!(handle_access(&EVENT, EVENT_ALL_ACCESS | 0x0000_0800), EVENT_ALL_ACCESS | 0x0000_0800);
    assert_eq!(handle_access(&EVENT, EVENT_ALL_ACCESS), (EVENT_ALL_ACCESS));
}

#[test]
fn process_and_thread_all_access_carry_every_specific_bit() {
    assert_eq!(THREAD_ALL_ACCESS, 0x001f_ffff);
    assert_eq!(PROCESS_ALL_ACCESS, 0x001f_ffff);
    // Thread rights above the low ten bits: set-limited-information,
    // query-limited-information and resume are all inside the full mask, so a
    // thread open asking for them is admitted.
    const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    const THREAD_RESUME: u32 = 0x1000;
    for right in [THREAD_SET_LIMITED_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION, THREAD_RESUME, THREAD_ALL_ACCESS] {
        assert_eq!(crate::nt_process_policy::process_granted_access(right, &THREAD, None, &nobody), Ok(right));
    }
    // Process rights above the low twelve bits: set-limited-information.
    const PROCESS_SET_LIMITED_INFORMATION: u32 = 0x2000;
    assert!(crate::nt_process_policy::process_granted_access(PROCESS_SET_LIMITED_INFORMATION, &PROCESS, None, &nobody).is_ok());
    // A generic right maps through the type's mapping.
    assert_eq!(crate::nt_process_policy::process_granted_access(GENERIC_ALL, &THREAD, None, &nobody), Ok(THREAD_ALL_ACCESS));
    assert_eq!(crate::nt_process_policy::process_granted_access(GENERIC_READ, &THREAD, None, &nobody),
        Ok(STANDARD_RIGHTS_READ | THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION | THREAD_GET_CONTEXT));
}

/// A process or thread grant carries the limited form of a full query or
/// set right, and a process grant of both memory-write rights carries
/// limited query; the implication applies to a mapped generic right, to a
/// duplicate's request, and to an access-checked open alike.
#[test]
fn process_and_thread_grants_carry_their_implied_limited_rights() {
    assert_eq!(PROCESS.map(PROCESS_VM_OPERATION | PROCESS_VM_WRITE), PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_LIMITED_INFORMATION);
    assert_eq!(PROCESS.map(PROCESS_VM_OPERATION), PROCESS_VM_OPERATION);
    assert_eq!(PROCESS.map(PROCESS_VM_WRITE), PROCESS_VM_WRITE);
    assert_eq!(PROCESS.map(PROCESS_QUERY_INFORMATION), PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION);
    assert_eq!(PROCESS.map(PROCESS_SET_INFORMATION), PROCESS_SET_INFORMATION | PROCESS_SET_LIMITED_INFORMATION);
    assert_eq!(THREAD.map(THREAD_SET_INFORMATION), THREAD_SET_INFORMATION | THREAD_SET_LIMITED_INFORMATION);
    assert_eq!(crate::nt_duplicate_policy::requested_access(&PROCESS, PROCESS_VM_OPERATION | PROCESS_VM_WRITE),
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_LIMITED_INFORMATION);
    // Under a descriptor the check maps the same way and keeps the maximum
    // request for the check itself.
    let sd = ntsec::Descriptor { control: 0, owner: Some(nobody().user), group: Some(nobody().user), sacl: None, dacl: None };
    assert_eq!(checked_access(&PROCESS, PROCESS_QUERY_INFORMATION, Some(&sd), &nobody), Ok(PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION));
    assert_eq!(mapping(&PROCESS).read & PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION);
}

/// A handle created without an access check records every right of the type
/// for `MAXIMUM_ALLOWED`, the type's specific rights for a generic one, and
/// never the bits the handle table keeps for its own flags.
#[test]
fn a_created_handle_maps_maximum_allowed_and_generic_rights_per_type() {
    use sched::nt_object::NtObjectType as T;
    assert_eq!(handle_access(for_type(T::Mutant), MAXIMUM_ALLOWED), MUTANT_ALL_ACCESS);
    assert_eq!(handle_access(for_type(T::Timer), GENERIC_WRITE), STANDARD_RIGHTS_WRITE | TIMER_MODIFY_STATE);
    assert_eq!(handle_access(for_type(T::SymbolicLink), GENERIC_READ), STANDARD_RIGHTS_READ | SYMBOLIC_LINK_QUERY);
    assert_eq!(handle_access(for_type(T::Token), GENERIC_ALL), TOKEN_ALL_ACCESS);
    assert_eq!(handle_access(for_type(T::File), GENERIC_READ), FILE_GENERIC_READ);
    assert_eq!(handle_access(for_type(T::Section), GENERIC_EXECUTE), STANDARD_RIGHTS_EXECUTE | crate::nt_section_image::SECTION_MAP_EXECUTE);
    assert_eq!(handle_access(for_type(T::Desktop), GENERIC_ALL), STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS);
    assert_eq!(handle_access(for_type(T::Event), EVENT_MODIFY_STATE | 0x0400_0000), EVENT_MODIFY_STATE);
}

/// An open records no right as a refusal, `MAXIMUM_ALLOWED` as every right,
/// a generic right as the specific ones (`NtOpenMutant(GENERIC_READ)` once
/// stored the raw generic bit).
#[test]
fn an_open_refuses_no_rights_and_maps_the_rest() {
    assert_eq!(open_access(&MUTANT, 0), Err(STATUS_ACCESS_DENIED));
    assert_eq!(open_access(&MUTANT, MAXIMUM_ALLOWED), Ok(MUTANT_ALL_ACCESS));
    assert_eq!(open_access(&MUTANT, GENERIC_READ), Ok(STANDARD_RIGHTS_READ | MUTANT_QUERY_STATE));
    assert_eq!(open_access(&TIMER, SYNCHRONIZE), Ok(SYNCHRONIZE));
    assert_eq!(open_access(&SYMBOLIC_LINK, GENERIC_READ), Ok(STANDARD_RIGHTS_READ | SYMBOLIC_LINK_QUERY));
}
