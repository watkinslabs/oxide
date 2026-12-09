use syscall::nt_native_gdi as abi;

#[test]
fn real_callback_entry_answers_no_record_for_a_refused_query_and_keeps_pthread_tls() {
    // A refused query hands back no output record (0); the kernel turns that
    // into the operation's own failure value.
    std::thread::spawn(|| {
        std::thread_local! { static TLS: std::cell::Cell<u32> = const { std::cell::Cell::new(91) }; }
        let (entry, _) = super::platform::entries();
        #[cfg(target_arch = "x86_64")]
        type Entry = unsafe extern "win64" fn(*const abi::QueryRequest) -> u64;
        #[cfg(target_arch = "aarch64")]
        type Entry = unsafe extern "C" fn(*const abi::QueryRequest) -> u64;
        // SAFETY: production entry has this architecture's native callback argument/result ABI.
        let callback: Entry = unsafe { std::mem::transmute(entry as usize) };
        let req = abi::QueryRequest { version: 0, size: std::mem::size_of::<abi::QueryRequest>() as u32, dc: 1, kind: abi::QUERY_DATA,
            flags: 0, height: 16, width: 0, weight: 400, italic: 0, first: 0, count: 0,
            input: 0, output: 0, table: 0, offset: 0, capacity: 0, reserved: 0, aux: 0, value: 0, aux_bytes: 0, reserved2: 0, face: syscall::nt_native_gdi::LogicalFace::NONE };
        for (kind, expected) in [(abi::QUERY_DATA, 0), (abi::QUERY_GLYPHS, 0),
            (abi::QUERY_CHARSET, 0), (abi::QUERY_ABC, 0), (abi::QUERY_OUTLINE, 0)] {
            let req = abi::QueryRequest { kind, ..req };
            // SAFETY: initialized header intentionally fails version validation before usercopy/FFI.
            assert_eq!(unsafe { callback(&req) }, expected);
            TLS.with(|slot| assert_eq!(slot.get(), 91));
        }
    }).join().unwrap();
}

/// GetGlyphOutline(GGO_METRICS) through the callback entry the kernel enters:
/// the matrix sits in the payload after the header, the metrics record is
/// bound for the secondary destination, and no main buffer is named. The
/// entry answers a record the kernel admits.
#[test]
fn glyph_metrics_answer_through_the_callback_entry() {
    super::native::prepare_fonts().unwrap();
    let matrix: [u16; 8] = [0, 1, 0, 0, 0, 0, 0, 1];
    let mut req = abi::QueryRequest { version: abi::VERSION, size: std::mem::size_of::<abi::QueryRequest>() as u32, dc: 1,
        kind: abi::QUERY_GLYPH_OUTLINE, flags: 0, height: 20, width: 0, weight: 400, italic: 0, first: u32::from(b'x'),
        count: abi::MAT2_WORDS, input: matrix.as_ptr() as u64, output: 0, table: 0, offset: 0, capacity: 0, reserved: 0,
        aux: 0x7000_0000, value: 0, aux_bytes: 0, reserved2: 0, face: abi::LogicalFace::named("Tahoma", 1, 0) };
    req.aux_bytes = abi::aux_prefix(&req);
    assert!(req.valid());
    // SAFETY: the request is fully initialized and its input names a live eight-word matrix.
    let answer = unsafe { super::query::callback(&req) };
    assert_ne!(answer, 0, "the backend refused GGO_METRICS");
    // SAFETY: a non-zero answer is the address of this thread's live output record.
    let output = unsafe { (answer as *const abi::QueryOutput).read() };
    assert!(req.accepts(&output));
    assert_eq!((output.result, output.length), (1, abi::GLYPH_METRICS_BYTES));
}
