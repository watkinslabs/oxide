use super::*;

const HEAD: usize = core::mem::size_of::<QueryRequest>();

fn metric_request(index: u32) -> QueryRequest {
    QueryRequest { version: VERSION, size: HEAD as u32, dc: 0, kind: QUERY_SYSTEM_METRIC, flags: 0, height: 0, width: 0, weight: 0, italic: 0,
        first: index, count: NONCLIENT_BYTES / 2, input: 0, output: 0, table: 0, offset: 0, capacity: 0, reserved: 0, aux: 0, value: 0,
        aux_bytes: 0, reserved2: 0, face: crate::nt_native_gdi::LogicalFace::NONE }
}

/// A kernel-built request carries its input in the payload, not at a caller
/// address: the nonclient profile a metric is measured from is placed after
/// the header whatever the request's own input word said, or the backend
/// reads no profile and every font-sized metric answers zero.
#[test]
fn a_payload_carrying_input_points_the_backend_at_it() {
    let placed = metric_request(4).placed(0x7000, HEAD, HEAD + NONCLIENT_BYTES as usize);
    assert_eq!(placed.input, 0x7000 + HEAD as u64);
    assert!(placed.valid());
    // A caller's own input address is replaced by the copy's.
    let caller = QueryRequest { input: 0x1234_0000, ..metric_request(15) }.placed(0x9000, HEAD, HEAD + NONCLIENT_BYTES as usize);
    assert_eq!(caller.input, 0x9000 + HEAD as u64);
}

#[test]
fn a_payload_of_only_the_header_carries_no_input() {
    let request = QueryRequest { kind: QUERY_FACE_CELLS, count: 0, capacity: FACE_CELL_BYTES, height: 12, dc: 0, ..metric_request(0) };
    assert_eq!(request.placed(0x7000, HEAD, HEAD).input, 0);
    assert_eq!(QueryRequest { input: 0x5000, ..request }.placed(0x7000, HEAD, HEAD).input, 0);
}
