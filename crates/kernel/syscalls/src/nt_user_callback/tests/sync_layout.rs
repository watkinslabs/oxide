use super::*;

fn word(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }
fn half(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }

const SP: u64 = 0x7fff_f000_1238;
const FROM: Interrupted = Interrupted { pc: 0x1400_1000, sp: SP, lr: 0x1400_2000 };

#[test]
fn x86_dispatcher_frame_matches_the_documented_offsets() {
    for len in [0usize, 1, 8, 0x58, 4096] {
        let args: alloc::vec::Vec<u8> = (0..len).map(|n| n as u8).collect();
        let image = dispatcher(Arch::X86_64, FROM, 4, &args).unwrap();
        assert_eq!(image.usp, (SP - (0x58 + len as u64)) & !15, "len {len}");
        assert_eq!(image.usp % 16, 0);
        assert!(image.usp + image.bytes.len() as u64 <= SP, "the image stays below the interrupted SP");
        assert_eq!(&image.bytes[..0x20], &[0u8; 0x20], "shadow space is zero");
        assert_eq!(word(&image.bytes, 0x20), image.usp + 0x58, "args names the copied data");
        assert_eq!(half(&image.bytes, 0x28), len as u32);
        assert_eq!(half(&image.bytes, 0x2c), 4);
        assert_eq!(word(&image.bytes, 0x30), FROM.pc);
        assert_eq!(word(&image.bytes, 0x48), SP);
        assert_eq!(&image.bytes[0x58..], &args[..]);
    }
}

#[test]
fn arm_dispatcher_frame_matches_the_documented_offsets() {
    for len in [0usize, 1, 8, 0x58, 4096] {
        let args: alloc::vec::Vec<u8> = (0..len).map(|n| (n * 3) as u8).collect();
        let image = dispatcher(Arch::Aarch64, FROM, 13, &args).unwrap();
        assert_eq!(image.usp, (SP - (0x30 + len as u64) - 16) & !15, "len {len}");
        assert_eq!(word(&image.bytes, 0x00), image.usp + 0x30);
        assert_eq!(half(&image.bytes, 0x08), len as u32);
        assert_eq!(half(&image.bytes, 0x0c), 13);
        assert_eq!(word(&image.bytes, 0x10), 0, "reserved word is zero");
        assert_eq!((word(&image.bytes, 0x18), word(&image.bytes, 0x20), word(&image.bytes, 0x28)), (FROM.lr, SP, FROM.pc));
        assert_eq!(&image.bytes[0x30..], &args[..]);
    }
}

#[test]
fn x86_routine_frame_holds_return_slot_and_shadow_below_the_payload() {
    let payload = [7u8; 13];
    let (image, p) = routine(Arch::X86_64, SP, 0xdead_0000, &payload).unwrap();
    assert_eq!(p, (SP - 128 - 13) & !15);
    assert_eq!(image.usp, p - 40);
    assert_eq!(image.usp % 16, 8, "entry SP is that of a function just called");
    assert_eq!(word(&image.bytes, 0), 0xdead_0000, "return slot names the return leg");
    assert_eq!(&image.bytes[8..40], &[0u8; 32], "shadow space is zero");
    assert_eq!(&image.bytes[40..], &payload);
    assert!(p + payload.len() as u64 <= SP - 128, "the red zone below the interrupted SP is untouched");
}

#[test]
fn arm_routine_frame_is_the_payload_itself() {
    let (image, p) = routine(Arch::Aarch64, SP, 0xdead_0000, &[1, 2, 3]).unwrap();
    assert_eq!((image.usp, p), ((SP - 131) & !15, (SP - 131) & !15));
    assert_eq!(image.usp % 16, 0);
    assert_eq!(image.bytes, [1, 2, 3], "the return leg goes in x30, not on the stack");
}

#[test]
fn an_image_that_would_wrap_is_refused() {
    assert_eq!(dispatcher(Arch::X86_64, Interrupted { sp: 0x40, ..FROM }, 0, &[]), None);
    assert_eq!(routine(Arch::Aarch64, 0x40, 0, &[]), None);
}

#[test]
fn data_addresses_match_where_the_images_put_the_payload() {
    for len in [0usize, 5, 0x58, 4096] {
        let bytes = alloc::vec![0u8; len];
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let image = dispatcher(arch, FROM, 1, &bytes).unwrap();
            let header = if arch == Arch::X86_64 { 0x58 } else { 0x30 };
            assert_eq!(dispatcher_data(arch, SP, len), Some(image.usp + header), "{arch:?} len {len}");
            let (_, p) = routine(arch, SP, 0, &bytes).unwrap();
            assert_eq!(routine_data(SP, len), Some(p));
        }
    }
}
