    use super::*;
    use alloc::vec;
    use vmm::{VmaBacking, VmaFlags};

    fn tiny_pe() -> alloc::vec::Vec<u8> {
        let mut b = vec![0u8; 0x600]; b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let o = 0x98; b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes()); b[o + 16..o + 20].copy_from_slice(&0x1010u32.to_le_bytes()); b[o + 24..o + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes()); b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes()); b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes()); b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
        let s = 0x188; b[s..s + 8].copy_from_slice(b".text\0\0\0"); b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[s + 36..s + 40].copy_from_slice(&(0x6000_0020u32).to_le_bytes()); b[0x410] = 0xcc; b
    }

    fn image() -> PeLoadedImage {
        PeLoadedImage { base: 0x1000_0000, preferred_base: 0x1000_0000, entry: UserVirtAddr::new(0x1000_1010).unwrap(),
            size: 0x3000, exception_directory: (0, 0), tls_directory: (0, 0) }
    }

    #[test]
    fn malformed_tls_callbacks_are_rejected() {
        let mut blob = tiny_pe();
        let directory = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        blob[directory..directory + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        blob[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());
        blob[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        blob[0x500 + 24..0x500 + 32].copy_from_slice(&(0x1000_0000u64 + 0x1010).to_le_bytes());
        let image = pe::parse(&blob).unwrap();
        assert!(validate_tls_directory(&image).and_then(|()| image.tls_callback_rvas().map(|_| ())).is_err());
    }

    #[test]
    fn malformed_tls_template_and_index_are_rejected() {
        let mut blob = tiny_pe();
        let directory = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        blob[directory..directory + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        blob[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());
        blob[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let tls = 0x500;
        blob[tls..tls + 8].copy_from_slice(&(0x1000_0000u64 + 0x4000).to_le_bytes());
        blob[tls + 8..tls + 16].copy_from_slice(&(0x1000_0000u64 + 0x4008).to_le_bytes());
        blob[tls + 16..tls + 24].copy_from_slice(&(0x1000_0000u64 + 0x4000).to_le_bytes());
        assert_eq!(validate_tls_directory(&pe::parse(&blob).unwrap()), Err(pe::Error::Einval));
    }

    #[test]
    fn valid_tls_template_and_index_are_admitted_as_image_owned_ranges() {
        let mut blob = tiny_pe();
        let directory = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        blob[directory..directory + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        blob[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());
        blob[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let tls = 0x500;
        blob[tls..tls + 8].copy_from_slice(&(0x1000_0000u64 + 0x1000).to_le_bytes());
        blob[tls + 8..tls + 16].copy_from_slice(&(0x1000_0000u64 + 0x1008).to_le_bytes());
        blob[tls + 16..tls + 24].copy_from_slice(&(0x1000_0000u64 + 0x1010).to_le_bytes());
        assert_eq!(validate_tls_directory(&pe::parse(&blob).unwrap()), Ok(()));
    }

    #[test]
    fn entry_state_uses_the_nt_teb_as_gs_base() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let image = image();
        let env = process_env::build(&process_env::EnvironmentInput { debug: None,
            image_base: image.base, image_size: image.size, image_path: "C:\\notepad.exe",
            command_line: "notepad.exe", environment: &[], process_id: 1, thread_id: 1, api_set: None,
        }, &as_).unwrap();
        let state = initial_entry_state_with_environment(&image, 0x6000_0000, &env).unwrap();
        assert_eq!(state.personality, ExecutionPersonality::Nt);
        assert_eq!(state.gs_base, env.teb);
        assert_eq!(state.rsp.as_u64() % 16, 8);
    }

    #[test]
    fn direct_entry_keeps_return_slot_and_home_area_inside_stack() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let image = image();
        let stack = as_.mmap(None, 0x8000, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, false).unwrap();
        let stack_top = stack.as_u64() + 0x8000;
        let entry = initial_entry_state(&image, stack_top).unwrap();
        assert_eq!(entry.rsp.as_u64() % 16, 8);
        assert!(entry.rsp.as_u64() >= stack.as_u64());
        assert!(entry.rsp.as_u64() + process_env::X64_SHADOW_SPACE + process_env::X64_RETURN_SLOT <= stack_top);
    }
