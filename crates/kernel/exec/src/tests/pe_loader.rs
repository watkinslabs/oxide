
    use super::*;
    use crate::pe_modules;
    use alloc::{vec, vec::Vec};

    fn tiny_pe() -> alloc::vec::Vec<u8> {
        let mut b = vec![0u8; 0x600]; b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let o = 0x98; b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes()); b[o + 16..o + 20].copy_from_slice(&0x1010u32.to_le_bytes()); b[o + 24..o + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes()); b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes()); b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes()); b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
        let s = 0x188; b[s..s + 8].copy_from_slice(b".text\0\0\0"); b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[s + 36..s + 40].copy_from_slice(&(0x6000_0020u32).to_le_bytes()); b[0x410] = 0xcc; b
    }

    #[test]
    fn a_loaded_image_answers_one_allocation_base_from_every_fragment() {
        let as_ = AddressSpace::new(0x7_4100).unwrap();
        let image = crate::nt_image_section::map_start_image(&tiny_pe(), &as_, &[], None, None).unwrap();
        let base = UserVirtAddr::new(image.base).unwrap();
        // Per-section protections split the reservation; the header page and
        // the text page are separate fragments with different protections.
        let header = as_.find_vma(base).unwrap();
        let text = as_.find_vma(UserVirtAddr::new(image.base + 0x1000).unwrap()).unwrap();
        assert_ne!(header.start, text.start);
        assert_ne!(header.prot, text.prot);
        // A query anywhere in the image names the image, never the fragment.
        // The runtime obtains its own module handle exactly this way.
        for offset in [0u64, 0x1000, 0x1fff, 0x2000] {
            let at = UserVirtAddr::new(image.base + offset).unwrap();
            let info = crate::nt_memory::query(&as_, at).unwrap();
            assert_eq!(info.allocation_base.as_u64(), image.base);
        }
    }

    fn imported_pe() -> alloc::vec::Vec<u8> {
        let mut b = tiny_pe();
        b.resize(0x800, 0);
        b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        b[0x98 + 56..0x98 + 60].copy_from_slice(&0x4000u32.to_le_bytes());
        b[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let dir = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_IMPORT * 8;
        b[dir..dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        b[dir + 4..dir + 8].copy_from_slice(&40u32.to_le_bytes());
        let s = 0x188 + 40;
        b[s..s + 8].copy_from_slice(b".idata\0\0");
        b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[s + 12..s + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[s + 20..s + 24].copy_from_slice(&0x500u32.to_le_bytes());
        b[s + 36..s + 40].copy_from_slice(&0xc000_0040u32.to_le_bytes());
        let d = 0x500;
        b[d..d + 4].copy_from_slice(&0x2080u32.to_le_bytes());
        b[d + 12..d + 16].copy_from_slice(&0x2060u32.to_le_bytes());
        b[d + 16..d + 20].copy_from_slice(&0x2090u32.to_le_bytes());
        b[0x560..0x569].copy_from_slice(b"ntdll.dll");
        b[0x580..0x588].copy_from_slice(&0x20a0u64.to_le_bytes());
        b[0x590..0x598].copy_from_slice(&0u64.to_le_bytes());
        b[0x5a0..0x5a2].copy_from_slice(&7u16.to_le_bytes());
        b[0x5a2..0x5a9].copy_from_slice(b"NtClose");
        b
    }

    fn exported_pe() -> alloc::vec::Vec<u8> {
        let mut b = tiny_pe();
        b[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let dir = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_EXPORT * 8;
        b[dir..dir + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        b[dir + 4..dir + 8].copy_from_slice(&40u32.to_le_bytes());
        b[0x50c..0x510].copy_from_slice(&0x1160u32.to_le_bytes());
        b[0x510..0x514].copy_from_slice(&1u32.to_le_bytes());
        b[0x514..0x518].copy_from_slice(&1u32.to_le_bytes());
        b[0x518..0x51c].copy_from_slice(&1u32.to_le_bytes());
        b[0x51c..0x520].copy_from_slice(&0x1130u32.to_le_bytes());
        b[0x520..0x524].copy_from_slice(&0x1134u32.to_le_bytes());
        b[0x524..0x528].copy_from_slice(&0x1138u32.to_le_bytes());
        b[0x530..0x534].copy_from_slice(&0x1010u32.to_le_bytes());
        b[0x534..0x538].copy_from_slice(&0x1170u32.to_le_bytes());
        b[0x538..0x53a].copy_from_slice(&0u16.to_le_bytes());
        b[0x560..0x56a].copy_from_slice(b"module.dll");
        b[0x570..0x577].copy_from_slice(b"NtClose");
        b
    }

    struct FixedResolver(u64);
    impl ImportResolver for FixedResolver {
        fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
            assert_eq!(dll, b"ntdll.dll");
            assert_eq!(import, &pe::ImportThunk::Name { hint: 7, name: b"NtClose" });
            Ok(self.0)
        }
    }

    #[test]
    fn binds_imports_before_mapping_and_requires_writable_iat() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let blob = imported_pe();
        let parsed = pe::parse(&blob).unwrap();
        assert_eq!(parsed.imports().unwrap().len(), 1);
        let data = as_.stash_bytes(alloc::boxed::Box::new([0u8; 4096]));
        let target = as_.mmap(None, 4096, VmaProt::READ | VmaProt::EXEC,
            VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }, false).unwrap();
        let image = load_pe_image_with_resolver(&blob, &as_, &FixedResolver(target.as_u64())).unwrap();
        assert_eq!(image.size, 0x4000);
        let vma = as_.find_vma(UserVirtAddr::new(image.base + 0x2090).unwrap()).unwrap();
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("PE image must be kernel-backed") };
        let offset = 0x2090usize;
        assert_eq!(u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap()), target.as_u64());
    }

    #[test]
    fn default_loader_rejects_imports_without_an_nt_runtime() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        assert_eq!(load_pe_image(&imported_pe(), &as_), Err(pe::Error::Unsupported));
        assert_eq!(as_.vma_count(), 0);
    }

    #[test]
    fn malformed_tls_callbacks_are_rejected_before_mapping() {
        let mut blob = tiny_pe();
        let directory = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        blob[directory..directory + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        blob[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());
        blob[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        blob[0x500 + 24..0x500 + 32].copy_from_slice(&(0x1000_0000u64 + 0x1010).to_le_bytes());
        let as_ = AddressSpace::new(0x20_000).unwrap();
        assert_eq!(load_pe_image(&blob, &as_), Err(pe::Error::Einval));
        assert_eq!(as_.vma_count(), 0);
    }

    #[test]
    fn malformed_tls_template_and_index_are_rejected_before_mapping() {
        let mut blob = tiny_pe();
        let directory = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        blob[directory..directory + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        blob[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());
        blob[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let tls = 0x500;
        blob[tls..tls + 8].copy_from_slice(&(0x1000_0000u64 + 0x4000).to_le_bytes());
        blob[tls + 8..tls + 16].copy_from_slice(&(0x1000_0000u64 + 0x4008).to_le_bytes());
        blob[tls + 16..tls + 24].copy_from_slice(&(0x1000_0000u64 + 0x4000).to_le_bytes());
        let as_ = AddressSpace::new(0x20_000).unwrap();
        assert_eq!(load_pe_image(&blob, &as_), Err(pe::Error::Einval));
        assert_eq!(as_.vma_count(), 0);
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
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let image = load_pe_image(&blob, &as_).unwrap();
        assert_eq!(image.tls_directory, (0x1100, 40));
    }

    #[test]
    fn export_resolver_matches_module_names_without_case_sensitivity() {
        let blob = exported_pe();
        let parsed = pe::parse(&blob).unwrap();
        let exports = parsed.exports().unwrap().unwrap();
        assert_eq!((exports.name, exports.ordinal_base, exports.function_count, exports.name_count, exports.functions_rva, exports.names_rva, exports.ordinals_rva), (b"module.dll".as_slice(), 1, 1, 1, 0x1130, 0x1134, 0x1138));
        let modules = [PeExportModule { name: b"NTDLL.DLL", image: parsed, base: 0x5000_0000 }];
        let resolver = PeExportResolver { modules: &modules };
        let address = resolver.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtClose" }).unwrap();
        assert_eq!(address, 0x5000_1010);
    }

    #[test]
    fn export_resolver_rejects_a_zero_function_rva() {
        let mut blob = exported_pe();
        blob[0x530..0x534].fill(0);
        let parsed = pe::parse(&blob).unwrap();
        let modules = [PeExportModule { name: b"module.dll", image: parsed, base: 0x5000_0000 }];
        let resolver = PeExportResolver { modules: &modules };
        assert_eq!(resolver.resolve(b"module.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtClose" }), Err(pe::Error::Unsupported));
    }

    #[test]
    fn graph_resolver_follows_bounded_named_forwarders() {
        let mut forwarded = exported_pe();
        let directory = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_EXPORT * 8;
        forwarded[directory + 4..directory + 8].copy_from_slice(&0x100u32.to_le_bytes());
        forwarded[0x530..0x534].copy_from_slice(&0x1150u32.to_le_bytes());
        forwarded[0x550..0x550 + b"module.NtClose\0".len()].copy_from_slice(b"module.NtClose\0");
        let target = exported_pe();
        let forwarded_image = pe::parse(&forwarded).unwrap();
        let target_image = pe::parse(&target).unwrap();
        let modules = [
            PeExportRef { name: b"forward.dll", image: &forwarded_image, base: 0x6000_0000 },
            PeExportRef { name: b"module.dll", image: &target_image, base: 0x7000_0000 },
        ];
        let resolver = PeGraphResolver { modules: &modules, fallback: &RejectImports, api_set: None };
        assert_eq!(resolver.resolve(b"forward.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtClose" }).unwrap(), 0x7000_1010);
    }

    /// Contract names bind through the process namespace, choosing the host
    /// value for the importing module; a hostless contract binds nothing.
    #[test]
    fn graph_resolver_binds_contracts_through_the_namespace_for_the_importer() {
        let blob = exported_pe();
        let image = pe::parse(&blob).unwrap();
        let other = pe::parse(&blob).unwrap();
        let modules = [
            PeExportRef { name: b"module.dll", image: &image, base: 0x7000_0000 },
            PeExportRef { name: b"other.dll", image: &other, base: 0x6000_0000 },
        ];
        let map = pe::fixture::namespace(&[
            ("api-ms-win-test-split-l1-1-0", &[("", "module.dll"), ("special.dll", "other.dll")]),
            ("api-ms-win-test-gone-l1-1-0", &[]),
        ]);
        let api_set = Some(pe::apiset::Namespace::new(&map).unwrap());
        let resolver = PeGraphResolver { modules: &modules, fallback: &RejectImports, api_set };
        let close = pe::ImportThunk::Name { hint: 0, name: b"NtClose" };
        assert_eq!(resolver.resolve_for(b"app.exe", b"api-ms-win-test-split-l1-1-0.dll", &close).unwrap(), 0x7000_1010);
        assert_eq!(resolver.resolve(b"api-ms-win-test-split-l1-1-0.dll", &close).unwrap(), 0x7000_1010);
        assert_eq!(resolver.resolve_for(b"C:\\x\\SPECIAL.DLL", b"api-ms-win-test-split-l1-1-0.dll", &close).unwrap(), 0x6000_1010);
        assert_eq!(resolver.resolve_for(b"app.exe", b"api-ms-win-test-gone-l1-1-0.dll", &close), Err(pe::Error::Unsupported));
        let unmapped = PeGraphResolver { modules: &modules, fallback: &RejectImports, api_set: None };
        assert_eq!(unmapped.resolve_for(b"app.exe", b"api-ms-win-test-split-l1-1-0.dll", &close), Err(pe::Error::Unsupported));
    }

    #[test]
    fn module_set_maps_all_images_and_rolls_back_on_a_late_import_failure() {
        let first = tiny_pe();
        let second = tiny_pe();
        let modules = [
            pe::Module { name: b"first.exe", image: pe::parse(&first).unwrap() },
            pe::Module { name: b"second.dll", image: pe::parse(&second).unwrap() },
        ];
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let loaded = load_pe_module_set_with_resolver(&modules, &as_, &RejectImports).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].name, b"first.exe");
        assert_ne!(loaded[0].image.base, loaded[1].image.base);
        assert!(as_.vma_count() >= 4);

        let as_ = AddressSpace::new(0x40_000).unwrap();
        let planned = load_pe_module_graph(&modules, &as_, &RejectImports, 0, None).unwrap();
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].image.base, loaded[0].image.base);
        assert_ne!(planned[0].image.base, planned[1].image.base);

        let owned = [
            pe::OwnedModule { name: b"first.exe".to_vec(), blob: first.clone() },
            pe::OwnedModule { name: b"second.dll".to_vec(), blob: second.clone() },
        ];
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let owned_loaded = load_owned_pe_module_graph(&owned, &as_, &RejectImports, 0, None).unwrap();
        assert_eq!(owned_loaded.len(), 2);
        assert_eq!(owned_loaded[1].name, b"second.dll");

        let imported = imported_pe();
        let modules = [
            pe::Module { name: b"first.exe", image: pe::parse(&first).unwrap() },
            pe::Module { name: b"bad.dll", image: pe::parse(&imported).unwrap() },
        ];
        let as_ = AddressSpace::new(0x40_000).unwrap();
        assert!(matches!(load_pe_module_set_with_resolver(&modules, &as_, &RejectImports), Err(pe::Error::Unsupported)));
        assert_eq!(as_.vma_count(), 0);
    }

    #[test]
    fn graph_resolver_binds_an_import_to_the_assigned_dll_base() {
        let mut root = imported_pe();
        root[0x560..0x56a].copy_from_slice(b"module.dll");
        let dependency = exported_pe();
        let modules = [
            pe::Module { name: b"root.exe", image: pe::parse(&root).unwrap() },
            pe::Module { name: b"module.dll", image: pe::parse(&dependency).unwrap() },
        ];
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let loaded = load_pe_module_graph(&modules, &as_, &RejectImports, 0, None).unwrap();
        let root_vma = as_.find_vma(UserVirtAddr::new(loaded[0].image.base + 0x2090).unwrap()).unwrap();
        let data = match root_vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("PE image must be kernel-backed") };
        let iat = 0x2090usize;
        assert_eq!(u64::from_le_bytes(data[iat..iat + 8].try_into().unwrap()), loaded[1].image.base + 0x1010);
    }

    #[test]
    fn maps_headers_and_code_without_touching_linux_state() {
        let as_ = AddressSpace::new(0x1_0000).unwrap(); as_.set_mmap_layout(0x7000_0000, true);
        let image = load_pe_image(&tiny_pe(), &as_).unwrap(); assert_eq!(image.size, 0x3000); assert_eq!(image.preferred_base, 0x1000_0000); assert_eq!(image.base, image.preferred_base); assert!(image.entry.as_u64() >= image.base); assert!(as_.vma_count() >= 2);
        assert_eq!(image.tls_directory, (0, 0));
        let entry = initial_entry_state(&image, 0x6000_0001).unwrap(); assert_eq!(entry.rip, image.entry); assert_eq!(entry.rsp.as_u64(), 0x5fff_ffd8);
    }

    #[test]
    fn maps_pe_writable_executable_section_with_windows_permissions() {
        let mut blob = tiny_pe();
        let section = 0x188;
        blob[section + 36..section + 40].copy_from_slice(&(0xe000_0020u32).to_le_bytes());
        let as_ = AddressSpace::new(0x1_0000).unwrap(); as_.set_mmap_layout(0x7000_0000, true);
        let image = load_pe_image(&blob, &as_).unwrap();
        let vma = as_.find_vma(image.entry).unwrap();
        assert_eq!(vma.prot, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC);
    }

    #[test]
    fn relocates_when_preferred_base_is_occupied() {
        let as_ = AddressSpace::new(0x1_0000).unwrap(); as_.set_mmap_layout(0x7000_0000, true);
        let occupied = UserVirtAddr::new(0x1000_0000).unwrap();
        as_.mmap(Some(occupied), 0x3000, VmaProt::READ, VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
        let image = load_pe_image(&tiny_pe(), &as_).unwrap(); assert_ne!(image.base, image.preferred_base); assert_eq!(image.base % 0x1000, 0); assert!(image.entry.as_u64() < image.base + image.size as u64);
    }

    #[test]
    fn entry_state_uses_the_nt_teb_as_gs_base() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let image = load_pe_image(&tiny_pe(), &as_).unwrap();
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
        let image = load_pe_image(&tiny_pe(), &as_).unwrap();
        let stack = as_.mmap(None, 0x8000, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, false).unwrap();
        let stack_top = stack.as_u64() + 0x8000;
        let entry = initial_entry_state(&image, stack_top).unwrap();
        assert_eq!(entry.rsp.as_u64() % 16, 8);
        assert!(entry.rsp.as_u64() >= stack.as_u64());
        assert!(entry.rsp.as_u64() + process_env::X64_SHADOW_SPACE + process_env::X64_RETURN_SLOT <= stack_top);
    }

    #[test]
    fn wine_imports_bind_implementation_when_relay_installation_is_absent() {
        let path = std::path::Path::new("/usr/lib64/wine/x86_64-windows/advapi32.dll");
        if !path.is_file() { return; }
        let blob = std::fs::read(path).expect("installed Wine advapi32 must be readable");
        let parsed = pe::parse(&blob).expect("installed Wine advapi32 must parse");
        let import = pe::ImportThunk::Name { hint: 0, name: b"RegCloseKey" };
        assert_eq!(parsed.export_rva(&import).unwrap(), Some(0x6fcc));
        assert_eq!(parsed.relay_export_rva(&import).unwrap(), Some(0x4c48));
        let event_log = pe::ImportThunk::Name { hint: 0, name: b"ReadEventLogW" };
        assert_eq!(parsed.export_rva(&event_log).unwrap(), Some(0x19c90));
        assert_eq!(parsed.relay_export_rva(&event_log).unwrap(), Some(0x4c1c));
        let image_base = parsed.image_base;
        let exports = [PeExportModule { name: b"advapi32.dll", image: parsed, base: 0x1800_0000 }];
        let resolver = PeExportResolver { modules: &exports };
        assert_eq!(resolver.resolve(b"ADVAPI32.DLL", &import).unwrap(), 0x1800_6fcc);
        assert_eq!(resolver.resolve(b"advapi32.dll", &event_log).unwrap(), 0x1801_9c90);
        struct AnyResolver(u64);
        impl ImportResolver for AnyResolver {
            fn resolve(&self, _dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> { Ok(self.0) }
        }
        let as_ = AddressSpace::new(0x200_000).unwrap();
        let base = UserVirtAddr::new(image_base).unwrap();
        let data = as_.stash_bytes(alloc::boxed::Box::new([0u8; 4096]));
        let target = as_.mmap(None, 4096, VmaProt::READ | VmaProt::EXEC,
            VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }, false).unwrap();
        let relay_call = 0xfeed_beef_cafe_0000;
        let image = load_pe_image_with_resolver_at(&blob, &as_, &AnyResolver(target.as_u64()), Some(base), relay_call).unwrap();
        let descriptor = UserVirtAddr::new(image.base + 0x24000 + 8).unwrap();
        let vma = as_.find_vma(descriptor).unwrap();
        let data = match vma.backing { VmaBacking::KernelBytes { data, off } => (data, off), _ => panic!("PE image must be kernel-backed") };
        let offset = data.1 as usize + (descriptor.as_u64() - vma.start.as_u64()) as usize;
        assert_eq!(u64::from_le_bytes(data.0[offset..offset + 8].try_into().unwrap()), relay_call);
    }

    #[test]
    fn installed_wine_imm32_loads_through_the_owned_module_graph() {
        // The dynamic loader maps a runtime-loaded DLL through the graph
        // loader; imm32 is the first DLL Notepad loads after launch.
        let path = std::path::Path::new("/usr/lib64/wine/x86_64-windows/imm32.dll");
        if !path.is_file() { return; }
        let blob = std::fs::read(path).expect("installed Wine imm32 must be readable");
        struct AnyResolver(u64);
        impl ImportResolver for AnyResolver {
            fn resolve(&self, _dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> { Ok(self.0) }
        }
        let as_ = AddressSpace::new(0x200_000).unwrap();
        let data = as_.stash_bytes(alloc::boxed::Box::new([0u8; 4096]));
        let target = as_.mmap(None, 4096, VmaProt::READ | VmaProt::EXEC,
            VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }, false).unwrap();
        let owned = [pe::OwnedModule { name: b"imm32.dll".to_vec(), blob }];
        let loaded = load_owned_pe_module_graph(&owned, &as_, &AnyResolver(target.as_u64()), 0, None)
            .unwrap_or_else(|error| panic!("imm32 graph load failed: {error:?}"));
        assert_eq!(loaded.len(), 1);
    }

    #[test]
    fn installed_wine_imm32_binds_every_import_against_the_installed_dependencies() {
        let dir = std::path::Path::new("/usr/lib64/wine/x86_64-windows");
        if !dir.join("imm32.dll").is_file() { return; }
        let blob = std::fs::read(dir.join("imm32.dll")).unwrap();
        let parsed = pe::parse(&blob).unwrap();
        let mut dependency_blobs = Vec::new();
        for import in parsed.imports().unwrap() {
            let name = alloc::string::String::from_utf8_lossy(import.name).to_ascii_lowercase();
            if name == "ntdll.dll" || dependency_blobs.iter().any(|(known, _)| *known == name) { continue; }
            let bytes = std::fs::read(dir.join(&name)).unwrap_or_else(|_| panic!("dependency {name} must be installed"));
            dependency_blobs.push((name, bytes));
        }
        let mut exports = Vec::new();
        for (index, (name, bytes)) in dependency_blobs.iter().enumerate() {
            exports.push(PeExportModule { name: name.as_bytes(), image: pe::parse(bytes).unwrap(), base: 0x7f00_0000_0000 + (index as u64) * 0x0100_0000 });
        }
        // Forwarded exports (kernel32!HeapAlloc -> ntdll, user32!DefWindowProcW
        // -> win32u) bind only through the graph resolver; the plain export
        // resolver refuses every forwarder.
        struct NtdllOnly;
        impl ImportResolver for NtdllOnly {
            fn resolve(&self, dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
                if dll.eq_ignore_ascii_case(b"ntdll.dll") { Ok(0x7fff_0000_0000) } else { Err(pe::Error::Unsupported) }
            }
        }
        let references: Vec<PeExportRef<'_, '_>> = exports.iter().map(|module| PeExportRef { name: module.name, image: &module.image, base: module.base }).collect();
        let plain = PeExportResolver { modules: &exports };
        let heap_alloc = pe::ImportThunk::Name { hint: 0, name: b"HeapAlloc" };
        assert!(plain.resolve(b"kernel32.dll", &heap_alloc).is_err(), "a forwarder must not bind through the plain export resolver");
        let table = PeGraphResolver { modules: &references, fallback: &NtdllOnly, api_set: None };
        let mut unresolved = Vec::new();
        for import in parsed.imports().unwrap() {
            for thunk in parsed.import_thunks(&import).unwrap() {
                if table.resolve(import.name, &thunk).is_err() {
                    unresolved.push(alloc::format!("{}!{:?}", alloc::string::String::from_utf8_lossy(import.name), thunk));
                }
            }
        }
        assert!(unresolved.is_empty(), "imports the installed DLL set cannot bind: {unresolved:?}");
    }

    #[test]
    fn loaded_wine_advapi_initializer_keeps_executable_code_backed() {
        let path = std::path::Path::new("/usr/lib64/wine/x86_64-windows/advapi32.dll");
        if !path.is_file() { return; }
        let blob = std::fs::read(path).expect("installed Wine advapi32 must be readable");
        let parsed = pe::parse(&blob).expect("installed Wine advapi32 must parse");
        assert_eq!(parsed.entry_rva, 0x12280);
        struct AnyResolver(u64);
        impl ImportResolver for AnyResolver {
            fn resolve(&self, _dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> { Ok(self.0) }
        }
        let as_ = AddressSpace::new(0x200_000).unwrap();
        let base = UserVirtAddr::new(parsed.image_base).unwrap();
        let data = as_.stash_bytes(alloc::boxed::Box::new([0u8; 4096]));
        let target = as_.mmap(None, 4096, VmaProt::READ | VmaProt::EXEC,
            VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }, false).unwrap();
        let image = load_pe_image_with_resolver_at(&blob, &as_, &AnyResolver(target.as_u64()), Some(base), 0).unwrap();
        let entry = as_.find_vma(image.entry).expect("initializer must remain mapped");
        assert!(entry.prot.contains(VmaProt::EXEC));
        let data = match entry.backing { VmaBacking::KernelBytes { data, off } => (data, off), _ => panic!("initializer must use PE bytes") };
        let offset = data.1 + (image.entry.as_u64() - entry.start.as_u64()) as usize;
        assert_eq!(&data.0[offset..offset + 5], &[0xe9, 0xcb, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn non_executable_transfer_address_rejects_and_rolls_back_image() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let mut blob = tiny_pe();
        // IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE is deliberately absent:
        // the entry RVA is mapped, but its final VMA is not executable.
        blob[0x188 + 36..0x188 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        assert_eq!(load_pe_image(&blob, &as_), Err(pe::Error::Einval));
        assert_eq!(as_.vma_count(), 0, "failed transfer validation must unmap the image");
    }

    #[test]
    fn unresolved_import_target_rejects_before_image_commit() {
        struct BadResolver(u64);
        impl ImportResolver for BadResolver {
            fn resolve(&self, _dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
                Ok(self.0)
            }
        }
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let data = as_.stash_bytes(alloc::boxed::Box::new([0u8; 4096]));
        let target = as_.mmap(None, 4096, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }, false).unwrap();
        assert_eq!(load_pe_image_with_resolver(&imported_pe(), &as_, &BadResolver(target.as_u64())), Err(pe::Error::Einval));
        assert_eq!(as_.vma_count(), 1, "invalid IAT target must roll back the image");
    }

    #[test]
    fn unmapped_or_non_user_import_target_rejects_before_image_commit() {
        struct BadResolver(u64);
        impl ImportResolver for BadResolver {
            fn resolve(&self, _dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
                Ok(self.0)
            }
        }
        for target in [0x1234_5678_9abc_def0, u64::MAX] {
            let as_ = AddressSpace::new(0x40_000).unwrap();
            assert_eq!(load_pe_image_with_resolver(&imported_pe(), &as_, &BadResolver(target)), Err(pe::Error::Einval));
            assert_eq!(as_.vma_count(), 0, "failed IAT target must roll back the image");
        }
    }

    #[test]
    fn installed_wine_notepad_catalog_covers_its_transitive_runtime_graph() {
        let roots = [
            "/usr/lib64/wine/x86_64-windows",
            "/usr/lib/wine/x86_64-windows",
        ];
        let Some(root) = roots.iter().find(|root| {
            std::path::Path::new(root).join("notepad.exe").is_file()
        }) else { return };
        let notepad = std::fs::read(std::path::Path::new(root).join("notepad.exe"))
            .expect("installed Wine Notepad must be readable");
        let mut catalog = pe::catalog::ModuleCatalog::new();
        for entry in std::fs::read_dir(root).expect("Wine DLL directory must be readable") {
            let entry = entry.expect("Wine DLL directory entry must be readable");
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("dll") { continue; }
            let name = path.file_name().and_then(|name| name.to_str()).expect("Wine DLL name must be UTF-8");
            if name.eq_ignore_ascii_case("ntdll.dll") { continue; }
            let blob = std::fs::read(&path).expect("Wine DLL must be readable");
            catalog.add(name.as_bytes(), &blob).expect("Wine DLL must satisfy the PE catalog contract");
        }
        let source = &catalog;
        let modules = pe::discover_owned_modules_with_builtins(
            b"notepad.exe", &notepad, &source, |name| name.eq_ignore_ascii_case(b"ntdll.dll"),
        ).expect("installed Wine Notepad dependency graph must discover");
        assert!(modules.len() > 10, "Notepad coverage must include a real DLL graph");
        assert!(modules.iter().any(|module| module.name.eq_ignore_ascii_case(b"kernel32.dll")));
        assert!(modules.iter().any(|module| module.name.eq_ignore_ascii_case(b"user32.dll")));
    }

    #[test]
    fn runtime_registration_preflights_mapped_catalog_metadata() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let blob = exported_pe();
        let image = load_pe_image(&blob, &as_).unwrap();
        let loaded = [PeLoadedModule { name: b"dep.dll".as_slice(), image }];
        let owned = [pe::OwnedModule { name: b"dep.dll".to_vec(), blob }];
        let registrations = pe_modules::prepare_registrations(&loaded, &owned).unwrap();
        assert_eq!(registrations.len(), 1);
        assert_eq!(registrations[0].module.base, image.base);
        assert!(registrations[0].export_rvas.is_some());
        pe_modules::clear(as_.root_pa());
    }

    #[test]
    fn runtime_registration_rejects_bad_unwind_metadata_before_publication() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let valid = exported_pe();
        let image = load_pe_image(&valid, &as_).unwrap();
        let vmas_before = as_.vma_count();
        let mut blob = valid;
        let exception = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8;
        blob[exception..exception + 4].copy_from_slice(&0x3ff8u32.to_le_bytes());
        blob[exception + 4..exception + 8].copy_from_slice(&12u32.to_le_bytes());
        let loaded = [PeLoadedModule { name: b"dep.dll".as_slice(), image }];
        let owned = [pe::OwnedModule { name: b"dep.dll".to_vec(), blob }];
        assert_eq!(pe_modules::prepare_registrations(&loaded, &owned), Err(pe::Error::Einval));
        assert_eq!(as_.vma_count(), vmas_before);
        pe_modules::clear(as_.root_pa());
    }
