
    use super::*;
    use alloc::{vec, vec::Vec};
    use core::cell::RefCell;

    struct TracingNtRuntime<'a> { runtime: &'a NtRuntime, missing: RefCell<Option<(Vec<u8>, Vec<u8>)>> }
    impl ImportResolver for TracingNtRuntime<'_> {
        fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
            let result = self.runtime.resolve(dll, import);
            if result.is_err() && self.missing.borrow().is_none() {
                let name = match import { pe::ImportThunk::Name { name, .. } => name.to_vec(), pe::ImportThunk::Ordinal(value) => value.to_le_bytes().to_vec() };
                *self.missing.borrow_mut() = Some((dll.to_vec(), name));
            }
            result
        }
    }

    fn tiny_pe() -> alloc::vec::Vec<u8> {
        let mut b = vec![0u8; 0x600]; b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let o = 0x98; b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes()); b[o + 16..o + 20].copy_from_slice(&0x1010u32.to_le_bytes()); b[o + 24..o + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes()); b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes()); b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes()); b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
        let s = 0x188; b[s..s + 8].copy_from_slice(b".text\0\0\0"); b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[s + 36..s + 40].copy_from_slice(&(0x6000_0020u32).to_le_bytes()); b[0x410] = 0xcc; b
    }

    #[test]
    fn a_loaded_image_answers_one_allocation_base_from_every_fragment() {
        let as_ = AddressSpace::new(0x7_4100).unwrap();
        let image = load_pe_image_unbound(&tiny_pe(), &as_).unwrap();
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

    #[test]
    fn installed_wine_notepad_graph_loads_native_ntdll_surface() {
        let roots = [
            "/usr/lib64/wine/x86_64-windows",
            "/usr/lib/wine/x86_64-windows",
        ];
        let Some(root) = roots.iter().find(|root| std::path::Path::new(root).join("notepad.exe").is_file()) else { return };
        let notepad_path = std::path::Path::new(root).join("notepad.exe");
        let notepad = std::fs::read(&notepad_path).expect("installed Wine Notepad must be readable");
        let mut catalog = pe::catalog::ModuleCatalog::new();
        for entry in std::fs::read_dir(root).expect("Wine DLL directory must be readable") {
            let path = entry.expect("Wine DLL directory entry must be readable").path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("dll") { continue; }
            let name = path.file_name().and_then(|name| name.to_str()).expect("Wine DLL name must be UTF-8");
            if name.eq_ignore_ascii_case("ntdll.dll") { continue; }
            let blob = std::fs::read(&path).expect("Wine DLL must be readable");
            catalog.add(name.as_bytes(), &blob).expect("Wine DLL must satisfy the PE catalog contract");
        }
        let as_ = AddressSpace::new(0x100_000).expect("Notepad integration address space must initialize");
        let runtime = map_nt_runtime(&as_).expect("native NTDLL runtime must map");
        let tracing_runtime = TracingNtRuntime { runtime: &runtime, missing: RefCell::new(None) };
        let result = load_pe_process_with_catalog_with_fallback(&notepad, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\notepad.exe", command_line: "notepad.exe",
            environment: &[], process_id: 42, thread_id: 43, api_set: None,
        }, 0x7000_0000, &runtime, &tracing_runtime, &catalog, None);
        assert!(result.is_ok(), "native NTDLL surface must load the installed Wine Notepad graph");
        let process = result.unwrap();
        assert!(process.initializer_trampoline.is_some(), "Notepad must enter through the PE startup continuation");
        assert_ne!(process.entry.rip, process.image.entry, "catalog PE entry must not fall through without a return path");
        assert_eq!(process.startup.image_entry, process.image.entry);
        assert_eq!(process.startup.transfer_entry, process.entry.rip);
        assert_eq!(process.startup.peb, process.environment.peb);
        assert_eq!(process.startup.teb, process.environment.teb);
        assert!(as_.vma_count() > 1, "Notepad image and dependencies must remain mapped after loading");
    }

    #[test]
    fn installed_wine_imm32_graph_loads_as_a_dynamic_attach_candidate() {
        let roots = [
            "/usr/lib64/wine/x86_64-windows",
            "/usr/lib/wine/x86_64-windows",
        ];
        let Some(root) = roots.iter().find(|root| {
            std::path::Path::new(root).join("imm32.dll").is_file()
        }) else { return };
        let image = std::fs::read(std::path::Path::new(root).join("imm32.dll"))
            .expect("installed Wine imm32 must be readable");
        let mut catalog = pe::catalog::ModuleCatalog::new();
        for entry in std::fs::read_dir(root).expect("Wine DLL directory must be readable") {
            let path = entry.expect("Wine DLL directory entry must be readable").path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("dll") { continue; }
            let name = path.file_name().and_then(|name| name.to_str()).expect("Wine DLL name must be UTF-8");
            if name.eq_ignore_ascii_case("ntdll.dll") { continue; }
            let blob = std::fs::read(&path).expect("Wine DLL must be readable");
            catalog.add(name.as_bytes(), &blob).expect("Wine DLL must satisfy the PE catalog contract");
        }
        let as_ = AddressSpace::new(0x100_000).expect("imm32 integration address space must initialize");
        let runtime = map_nt_runtime(&as_).expect("native NTDLL runtime must map");
        let process = load_pe_process_with_catalog(&image, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\Windows\\System32\\imm32.dll",
            command_line: "imm32.dll", environment: &[], process_id: 42, thread_id: 43, api_set: None,
        }, 0x7000_0000, &runtime, &catalog);
        assert!(process.is_ok(), "imm32 must be loadable for user32 dynamic attach");
        let process = process.unwrap();
        assert!(!process.initializers.is_empty(), "imm32 must expose a process-attach initializer");
        assert!(process.initializer_trampoline.is_some(), "dynamic attach candidate must have an initializer path");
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
    fn maps_executable_ntdll_stub_page_and_resolves_implemented_services() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let vma = as_.find_vma(runtime.base).unwrap();
        assert!(vma.prot.contains(VmaProt::READ) && vma.prot.contains(VmaProt::EXEC));
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("NTDLL stubs must be kernel-backed") };
        assert_eq!(&data[..4], &[0x57, 0x56, 0x48, 0x89]);
        let address = runtime.resolve(b"NtDlL.DlL", &pe::ImportThunk::Name { hint: 0, name: b"NtClose" }).unwrap();
        assert!(address >= runtime.base.as_u64() && address < runtime.base.as_u64() + runtime.bytes as u64);
        let multiple = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtWaitForMultipleObjects" }).unwrap();
        assert!(multiple >= runtime.base.as_u64() && multiple < runtime.base.as_u64() + runtime.bytes as u64);
        let process_query = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtQueryInformationProcess" }).unwrap();
        assert!(process_query >= runtime.base.as_u64() && process_query < runtime.base.as_u64() + runtime.bytes as u64);
        let make_permanent = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtMakePermanentObject" }).unwrap();
        assert!(make_permanent >= runtime.base.as_u64() && make_permanent < runtime.base.as_u64() + runtime.bytes as u64);
        let create_thread = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtCreateThreadEx" }).unwrap();
        assert!(create_thread >= runtime.base.as_u64() && create_thread < runtime.base.as_u64() + runtime.bytes as u64);
        for name in [b"NtTerminateThread".as_slice(), b"NtQueryInformationThread".as_slice()] {
            let address = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name }).unwrap();
            assert!(address >= runtime.base.as_u64() && address < runtime.base.as_u64() + runtime.bytes as u64);
        }
        for name in [b"RtlAllocateHeap".as_slice(), b"RtlFreeHeap".as_slice()] {
            let address = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name }).unwrap();
            assert!(address >= runtime.base.as_u64() && address < runtime.base.as_u64() + runtime.bytes as u64);
        }
        for name in [b"NtdllDefWindowProc_A".as_slice(), b"NtdllDefWindowProc_W".as_slice(), b"RtlUnwind".as_slice(), b"NtCreateSemaphore".as_slice(), b"NtReleaseSemaphore".as_slice(), b"NtCreateMutant".as_slice(), b"NtReleaseMutant".as_slice(), b"NtQueryMutant".as_slice(), b"NtLockFile".as_slice(), b"NtUnlockFile".as_slice(), b"NtDuplicateObject".as_slice(), b"NtCreateTimer".as_slice(), b"NtSetTimer".as_slice(), b"NtCancelTimer".as_slice(), b"NtCreateIoCompletion".as_slice(), b"NtSetIoCompletion".as_slice(), b"NtRemoveIoCompletion".as_slice(), b"NtSignalAndWaitForSingleObject".as_slice(), b"NtOpenProcessToken".as_slice(), b"NtOpenThreadToken".as_slice(), b"NtQueryInformationToken".as_slice(), b"RtlInitUnicodeString".as_slice(), b"RtlInitUnicodeStringEx".as_slice(), b"NtQueryObject".as_slice(), b"RtlInitAnsiString".as_slice(), b"RtlInitAnsiStringEx".as_slice(), b"NtQuerySecurityObject".as_slice(), b"RtlQueryPerformanceCounter".as_slice(), b"RtlQueryPerformanceFrequency".as_slice(), b"NtRenameKey".as_slice(), b"NtSetSecurityObject".as_slice(), b"RtlAddAccessAllowedAce".as_slice(), b"RtlAddAccessAllowedAceEx".as_slice(), b"RtlAddAccessDeniedAce".as_slice(), b"RtlAddAccessDeniedAceEx".as_slice(), b"RtlAddAce".as_slice(), b"RtlAddAuditAccessAce".as_slice(), b"RtlAddAuditAccessAceEx".as_slice(), b"RtlCreateAcl".as_slice(), b"RtlCreateSecurityDescriptor".as_slice(), b"RtlCreateUnicodeStringFromAsciiz".as_slice(), b"RtlDosPathNameToNtPathName_U".as_slice()] {
            let address = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name }).unwrap();
            assert!(address >= runtime.base.as_u64() && address < runtime.base.as_u64() + runtime.bytes as u64);
        }
        assert_eq!(runtime.resolve(b"kernel32.dll", &pe::ImportThunk::Name { hint: 0, name: b"ExitProcess" }), Err(pe::Error::Unsupported));
        let capture = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlCaptureContext" }).unwrap();
        assert!(capture >= runtime.base.as_u64() && capture < runtime.base.as_u64() + runtime.bytes as u64);
        let create_atoms = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlCreateAtomTable" }).unwrap();
        assert!(create_atoms >= runtime.base.as_u64() && create_atoms < runtime.base.as_u64() + runtime.bytes as u64);
        let create_heap = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlCreateHeap" }).unwrap();
        assert!(create_heap >= runtime.base.as_u64() && create_heap < runtime.base.as_u64() + runtime.bytes as u64);
        let create_unicode = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlCreateUnicodeString" }).unwrap();
        assert!(create_unicode >= runtime.base.as_u64() && create_unicode < runtime.base.as_u64() + runtime.bytes as u64);
        let delete_atom = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlDeleteAtomFromAtomTable" }).unwrap();
        assert!(delete_atom >= runtime.base.as_u64() && delete_atom < runtime.base.as_u64() + runtime.bytes as u64);
        let deregister_wait = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlDeregisterWait" }).unwrap();
        assert!(deregister_wait >= runtime.base.as_u64() && deregister_wait < runtime.base.as_u64() + runtime.bytes as u64);
        for name in [b"RtlDestroyAtomTable" as &[u8], b"RtlDestroyHeap", b"RtlDetermineDosPathNameType_U", b"RtlDosPathNameToNtPathName_U_WithStatus", b"RtlExitUserProcess", b"RtlGetProcessHeaps", b"RtlGetUserInfoHeap", b"RtlImageNtHeader", b"RtlIsNameLegalDOS8Dot3", b"RtlLockHeap", b"RtlUnlockHeap", b"RtlLookupAtomInAtomTable", b"RtlOemStringToUnicodeString", b"RtlQueryAtomInAtomTable", b"RtlRegisterWait", b"RtlRestoreContext", b"RtlSetIoCompletionCallback", b"RtlGetLastWin32Error", b"RtlRestoreLastWin32Error", b"RtlSetLastWin32Error", b"RtlSetSearchPathMode", b"RtlSetUnhandledExceptionFilter", b"RtlSetUserValueHeap", b"RtlTimeFieldsToTime", b"RtlTimeToTimeFields", b"RtlUnicodeStringToAnsiSize", b"RtlUnicodeStringToAnsiString", b"RtlUnicodeStringToInteger", b"RtlUnicodeStringToOemSize", b"RtlUnicodeStringToOemString", b"RtlUnicodeToMultiByteN"] {
            let address = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name }).unwrap();
            assert!(address >= runtime.base.as_u64() && address < runtime.base.as_u64() + runtime.bytes as u64);
        }
        let multibyte_size = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlUnicodeToMultiByteSize" }).unwrap();
        assert!(multibyte_size >= runtime.base.as_u64() && multibyte_size < runtime.base.as_u64() + runtime.bytes as u64);
        let oem = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlUnicodeToOemN" }).unwrap();
        assert!(oem >= runtime.base.as_u64() && oem < runtime.base.as_u64() + runtime.bytes as u64);
        let upcase = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlUpcaseUnicodeString" }).unwrap();
        assert!(upcase >= runtime.base.as_u64() && upcase < runtime.base.as_u64() + runtime.bytes as u64);
        let upper_char = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlUpperChar" }).unwrap();
        assert!(upper_char >= runtime.base.as_u64() && upper_char < runtime.base.as_u64() + runtime.bytes as u64);
        let wcsicmp = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"_wcsicmp" }).unwrap();
        assert!(wcsicmp >= runtime.base.as_u64() && wcsicmp < runtime.base.as_u64() + runtime.bytes as u64);
        let wcsnicmp = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"_wcsnicmp" }).unwrap();
        assert!(wcsnicmp >= runtime.base.as_u64() && wcsnicmp < runtime.base.as_u64() + runtime.bytes as u64);
        let isalpha = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"isalpha" }).unwrap();
        assert!(isalpha >= runtime.base.as_u64() && isalpha < runtime.base.as_u64() + runtime.bytes as u64);
        let islower = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"islower" }).unwrap();
        assert!(islower >= runtime.base.as_u64() && islower < runtime.base.as_u64() + runtime.bytes as u64);
        let memcpy = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"memcpy" }).unwrap();
        assert!(memcpy >= runtime.base.as_u64() && memcpy < runtime.base.as_u64() + runtime.bytes as u64);
        let memmove = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"memmove" }).unwrap();
        assert!(memmove >= runtime.base.as_u64() && memmove < runtime.base.as_u64() + runtime.bytes as u64);
        let memset = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"memset" }).unwrap();
        assert!(memset >= runtime.base.as_u64() && memset < runtime.base.as_u64() + runtime.bytes as u64);
        let strcat = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"strcat" }).unwrap();
        assert!(strcat >= runtime.base.as_u64() && strcat < runtime.base.as_u64() + runtime.bytes as u64);
        let strchr = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"strchr" }).unwrap();
        assert!(strchr >= runtime.base.as_u64() && strchr < runtime.base.as_u64() + runtime.bytes as u64);
        let strcpy = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"strcpy" }).unwrap();
        assert!(strcpy >= runtime.base.as_u64() && strcpy < runtime.base.as_u64() + runtime.bytes as u64);
        let strlen = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"strlen" }).unwrap();
        assert!(strlen >= runtime.base.as_u64() && strlen < runtime.base.as_u64() + runtime.bytes as u64);
        let strpbrk = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"strpbrk" }).unwrap();
        assert!(strpbrk >= runtime.base.as_u64() && strpbrk < runtime.base.as_u64() + runtime.bytes as u64);
        let strrchr = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"strrchr" }).unwrap();
        assert!(strrchr >= runtime.base.as_u64() && strrchr < runtime.base.as_u64() + runtime.bytes as u64);
        let tolower = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"tolower" }).unwrap();
        assert!(tolower >= runtime.base.as_u64() && tolower < runtime.base.as_u64() + runtime.bytes as u64);
        let wcscat = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcscat" }).unwrap();
        assert!(wcscat >= runtime.base.as_u64() && wcscat < runtime.base.as_u64() + runtime.bytes as u64);
        let wcschr = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcschr" }).unwrap();
        assert!(wcschr >= runtime.base.as_u64() && wcschr < runtime.base.as_u64() + runtime.bytes as u64);
        let wcscmp = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcscmp" }).unwrap();
        assert!(wcscmp >= runtime.base.as_u64() && wcscmp < runtime.base.as_u64() + runtime.bytes as u64);
        let wcscpy = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcscpy" }).unwrap();
        assert!(wcscpy >= runtime.base.as_u64() && wcscpy < runtime.base.as_u64() + runtime.bytes as u64);
        let wcslen = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcslen" }).unwrap();
        assert!(wcslen >= runtime.base.as_u64() && wcslen < runtime.base.as_u64() + runtime.bytes as u64);
        let wcsncmp = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcsncmp" }).unwrap();
        assert!(wcsncmp >= runtime.base.as_u64() && wcsncmp < runtime.base.as_u64() + runtime.bytes as u64);
        let wcsrchr = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcsrchr" }).unwrap();
        assert!(wcsrchr >= runtime.base.as_u64() && wcsrchr < runtime.base.as_u64() + runtime.bytes as u64);
        let wcstoul = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wcstoul" }).unwrap();
        assert!(wcstoul >= runtime.base.as_u64() && wcstoul < runtime.base.as_u64() + runtime.bytes as u64);
        let dbg_header = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"__wine_dbg_header" }).unwrap();
        assert!(dbg_header >= runtime.base.as_u64() && dbg_header < runtime.base.as_u64() + runtime.bytes as u64);
        let dbg_output = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"__wine_dbg_output" }).unwrap();
        assert!(dbg_output >= runtime.base.as_u64() && dbg_output < runtime.base.as_u64() + runtime.bytes as u64);
        let dbg_strdup = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"__wine_dbg_strdup" }).unwrap();
        assert!(dbg_strdup >= runtime.base.as_u64() && dbg_strdup < runtime.base.as_u64() + runtime.bytes as u64);
        let guid_from_string = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlGUIDFromString" }).unwrap();
        let random = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlRandom" }).unwrap();
        assert!(random >= runtime.base.as_u64() && random < runtime.base.as_u64() + runtime.bytes as u64);
        let host_version = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"wine_get_host_version" }).unwrap();
        assert!(host_version >= runtime.base.as_u64() && host_version < runtime.base.as_u64() + runtime.bytes as u64);
        let flush_slist = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlInterlockedFlushSList" }).unwrap();
        assert!(flush_slist >= runtime.base.as_u64() && flush_slist < runtime.base.as_u64() + runtime.bytes as u64);
        let push_slist = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlInterlockedPushEntrySList" }).unwrap();
        assert!(push_slist >= runtime.base.as_u64() && push_slist < runtime.base.as_u64() + runtime.bytes as u64);
        let try_enter = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlTryEnterCriticalSection" }).unwrap();
        assert!(try_enter >= runtime.base.as_u64() && try_enter < runtime.base.as_u64() + runtime.bytes as u64);
        let are_bits_clear = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlAreBitsClear" }).unwrap();
        assert!(are_bits_clear >= runtime.base.as_u64() && are_bits_clear < runtime.base.as_u64() + runtime.bytes as u64);
        let are_bits_set = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlAreBitsSet" }).unwrap();
        assert!(are_bits_set >= runtime.base.as_u64() && are_bits_set < runtime.base.as_u64() + runtime.bytes as u64);
        let initialize_bitmap = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlInitializeBitMap" }).unwrap();
        assert!(initialize_bitmap >= runtime.base.as_u64() && initialize_bitmap < runtime.base.as_u64() + runtime.bytes as u64);
        let lookup_function_entry = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlLookupFunctionEntry" }).unwrap();
        assert!(lookup_function_entry >= runtime.base.as_u64() && lookup_function_entry < runtime.base.as_u64() + runtime.bytes as u64);
        let pc_to_file_header = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlPcToFileHeader" }).unwrap();
        assert!(pc_to_file_header >= runtime.base.as_u64() && pc_to_file_header < runtime.base.as_u64() + runtime.bytes as u64);
        let set_bits = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlSetBits" }).unwrap();
        assert!(set_bits >= runtime.base.as_u64() && set_bits < runtime.base.as_u64() + runtime.bytes as u64);
        let time_to_seconds = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlTimeToSecondsSince1970" }).unwrap();
        assert!(time_to_seconds >= runtime.base.as_u64() && time_to_seconds < runtime.base.as_u64() + runtime.bytes as u64);
        let unwind_ex = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlUnwindEx" }).unwrap();
        assert!(unwind_ex >= runtime.base.as_u64() && unwind_ex < runtime.base.as_u64() + runtime.bytes as u64);
        let setjmp = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"_setjmp" }).unwrap();
        assert!(setjmp >= runtime.base.as_u64() && setjmp < runtime.base.as_u64() + runtime.bytes as u64);
        let setjmpex = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"_setjmpex" }).unwrap();
        assert!(setjmpex >= runtime.base.as_u64() && setjmpex < runtime.base.as_u64() + runtime.bytes as u64);
        let longjmp = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"longjmp" }).unwrap();
        assert!(longjmp >= runtime.base.as_u64() && longjmp < runtime.base.as_u64() + runtime.bytes as u64);
        let channel_flags = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"__wine_dbg_get_channel_flags" }).unwrap();
        assert!(channel_flags >= runtime.base.as_u64() && channel_flags < runtime.base.as_u64() + runtime.bytes as u64);
        let dll_full_name = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"LdrGetDllFullName" }).unwrap();
        assert!(dll_full_name >= runtime.base.as_u64() && dll_full_name < runtime.base.as_u64() + runtime.bytes as u64);
        let load_dll = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"LdrLoadDll" }).unwrap();
        assert!(load_dll >= runtime.base.as_u64() && load_dll < runtime.base.as_u64() + runtime.bytes as u64);
        let query_options = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"LdrQueryImageFileExecutionOptions" }).unwrap();
        assert!(query_options >= runtime.base.as_u64() && query_options < runtime.base.as_u64() + runtime.bytes as u64);
        let callback_return = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtCallbackReturn" }).unwrap();
        assert!(callback_return >= runtime.base.as_u64() && callback_return < runtime.base.as_u64() + runtime.bytes as u64);
        let open_directory = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtOpenDirectoryObject" }).unwrap();
        assert!(open_directory >= runtime.base.as_u64() && open_directory < runtime.base.as_u64() + runtime.bytes as u64);
        let find_actctx = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlFindActivationContextSectionString" }).unwrap();
        assert!(find_actctx >= runtime.base.as_u64() && find_actctx < runtime.base.as_u64() + runtime.bytes as u64);
        let image_directory = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlImageDirectoryEntryToData" }).unwrap();
        assert!(image_directory >= runtime.base.as_u64() && image_directory < runtime.base.as_u64() + runtime.bytes as u64);
        let image_rva = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlImageRvaToVa" }).unwrap();
        assert!(image_rva >= runtime.base.as_u64() && image_rva < runtime.base.as_u64() + runtime.bytes as u64);
        let user_pfn = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlInitializeNtUserPfn" }).unwrap();
        assert!(user_pfn >= runtime.base.as_u64() && user_pfn < runtime.base.as_u64() + runtime.bytes as u64);
        let mb_to_unicode = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlMultiByteToUnicodeN" }).unwrap();
        assert!(mb_to_unicode >= runtime.base.as_u64() && mb_to_unicode < runtime.base.as_u64() + runtime.bytes as u64);
        let mb_to_unicode_size = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlMultiByteToUnicodeSize" }).unwrap();
        assert!(mb_to_unicode_size >= runtime.base.as_u64() && mb_to_unicode_size < runtime.base.as_u64() + runtime.bytes as u64);
        for name in [b"RtlRetrieveNtUserPfn" as &[u8], b"RtlResetNtUserPfn"] {
            let address = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name }).unwrap();
            assert!(address >= runtime.base.as_u64() && address < runtime.base.as_u64() + runtime.bytes as u64);
        }
        let api_set = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"ApiSetQueryApiSetPresenceEx" }).unwrap();
        assert!(api_set >= runtime.base.as_u64() && api_set < runtime.base.as_u64() + runtime.bytes as u64);
        assert!(guid_from_string >= runtime.base.as_u64() && guid_from_string < runtime.base.as_u64() + runtime.bytes as u64);
    }

    #[test]
    fn native_runtime_export_catalog_matches_stub_addresses() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let close = resolve_nt_runtime_export(runtime.base.as_u64(), b"NtClose").unwrap();
        let unwind = resolve_nt_runtime_export(runtime.base.as_u64(), b"RtlUnwindEx").unwrap();
        let test_alert = resolve_nt_runtime_export(runtime.base.as_u64(), b"NtTestAlert").unwrap();
        let continue_ = resolve_nt_runtime_export(runtime.base.as_u64(), b"NtContinue").unwrap();
        let denormalize = resolve_nt_runtime_export(runtime.base.as_u64(), b"RtlDeNormalizeProcessParams").unwrap();
        let find = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlFindExportedRoutineByName" }).unwrap();
        assert_eq!(close, runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtClose" }).unwrap());
        assert_eq!(unwind, runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlUnwindEx" }).unwrap());
        assert!(find >= runtime.base.as_u64() && find < runtime.base.as_u64() + runtime.bytes as u64);
        assert!(test_alert >= runtime.base.as_u64() && test_alert < runtime.base.as_u64() + runtime.bytes as u64);
        assert!(continue_ >= runtime.base.as_u64() && continue_ < runtime.base.as_u64() + runtime.bytes as u64);
        assert!(denormalize >= runtime.base.as_u64() && denormalize < runtime.base.as_u64() + runtime.bytes as u64);
        assert!(resolve_nt_runtime_export(runtime.base.as_u64(), b"missing_export").is_none());
    }

    #[test]
    fn native_runtime_stubs_emit_canonical_service_selectors() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let selector = |name: &[u8]| {
            let address = resolve_nt_runtime_export(runtime.base.as_u64(), name).unwrap();
            let vma = as_.find_vma(UserVirtAddr::new(address).unwrap()).unwrap();
            let (data, off) = match vma.backing {
                VmaBacking::KernelBytes { data, off } => (data, off),
                _ => panic!("NTDLL stubs must be kernel-backed"),
            };
            let start = off as usize + (address - vma.start.as_u64()) as usize;
            assert_eq!(&data[start + 24..start + 26], &[0x48, 0xb8]);
            u64::from_le_bytes(data[start + 26..start + 34].try_into().unwrap())
        };
        assert_eq!(selector(b"RtlInitializeCriticalSectionEx"), syscall::nt::NtService::RtlInitializeCriticalSectionEx.entry());
        assert_eq!(selector(b"RtlDeNormalizeProcessParams"), syscall::nt::NtService::RtlDeNormalizeProcessParams.entry());
        assert_eq!(selector(b"RtlSetIoCompletionCallback"), syscall::nt::NtService::RtlSetIoCompletionCallback.entry());
        assert_ne!(selector(b"RtlInitializeCriticalSectionEx"), selector(b"RtlSetIoCompletionCallback"));
    }

    #[test]
    fn nt_open_directory_object_uses_a_syscall_stub_not_a_debug_breakpoint() {
        let open_index = ntdll_catalog::NTDLL_EXPORTS.iter().position(|name| *name == b"NtOpenDirectoryObject").unwrap();
        assert_eq!(runtime_stub_bytes(open_index), pe::nt_stub::X64_SIX_ARG_STUB_BYTES);
        // The breakpoint export is the one entry that must NOT be a service
        // trap: the ABI executes a breakpoint instruction at user privilege.
        let break_index = ntdll_catalog::NTDLL_EXPORTS.iter().position(|name| *name == b"DbgBreakPoint").unwrap();
        assert_eq!(runtime_stub_bytes(break_index), pe::nt_stub::X64_BREAKPOINT_STUB_BYTES);
        assert_eq!(ntdll_catalog::service_for_index(break_index), None);
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let open = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"NtOpenDirectoryObject" }).unwrap();
        let next = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 0, name: b"RtlFindActivationContextSectionString" }).unwrap();
        assert_eq!(next - open, pe::nt_stub::X64_SIX_ARG_STUB_BYTES as u64);
    }

    #[test]
    fn self_relative_security_conversion_preserves_the_full_x64_argument_shape() {
        assert_eq!(runtime_stub_bytes(88), pe::nt_stub::X64_SIX_ARG_STUB_BYTES);
    }

    #[test]
    fn native_runtime_publishes_wine_dispatcher_entry() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let address = resolve_nt_runtime_data_export(runtime.base.as_u64(), b"__wine_syscall_dispatcher").unwrap();
        assert!(address >= runtime.base.as_u64() && address + 8 <= runtime.base.as_u64() + runtime.bytes as u64);
        let vma = as_.find_vma(UserVirtAddr::new(address).unwrap()).unwrap();
        assert!(matches!(vma.backing, VmaBacking::KernelBytes { .. }));
        assert_ne!(address, runtime.wine_dispatcher);
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("Wine private exports must be kernel-backed") };
        let offset = (address - runtime.base.as_u64()) as usize;
        assert_eq!(&data[offset..offset + 8], &runtime.wine_dispatcher.to_le_bytes());
        assert_ne!(runtime.relay_call, runtime.wine_dispatcher);
    }

    #[test]
    fn native_runtime_publishes_wine_unix_dispatcher_and_table_handle() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let dispatcher = resolve_nt_runtime_data_export(runtime.base.as_u64(), b"__wine_unix_call_dispatcher").unwrap();
        let handle = resolve_nt_runtime_data_export(runtime.base.as_u64(), b"__wine_unixlib_handle").unwrap();
        assert_ne!(dispatcher, runtime.wine_unix_dispatcher);
        assert_ne!(handle, runtime.wine_unixlib_handle);
        assert_ne!(dispatcher, handle);
        let vma = as_.find_vma(UserVirtAddr::new(dispatcher).unwrap()).unwrap();
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("Wine private exports must be kernel-backed") };
        let offset = (dispatcher - runtime.base.as_u64()) as usize;
        assert_eq!(&data[offset..offset + 8], &runtime.wine_unix_dispatcher.to_le_bytes());
        let handle_offset = (handle - runtime.base.as_u64()) as usize;
        assert_eq!(&data[handle_offset..handle_offset + 8], &syscall::nt::WINE_UNIXLIB_HANDLE.to_le_bytes());
        let table = crate::elf_modules::unixlib_descriptor(as_.root_pa()).expect("native runtime must publish the Wine Unix table");
        assert_eq!(table.entry_count as usize, syscall::nt_wine_unix::WINE_UNIX_FUNCTION_COUNT);
        assert_eq!(table.entries, vec![runtime.wine_unix_dispatcher; syscall::nt_wine_unix::WINE_UNIX_FUNCTION_COUNT]);
        assert!(table.table_address >= runtime.base.as_u64() && table.table_address < runtime.base.as_u64() + runtime.bytes as u64);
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
    fn hello_pe_contains_a_real_native_terminate_entry_contract() {
        let mut blob = tiny_pe();
        let selector = (syscall::nt::NT_SERVICE_NAMESPACE | syscall::nt::NtService::TerminateProcess as u64).to_le_bytes();
        blob[0x410..0x412].copy_from_slice(&[0x48, 0xb8]);
        blob[0x412..0x41a].copy_from_slice(&selector);
        blob[0x41a..0x421].copy_from_slice(&[0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff]);
        blob[0x421..0x423].copy_from_slice(&[0x31, 0xd2]);
        blob[0x423..0x425].copy_from_slice(&[0x0f, 0x05]);
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let stack = as_.mmap(None, 0x8000, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, false).unwrap();
        let stack_top = stack.as_u64() + 0x8000;
        let process = load_pe_process_with_resolver_and_modules_and_params_with_stack_bounds(&blob, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\hello.exe", command_line: "hello.exe",
            environment: &[], process_id: 1, thread_id: 2, api_set: None,
        }, stack.as_u64(), stack_top, &RejectImports, &[], None).unwrap();
        let vma = as_.find_vma(process.image.entry).unwrap();
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("Hello PE text must be kernel-backed") };
        assert_eq!(&data[0x1010..0x1025], &blob[0x410..0x425]);
        assert_eq!(process.entry.rip, process.image.entry);
        assert_eq!(process.entry.personality, ExecutionPersonality::Nt);
        assert_eq!(process.entry.rsp.as_u64() % 16, 8);
        assert_eq!(process.startup.image_entry, process.image.entry);
        assert_eq!(process.startup.transfer_entry, process.entry.rip);
        assert_eq!(process.startup.stack_pointer, process.entry.rsp);
        assert_eq!(process.startup.gs_base, process.environment.teb);
        let env_vma = as_.find_vma(process.environment.base).unwrap();
        let data = match env_vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("PE environment must be kernel-backed") };
        let read64 = |offset: usize| u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        let teb = (process.environment.teb.as_u64() - process.environment.base.as_u64()) as usize;
        assert_eq!(read64(teb + 0x08), stack_top);
        assert_eq!(read64(teb + 0x10), stack.as_u64());
        assert_eq!(read64(teb + 0x1478), stack.as_u64());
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
    fn entry_transfer_rejects_stack_outside_canonical_vma_and_rolls_back() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let stack = as_.mmap(None, 0x8000, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, false).unwrap();
        let stack_top = stack.as_u64() + 0x8000;
        let vmas_before = as_.vma_count();
        let result = load_pe_process_with_resolver_and_modules_and_params_with_stack_bounds(
            &tiny_pe(), &as_, &process_env::EnvironmentInput { debug: None,
                image_base: 0, image_size: 0, image_path: "C:\\hello.exe",
                command_line: "hello.exe", environment: &[], process_id: 1, thread_id: 2, api_set: None,
            }, stack.as_u64(), stack_top + 0x1000, &RejectImports, &[], None);
        assert!(matches!(result, Err(pe::Error::Einval)));
        assert_eq!(as_.vma_count(), vmas_before);
    }

    #[test]
    fn failed_environment_setup_rolls_back_the_pe_mapping() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let result = load_pe_process(&tiny_pe(), &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0x1000_0000, image_size: 0x3000, image_path: "bad\0path",
            command_line: "notepad.exe", environment: &[], process_id: 1, thread_id: 1, api_set: None,
        }, 0x6000_0000);
        assert!(matches!(result, Err(pe::Error::Einval)));
        assert_eq!(as_.vma_count(), 0);
    }

    #[test]
    fn process_environment_derives_image_metadata_from_the_mapped_pe() {
        let as_ = AddressSpace::new(0x20_000).unwrap();
        let process = load_pe_process(&tiny_pe(), &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\notepad.exe",
            command_line: "notepad.exe", environment: &[], process_id: 1, thread_id: 1, api_set: None,
        }, 0x6000_0000).unwrap();
        let vma = as_.find_vma(process.environment.base).unwrap();
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("environment must be kernel-backed") };
        assert_eq!(u64::from_le_bytes(data[0x10..0x18].try_into().unwrap()), process.image.base);
        // Follow the loader's first-in-load-order link rather than coupling
        // this cross-module test to the private arena's module-slot offset.
        let ldr = u64::from_le_bytes(data[0x18..0x20].try_into().unwrap());
        let first = u64::from_le_bytes(data[(ldr - process.environment.base.as_u64() + 0x10) as usize..(ldr - process.environment.base.as_u64() + 0x18) as usize].try_into().unwrap());
        let module = (first - process.environment.base.as_u64()) as usize;
        assert_eq!(u32::from_le_bytes(data[module + 0x40..module + 0x44].try_into().unwrap()), process.image.size);
    }

    #[test]
    fn catalog_loader_maps_root_and_native_ntdll_fallback_as_one_process() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let catalog = pe::catalog::ModuleCatalog::new();
        let process = load_pe_process_with_catalog(&imported_pe(), &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\notepad.exe",
            command_line: "notepad.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None,
        }, 0x6000_0000, &runtime, &catalog).unwrap();
        assert_eq!(process.image.size, 0x4000);
        assert!(process.environment.bytes >= 0x4000);
        assert_eq!(process.entry.gs_base, process.environment.teb);
    }

    #[test]
    fn catalog_loader_prefers_native_ntdll_for_implemented_exports() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let mut catalog = pe::catalog::ModuleCatalog::new();
        let mut wine_ntdll = exported_pe();
        wine_ntdll[0x560..0x569].copy_from_slice(b"ntdll.dll");
        catalog.add(b"ntdll.dll", &wine_ntdll).unwrap();
        let process = load_pe_process_with_catalog(&imported_pe(), &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\root.exe",
            command_line: "root.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None,
        }, 0x6000_0000, &runtime, &catalog).unwrap();
        let vma = as_.find_vma(UserVirtAddr::new(process.image.base + 0x2090).unwrap()).unwrap();
        let data = match vma.backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("PE image must be kernel-backed") };
        let bound = u64::from_le_bytes(data[0x2090..0x2098].try_into().unwrap());
        let native = runtime.resolve(b"ntdll.dll", &pe::ImportThunk::Name { hint: 7, name: b"NtClose" }).unwrap();
        assert_eq!(bound, native);
        assert_ne!(bound, process.initializers[0].base + 0x1010);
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
    fn catalog_loader_emits_dependency_first_initializers() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let mut root = imported_pe();
        root[0x560..0x569].fill(0);
        root[0x560..0x567].copy_from_slice(b"dep.dll");
        let mut catalog = pe::catalog::ModuleCatalog::new();
        catalog.add(b"dep.dll", &exported_pe()).unwrap();
        let process = load_pe_process_with_catalog(&root, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\root.exe",
            command_line: "root.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None,
        }, 0x6000_0000, &runtime, &catalog).unwrap();
        assert_eq!(process.initializers.len(), 1);
        assert_eq!(process.initializers[0].entry.as_u64(), process.initializers[0].base + 0x1010);
        assert_eq!(process.initializer_trampoline.unwrap().entry, process.entry.rip);
        assert_ne!(process.entry.rip, process.image.entry);
    }

    #[test]
    fn catalog_loader_places_dependency_tls_callbacks_before_dll_attach() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let mut root = imported_pe(); root[0x560..0x569].fill(0); root[0x560..0x567].copy_from_slice(b"dep.dll");
        let mut dep = exported_pe();
        let tls = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        dep[tls..tls + 4].copy_from_slice(&0x1180u32.to_le_bytes()); dep[tls + 4..tls + 8].copy_from_slice(&40u32.to_le_bytes());
        dep[0x580 + 24..0x580 + 32].copy_from_slice(&(0x1000_0000u64 + 0x11d0).to_le_bytes());
        dep[0x5d0..0x5d8].copy_from_slice(&(0x1000_0000u64 + 0x1015).to_le_bytes()); dep[0x5d8..0x5e0].fill(0);
        assert_eq!(pe::parse(&dep).unwrap().tls_callback_rvas().unwrap(), vec![0x1015]);
        let mut catalog = pe::catalog::ModuleCatalog::new(); catalog.add(b"dep.dll", &dep).unwrap();
        let process = load_pe_process_with_catalog(&root, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\root.exe", command_line: "root.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None,
        }, 0x6000_0000, &runtime, &catalog).unwrap();
        assert_eq!(process.initializers.len(), 2);
        assert_eq!(process.initializers[0].entry.as_u64(), process.initializers[0].base + 0x1015);
        assert_eq!(process.initializers[1].entry.as_u64(), process.initializers[1].base + 0x1010);
    }

    #[test]
    fn direct_loader_runs_root_tls_callback_before_application_entry() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let mut root = exported_pe();
        let tls = 0x98 + 112 + pe::IMAGE_DIRECTORY_ENTRY_TLS * 8;
        root[tls..tls + 4].copy_from_slice(&0x1180u32.to_le_bytes()); root[tls + 4..tls + 8].copy_from_slice(&40u32.to_le_bytes());
        root[0x580 + 24..0x580 + 32].copy_from_slice(&(0x1000_0000u64 + 0x11d0).to_le_bytes());
        root[0x5d0..0x5d8].copy_from_slice(&(0x1000_0000u64 + 0x1015).to_le_bytes()); root[0x5d8..0x5e0].fill(0);
        let process = load_pe_process_with_resolver(&root, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\root.exe", command_line: "root.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None,
        }, 0x6000_0000, &RejectImports).unwrap();
        assert_eq!(process.initializers.len(), 1);
        assert_eq!(process.initializers[0].entry.as_u64(), process.image.base + 0x1015);
        assert_eq!(process.entry.rip, process.initializer_trampoline.unwrap().entry);
    }

    #[test]
    fn catalog_loader_rolls_back_mapped_images_on_invalid_module_name() {
        let as_ = AddressSpace::new(0x40_000).unwrap();
        let runtime = map_nt_runtime(&as_).unwrap();
        let mut root = imported_pe();
        root[0x560] = 0xff; root[0x561] = 0;
        let dependency = exported_pe();
        let mut catalog = pe::catalog::ModuleCatalog::new();
        catalog.add(&[0xff], &dependency).unwrap();
        let result = load_pe_process_with_catalog(&root, &as_, &process_env::EnvironmentInput { debug: None,
            image_base: 0, image_size: 0, image_path: "C:\\notepad.exe",
            command_line: "notepad.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None,
        }, 0x6000_0000, &runtime, &catalog);
        assert!(matches!(result, Err(pe::Error::Einval)));
        assert_eq!(as_.vma_count(), 1);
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
