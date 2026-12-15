use super::*;

#[test]
fn handle_alert_services_round_trip_without_using_thread_id_slots() {
    for service in [NtService::NtAlertThread, NtService::NtAlertResumeThread] {
        let input = SyscallArgs { a0: 0x44, a1: 0x4000, ..args() };
        assert_eq!(decode_entry(service.entry(), input), Some(NtCall { service, args: input }));
    }
}

#[test]
fn compositor_binding_has_distinct_tagged_service_and_preserves_fd() {
    let args = SyscallArgs { a0: 17, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 };
    let call = decode_entry(NtService::BindCompositor.entry(), args).unwrap();
    assert_eq!(call.service, NtService::BindCompositor);
    assert_eq!(call.args, args);
    assert!(decode_entry(552, args).is_none());
}

#[test]
fn wine_dispatcher_service_preserves_ordinal_and_argument_pointer() {
    let args = SyscallArgs { a0: 0x136b, a1: 0x1234_5678, a2: 9, a3: 8, a4: 7, a5: 6 };
    let call = decode(536, args).unwrap();
    assert_eq!(call.service, NtService::WineSyscall);
    assert_eq!(call.args, args);
}

#[test]
fn scalar_window_rectangle_service_preserves_signed_fields() {
    let args = SyscallArgs { a0: 0x44, a1: (-10i32) as u32 as u64, a2: 2, a3: 790, a4: 602, a5: 0 };
    let call = decode(537, args).unwrap();
    assert_eq!(call.service, NtService::SetWindowRectValues);
    assert_eq!(decode_window(call), Ok(NtWindowCall::SetRectValues { hwnd: 0x44, left: -10, top: 2, right: 790, bottom: 602 }));
}

#[test]
fn wine_unix_call_service_preserves_handle_code_and_arguments() {
    let args = SyscallArgs { a0: WINE_UNIXLIB_HANDLE, a1: 7, a2: 0x1234, a3: 0x55, a4: 0, a5: 0 };
    let call = decode(538, args).unwrap();
    assert_eq!(call.service, NtService::WineUnixCall);
    assert_eq!(call.args, args);
}

#[test]
fn window_timer_services_decode_without_colliding_with_nt_object_timers() {
    let args = SyscallArgs { a0: 0x44, a1: 9, a2: 25, a3: 0x1234, a4: 0, a5: 0 };
    let call = decode(539, args).unwrap();
    assert_eq!(call.service, NtService::SetWindowTimer);
    assert_eq!(decode_window(call), Ok(NtWindowCall::SetTimer { hwnd: 0x44, id: 9, timeout_ms: 25, proc: 0x1234 }));
    let call = decode(540, SyscallArgs { a0: 0x44, a1: 9, ..args }).unwrap();
    assert_eq!(decode_window(call), Ok(NtWindowCall::KillTimer { hwnd: 0x44, id: 9 }));
}

#[test]
fn test_alert_service_is_in_the_native_nt_namespace() {
    let call = decode(541, SyscallArgs { a0: 1, a1: 2, a2: 3, a3: 4, a4: 5, a5: 6 }).unwrap();
    assert_eq!(call.service, NtService::NtTestAlert);
    assert_eq!(decode_entry(NtService::NtTestAlert.entry(), call.args), Some(call));
}

#[test]
fn continue_service_is_in_the_native_nt_namespace() {
    let args = SyscallArgs { a0: 0x4000, a1: 1, a2: 0, a3: 0, a4: 0, a5: 0 };
    let call = decode(542, args).unwrap();
    assert_eq!(call.service, NtService::NtContinue);
    assert_eq!(decode_entry(NtService::NtContinue.entry(), args), Some(call));
}

    fn args() -> SyscallArgs { SyscallArgs { a0: u64::MAX, a1: 0x1122_3344_5566_7788, a2: 3, a3: 4, a4: 5, a5: 6 } }

    #[test]
    fn every_defined_service_decodes_without_argument_loss() {
        let input = args();
        assert_eq!(decode(0, input).unwrap().service, NtService::AllocateVirtualMemory);
        assert_eq!(decode(1, input).unwrap().service, NtService::FreeVirtualMemory);
        assert_eq!(decode(2, input).unwrap().service, NtService::ProtectVirtualMemory);
        let call = decode(3, input).unwrap();
        assert_eq!(call.service, NtService::QueryVirtualMemory);
        assert_eq!(call.args, input);
        assert_eq!(decode(4, input).unwrap().service, NtService::TerminateProcess);
        assert_eq!(decode(5, input).unwrap().service, NtService::CreateEvent);
        assert_eq!(decode(8, input).unwrap().service, NtService::ResetEvent);
        assert_eq!(decode(16, input).unwrap().service, NtService::QueryDirectoryFile);
        assert_eq!(decode(17, input).unwrap().service, NtService::WaitForMultipleObjects);
        assert_eq!(decode(18, input).unwrap().service, NtService::CreateSection);
        assert_eq!(decode(19, input).unwrap().service, NtService::MapViewOfSection);
        assert_eq!(decode(20, input).unwrap().service, NtService::UnmapViewOfSection);
        assert_eq!(decode(21, input).unwrap().service, NtService::QueryInformationProcess);
        assert_eq!(decode(22, input).unwrap().service, NtService::CreateThreadEx);
        assert_eq!(decode(23, input).unwrap().service, NtService::TerminateThread);
        assert_eq!(decode(24, input).unwrap().service, NtService::QueryInformationThread);
        assert_eq!(decode(27, input).unwrap().service, NtService::CreateWindow);
        assert_eq!(decode(28, input).unwrap().service, NtService::DestroyWindow);
        assert_eq!(decode(29, input).unwrap().service, NtService::PostMessage);
        assert_eq!(decode(30, input).unwrap().service, NtService::PeekMessage);
        assert_eq!(decode(31, input).unwrap().service, NtService::GetMessage);
        assert_eq!(decode(36, input).unwrap().service, NtService::CreateSemaphore); assert_eq!(decode(37, input).unwrap().service, NtService::ReleaseSemaphore); assert_eq!(decode(39, input).unwrap().service, NtService::CreateMutant); assert_eq!(decode(40, input).unwrap().service, NtService::ReleaseMutant); assert_eq!(decode(41, input).unwrap().service, NtService::QueryMutant); assert!(decode(38, input).is_none(), "slot 38 names no service");
        assert_eq!(decode(32, input).unwrap().service, NtService::DefaultWindowProc);
        assert_eq!(decode(46, input).unwrap().service, NtService::LockFile);
        assert_eq!(decode(47, input).unwrap().service, NtService::UnlockFile);
        assert_eq!(decode(48, input).unwrap().service, NtService::DuplicateObject);
        assert_eq!(decode(49, input).unwrap().service, NtService::CreateTimer);
        assert_eq!(decode(50, input).unwrap().service, NtService::SetTimer);
        assert_eq!(decode(51, input).unwrap().service, NtService::CancelTimer);
        assert_eq!(decode(61, input).unwrap().service, NtService::QueryObject);
        assert_eq!(decode(64, input).unwrap().service, NtService::QuerySecurityObject);
        assert_eq!(decode(67, input).unwrap().service, NtService::RenameKey);
        assert_eq!(decode(68, input).unwrap().service, NtService::SetSecurityObject);
        assert_eq!(decode(247, input).unwrap().service, NtService::NtAccessCheck);
        assert_eq!(decode(248, input).unwrap().service, NtService::NtAdjustGroupsToken);
        assert_eq!(decode(249, input).unwrap().service, NtService::NtAdjustPrivilegesToken);
        assert_eq!(decode(250, input).unwrap().service, NtService::NtAllocateLocallyUniqueId);
        assert_eq!(decode(251, input).unwrap().service, NtService::NtAllocateVirtualMemoryEx);
        assert_eq!(decode(252, input).unwrap().service, NtService::NtCancelIoFile);
        assert_eq!(decode(253, input).unwrap().service, NtService::NtCancelIoFileEx);
        assert_eq!(decode(254, input).unwrap().service, NtService::NtCancelSynchronousIoFile);
        assert_eq!(decode(255, input).unwrap().service, NtService::NtCompareObjects);
        assert_eq!(decode(256, input).unwrap().service, NtService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter);
        assert_eq!(decode(257, input).unwrap().service, NtService::NtCreateNamedPipeFile);
        assert_eq!(decode(258, input).unwrap().service, NtService::NtCreateSectionEx);
        assert_eq!(decode(259, input).unwrap().service, NtService::NtCreateSymbolicLinkObject);
        assert_eq!(decode(260, input).unwrap().service, NtService::NtCreateUserProcess);
        assert_eq!(decode(261, input).unwrap().service, NtService::NtDelayExecution);
        assert_eq!(decode(262, input).unwrap().service, NtService::NtDeleteKey);
        assert_eq!(decode(263, input).unwrap().service, NtService::NtDeleteValueKey);
        assert_eq!(decode(264, input).unwrap().service, NtService::NtDuplicateToken);
        assert_eq!(decode(265, input).unwrap().service, NtService::NtEnumerateKey);
        assert_eq!(decode(266, input).unwrap().service, NtService::NtEnumerateValueKey);
        assert_eq!(decode(267, input).unwrap().service, NtService::NtFilterToken);
        assert_eq!(decode(268, input).unwrap().service, NtService::NtFlushBuffersFile);
        assert_eq!(decode(642, input).unwrap().service, NtService::NtFlushBuffersFileEx);
        assert_eq!(decode(643, input).unwrap().service, NtService::NtFlushProcessWriteBuffers);
        assert_eq!(decode(644, input).unwrap().service, NtService::NtWaitForMultipleObjects32);
        assert_eq!(decode(645, input).unwrap().service, NtService::NtSetVolumeInformationFile);
        assert_eq!(decode(269, input).unwrap().service, NtService::NtFlushInstructionCache);
        assert_eq!(decode(270, input).unwrap().service, NtService::NtFlushKey);
    assert_eq!(decode(271, input).unwrap().service, NtService::NtFlushVirtualMemory);
    assert_eq!(decode(272, input).unwrap().service, NtService::NtGetContextThread);
    assert_eq!(decode(275, input).unwrap().service, NtService::NtGetWriteWatch);
    assert_eq!(decode(276, input).unwrap().service, NtService::NtImpersonateAnonymousToken);
    assert_eq!(decode(277, input).unwrap().service, NtService::NtIsProcessInJob);
    assert_eq!(decode(278, input).unwrap().service, NtService::NtLoadKey);
    assert_eq!(decode(279, input).unwrap().service, NtService::NtLockVirtualMemory);
    assert_eq!(decode(280, input).unwrap().service, NtService::NtMakeTemporaryObject);
    assert_eq!(decode(543, input).unwrap().service, NtService::NtMakePermanentObject);
    assert_eq!(decode(605, input).unwrap().service, NtService::NtOpenIoCompletion);
    assert_eq!(decode(606, input).unwrap().service, NtService::NtQueryIoCompletion);
    assert_eq!(decode(612, input).unwrap().service, NtService::NtCreateDirectoryObject);
    assert_eq!(decode(607, input).unwrap().service, NtService::NtOpenProcessTokenEx);
    assert_eq!(decode(611, input).unwrap().service, NtService::NtGetNextProcess);
    assert_eq!(decode(623, input).unwrap().service, NtService::NtCreateDebugObject);
    assert_eq!(decode(627, input).unwrap().service, NtService::NtDebugContinue);
    assert_eq!(decode(281, input).unwrap().service, NtService::NtMapViewOfSectionEx);
    assert_eq!(decode(282, input).unwrap().service, NtService::NtNotifyChangeDirectoryFile);
    assert_eq!(decode(283, input).unwrap().service, NtService::NtNotifyChangeKey);
    assert_eq!(decode(284, input).unwrap().service, NtService::NtOpenEvent);
    assert_eq!(decode(286, input).unwrap().service, NtService::NtOpenMutant);
    assert_eq!(decode(287, input).unwrap().service, NtService::NtOpenProcess);
    assert_eq!(decode(288, input).unwrap().service, NtService::NtOpenSection);
    assert_eq!(decode(289, input).unwrap().service, NtService::NtOpenSemaphore);
    assert_eq!(decode(290, input).unwrap().service, NtService::NtOpenSymbolicLinkObject);
    assert_eq!(decode(291, input).unwrap().service, NtService::NtOpenThread);
    assert_eq!(decode(292, input).unwrap().service, NtService::NtOpenTimer);
    assert_eq!(decode(293, input).unwrap().service, NtService::NtPrivilegeCheck);
    assert_eq!(decode(294, input).unwrap().service, NtService::NtPulseEvent);
    assert_eq!(decode(295, input).unwrap().service, NtService::NtQueryAttributesFile);
    assert_eq!(decode(296, input).unwrap().service, NtService::NtQueryDefaultLocale);
    assert_eq!(decode(297, input).unwrap().service, NtService::NtQueryDefaultUILanguage);
    assert_eq!(decode(300, input).unwrap().service, NtService::NtQueryInstallUILanguage);
    assert_eq!(decode(301, input).unwrap().service, NtService::NtQueryKey);
    assert_eq!(decode(302, input).unwrap().service, NtService::NtQueryPerformanceCounter);
    assert_eq!(decode(303, input).unwrap().service, NtService::NtQuerySymbolicLinkObject);
    assert_eq!(decode(304, input).unwrap().service, NtService::NtQuerySystemInformationEx);
    assert_eq!(decode(305, input).unwrap().service, NtService::NtQueryValueKey);
    assert_eq!(decode(306, input).unwrap().service, NtService::NtQueryVolumeInformationFile);
    assert_eq!(decode(307, input).unwrap().service, NtService::NtQueueApcThread);
    assert_eq!(decode(308, input).unwrap().service, NtService::NtQueueApcThreadEx2);
    assert_eq!(decode(309, input).unwrap().service, NtService::NtRaiseException);
    assert_eq!(decode(310, input).unwrap().service, NtService::NtReadFileScatter);
    assert_eq!(decode(311, input).unwrap().service, NtService::NtReadVirtualMemory);
    assert_eq!(decode(312, input).unwrap().service, NtService::NtRemoveIoCompletionEx);
    assert_eq!(decode(313, input).unwrap().service, NtService::NtResetWriteWatch);
    assert_eq!(decode(314, input).unwrap().service, NtService::NtResumeThread);
    assert_eq!(decode(315, input).unwrap().service, NtService::NtSaveKey);
    assert_eq!(decode(316, input).unwrap().service, NtService::NtSetContextThread);
    assert_eq!(decode(317, input).unwrap().service, NtService::NtSetInformationObject);
    assert_eq!(decode(318, input).unwrap().service, NtService::NtSetInformationToken);
    assert_eq!(decode(319, input).unwrap().service, NtService::NtSetInformationVirtualMemory);
    assert_eq!(decode(320, input).unwrap().service, NtService::NtSetSystemInformation);
    assert_eq!(decode(321, input).unwrap().service, NtService::NtSetSystemTime);
    assert_eq!(decode(322, input).unwrap().service, NtService::NtSetValueKey);
    assert_eq!(decode(323, input).unwrap().service, NtService::NtSuspendThread);
    assert_eq!(decode(324, input).unwrap().service, NtService::NtUnloadKey);
    assert_eq!(decode(325, input).unwrap().service, NtService::NtUnlockVirtualMemory);
    assert_eq!(decode(326, input).unwrap().service, NtService::NtUnmapViewOfSectionEx);
    assert_eq!(decode(327, input).unwrap().service, NtService::NtWriteFileGather);
    assert_eq!(decode(328, input).unwrap().service, NtService::NtWriteVirtualMemory);
    assert_eq!(decode(329, input).unwrap().service, NtService::NtYieldExecution);
    assert_eq!(decode(298, input).unwrap().service, NtService::NtQueryDirectoryObject);
    assert_eq!(decode(299, input).unwrap().service, NtService::NtQueryFullAttributesFile);
    assert_eq!(decode(293, input).unwrap().service, NtService::NtPrivilegeCheck);
        assert_eq!(decode(102, input).unwrap().service, NtService::AddAtom);
        assert_eq!(decode(103, input).unwrap().service, NtService::AssignProcessToJobObject);
        assert_eq!(decode(104, input).unwrap().service, NtService::CreateJobObject);
        assert_eq!(decode(105, input).unwrap().service, NtService::CreateMailslotFile);
        assert_eq!(decode(106, input).unwrap().service, NtService::DeleteAtom);
        assert_eq!(decode(107, input).unwrap().service, NtService::DeviceIoControlFile);
        assert_eq!(decode(108, input).unwrap().service, NtService::FindAtom);
        assert_eq!(decode(109, input).unwrap().service, NtService::FsControlFile);
        assert_eq!(decode(110, input).unwrap().service, NtService::OpenJobObject);
        assert_eq!(decode(111, input).unwrap().service, NtService::PowerInformation);
        assert_eq!(decode(112, input).unwrap().service, NtService::QueryInformationAtom);
        assert_eq!(decode(113, input).unwrap().service, NtService::QueryInformationJobObject);
        assert_eq!(decode(114, input).unwrap().service, NtService::QuerySection);
        assert_eq!(decode(115, input).unwrap().service, NtService::QuerySystemInformation);
        assert_eq!(decode(116, input).unwrap().service, NtService::QuerySystemTime);
        assert_eq!(decode(117, input).unwrap().service, NtService::SetInformationDebugObject);
        assert_eq!(decode(118, input).unwrap().service, NtService::SetInformationJobObject);
        assert_eq!(decode(119, input).unwrap().service, NtService::SetInformationProcess);
        assert_eq!(decode(120, input).unwrap().service, NtService::SetInformationThread);
        assert_eq!(decode(121, input).unwrap().service, NtService::SetThreadExecutionState);
        assert_eq!(decode(122, input).unwrap().service, NtService::TerminateJobObject);
        assert_eq!(decode(218, input).unwrap().service, NtService::CallbackReturn);
        assert_eq!(decode(219, input).unwrap().service, NtService::OpenDirectoryObject);
    }

    #[test]
    fn byte_range_lock_records_are_fixed_x64_shapes() {
        let input = SyscallArgs { a0: 0x1000, ..args() };
        assert_eq!(core::mem::size_of::<NtLockFileRequest>(), 32);
        assert_eq!(core::mem::align_of::<NtLockFileRequest>(), 8);
        assert_eq!(core::mem::size_of::<NtUnlockFileRequest>(), 32);
        assert_eq!(core::mem::align_of::<NtUnlockFileRequest>(), 8);
        assert_eq!(core::mem::size_of::<NtDuplicateObjectRequest>(), 48);
        assert!(matches!(decode_object(decode(48, input).unwrap()), Ok(NtObjectCall::DuplicateObject { .. })));
        assert!(matches!(decode_file(decode(46, input).unwrap()), Ok(NtFileCall::Lock { .. })));
        assert!(matches!(decode_file(decode(47, input).unwrap()), Ok(NtFileCall::Unlock { .. })));
    }



    #[test]
    fn window_services_validate_message_output_pointer_and_preserve_scalars() {
        let input = SyscallArgs { a0: 0x4000, a1: 9, a2: 0x1122, a3: 0x3344, a4: 1, a5: 0 };
        assert_eq!(decode_window(decode(29, input).unwrap()), Ok(NtWindowCall::Post {
            hwnd: 0x4000, message: 9, wparam: 0x1122, lparam: 0x3344,
        }));
        assert_eq!(decode_window(decode(30, input).unwrap()), Ok(NtWindowCall::Peek {
            message: UserPtr::new(0x4000).unwrap(), hwnd: 9, first: 0x1122, last: 0x3344, remove: 1,
        }));
        assert_eq!(decode_window(decode(30, SyscallArgs { a0: 3, ..input }).unwrap()), Err(Errno::Efault));
        assert_eq!(decode_window(decode(32, input).unwrap()), Ok(NtWindowCall::DefaultProc {
            hwnd: 0x4000, message: 9, wparam: 0x1122, lparam: 0x3344,
        }));
    }

    #[test]
    fn unknown_service_is_rejected_before_work_can_run() {
        assert_eq!(decode(u32::MAX, args()), None);
    }

    #[test]
    fn linux_numbers_cannot_accidentally_enter_the_nt_namespace() {
        assert_eq!(decode_entry(9, args()), None);
        assert_eq!(decode_entry(NT_SERVICE_NAMESPACE | 3, args()).unwrap().service, NtService::QueryVirtualMemory);
        assert_eq!(decode_entry(NT_SERVICE_NAMESPACE | 4, args()).unwrap().service, NtService::TerminateProcess);
    }

    #[test]
    fn service_encoder_round_trips_through_the_nt_namespace() {
        let args = args();
        for service in [NtService::AllocateVirtualMemory, NtService::Close, NtService::QueryDirectoryFile] {
            let call = decode_entry(service.entry(), args).unwrap();
            assert_eq!(call.service, service);
            assert_eq!(call.args, args);
        }
    }

    #[test]
    fn memory_decode_validates_all_pointer_registers_before_work() {
        let args = SyscallArgs { a0: u64::MAX, a1: 0x1000, a2: 0, a3: 0x2000, a4: 0x3000, a5: 4 };
        let call = decode(0, args).unwrap();
        assert!(matches!(decode_memory(call), Ok(NtMemoryCall::Allocate { .. })));
        let bad = decode(0, SyscallArgs { a1: 0x1004, ..args }).unwrap();
        assert_eq!(decode_memory(bad), Err(Errno::Efault));
    }

    #[test]
    fn each_memory_service_has_its_windows_pointer_shape() {
        let a = SyscallArgs { a0: u64::MAX, a1: 0x1000, a2: 0x2000, a3: 0x3000, a4: 0x4000, a5: 0x5000 };
        assert!(matches!(decode_memory(decode(1, a).unwrap()), Ok(NtMemoryCall::Free { .. })));
        assert!(matches!(decode_memory(decode(2, a).unwrap()), Ok(NtMemoryCall::Protect { .. })));
        assert!(matches!(decode_memory(decode(3, a).unwrap()), Ok(NtMemoryCall::Query { .. })));
    }

    #[test]
    fn query_memory_allows_wine_null_return_length() {
        let args = SyscallArgs { a0: u64::MAX, a1: 0x1000, a2: 1002, a3: 0x2000, a4: 16, a5: 0 };
        assert!(matches!(decode_memory(decode(3, args).unwrap()), Ok(NtMemoryCall::Query { return_length: None, .. })));
    }

    #[test]
    fn termination_keeps_the_process_handle_and_exit_status_scalar() {
        let call = decode(4, args()).unwrap();
        assert_eq!(decode_terminate(call), Ok((u64::MAX, 0x5566_7788u32)));
        assert_eq!(decode_terminate(decode(0, args()).unwrap()), Err(Errno::Enosys));
    }

    #[test]
    fn object_decode_validates_create_pointer_and_preserves_handle_ops() {
        let create = decode(5, SyscallArgs { a0: 0x1000, a1: 0x1f0003, a2: 0, a3: 1, a4: 1, a5: 0 }).unwrap();
        assert!(matches!(decode_object(create), Ok(NtObjectCall::CreateEvent { event_type: 1, initial_state: 1, .. }))); assert!(matches!(decode_object(decode(36, SyscallArgs { a0: 0x1000, a1: 0x1f0003, a2: 0, a3: 2, a4: 4, a5: 0 }).unwrap()), Ok(NtObjectCall::CreateSemaphore { initial: 2, maximum: 4, .. })));
        let garbage = decode(5, SyscallArgs { a4: 0x7f3a_c0de_0000_5600, ..create.args }).unwrap();
        assert!(matches!(decode_object(garbage), Ok(NtObjectCall::CreateEvent { initial_state: 0, .. })), "only the BOOLEAN byte is the state");
        let set = decode(5, SyscallArgs { a4: 0x7f3a_c0de_0000_5601, ..create.args }).unwrap();
        assert!(matches!(decode_object(set), Ok(NtObjectCall::CreateEvent { initial_state: 1, .. })));
        let bad = decode(5, SyscallArgs { a0: 0x1002, ..create.args }).unwrap();
        assert_eq!(decode_object(bad), Err(Errno::Efault));
        assert_eq!(decode_object(decode(6, args()).unwrap()), Ok(NtObjectCall::Close { handle: u64::MAX as u32 }));
        assert!(matches!(decode_object(decode(287, SyscallArgs { a0: 0x1000, a1: 0x001f_0fff, a2: 0, a3: 0x2000, ..args() }).unwrap()), Ok(NtObjectCall::OpenProcess { desired_access: 0x001f_0fff, attributes: None, .. })));
        assert!(matches!(decode_object(decode(291, SyscallArgs { a0: 0x1000, a1: 0x001f_03ff, a2: 0, a3: 0x2000, ..args() }).unwrap()), Ok(NtObjectCall::OpenThread { desired_access: 0x001f_03ff, attributes: None, .. })));
        let op_args = SyscallArgs { a0: u64::MAX, a1: 0, ..args() };
        assert_eq!(decode_object(decode(7, op_args).unwrap()), Ok(NtObjectCall::SetEvent { handle: u64::MAX as u32, previous: None }));
        assert_eq!(decode_object(decode(8, op_args).unwrap()), Ok(NtObjectCall::ResetEvent { handle: u64::MAX as u32, previous: None }));
        assert_eq!(decode_object(decode(294, op_args).unwrap()), Ok(NtObjectCall::PulseEvent { handle: u64::MAX as u32, previous: None }));
        assert!(matches!(decode_object(decode(9, SyscallArgs { a0: 7, a1: 1, a2: 0, ..args() }).unwrap()), Ok(NtObjectCall::WaitEvent { handle: 7, alertable: 1, timeout: None })));
        assert!(matches!(decode_object(decode(17, SyscallArgs { a0: 2, a1: 0x1000, a2: 1, a3: 1, a4: 0, ..args() }).unwrap()), Ok(NtObjectCall::WaitMultiple { count: 2, wait_type: 1, alertable: 1, timeout: None, .. })));
        assert!(matches!(decode_object(decode(644, SyscallArgs { a0: 2, a1: 0x1000, a2: 1, a3: 1, a4: 0, ..args() }).unwrap()), Ok(NtObjectCall::WaitMultiple32 { count: 2, wait_type: 1, alertable: 1, timeout: None, .. })));
        assert_eq!(decode_object(decode(18, SyscallArgs { a0: 0x1000, a1: 4, a2: 0x2000, a3: 4, a4: 0x1_0000_0000, a5: 9 }).unwrap()), Ok(NtObjectCall::CreateSection {
            handle: UserPtr::new(0x1000).unwrap(), desired_access: 4, size: 0x2000,
            protect: 4, attributes: 0x1_0000_0000, allocation_attributes: 0, file: 9,
        }));
        // Declared order: handle, access, attributes, process, start, parameter.
        assert_eq!(decode_object(decode(22, SyscallArgs { a0: 0x1000, a1: 0x001f_ffff, a2: 0x2000, a3: u64::MAX, a4: 0x4000, a5: 7 }).unwrap()),
            Ok(NtObjectCall::CreateThreadEx { handle: UserPtr::new(0x1000).unwrap(), desired_access: 0x001f_ffff, attributes: 0x2000, process: u64::MAX, start: 0x4000, parameter: 7 }));
        assert_eq!(decode_object(decode(23, SyscallArgs { a0: u64::MAX, a1: 9, ..args() }).unwrap()), Ok(NtObjectCall::TerminateThread { thread: u64::MAX, status: 9 }));
        // The information-class services read their raw arguments in their
        // own executors: a null or misaligned buffer is a class decision.
        for service in [21u32, 24] {
            assert_eq!(decode_object(decode(service, SyscallArgs { a0: u64::MAX, a1: 0, a2: 0x1000, a3: 48, a4: 0, ..args() }).unwrap()), Err(Errno::Enosys));
        }
        assert_eq!(decode_object(decode(49, SyscallArgs { a0: 0x1000, a1: 0x1f0003, a2: 0x2000, a3: 1, ..args() }).unwrap()), Ok(NtObjectCall::CreateTimer {
            handle: UserPtr::new(0x1000).unwrap(), desired_access: 0x1f0003, attributes: 0x2000, timer_type: 1,
        }));
        assert!(matches!(decode_object(decode(50, SyscallArgs { a0: 7, a1: 0x1000, a2: 0, a3: 0, ..args() }).unwrap()), Ok(NtObjectCall::SetTimer { handle: 7, .. })));
        assert!(matches!(decode_object(decode(51, SyscallArgs { a0: 7, a1: 0x1000, ..args() }).unwrap()), Ok(NtObjectCall::CancelTimer { handle: 7, .. })));
        assert!(matches!(decode_object(decode(55, SyscallArgs { a0: 7, a1: 8, a2: 1, a3: 0, ..args() }).unwrap()), Ok(NtObjectCall::SignalAndWait { signal: 7, wait: 8, alertable: 1, timeout: None })));
        assert!(matches!(decode_object(decode(56, SyscallArgs { a0: u64::MAX, a1: 8, a2: 0x1000, ..args() }).unwrap()), Ok(NtObjectCall::OpenProcessToken { process: u64::MAX, desired_access: 8, .. })));
        assert!(matches!(decode_object(decode(57, SyscallArgs { a0: u64::MAX, a1: 8, a2: 1, a3: 0x1000, ..args() }).unwrap()), Ok(NtObjectCall::OpenThreadToken { thread: u64::MAX, desired_access: 8, open_as_self: 1, .. })));
        assert!(matches!(decode_object(decode(58, SyscallArgs { a0: 7, a1: 8, a2: 0x1000, a3: 8, a4: 0, ..args() }).unwrap()), Ok(NtObjectCall::QueryToken { token: 7, class: 8, length: 8, .. })));
    }

    #[test]
    fn user_process_decode_consumes_register_and_stack_abi_words() {
        let call = decode(260, SyscallArgs {
            a0: 0x1000, a1: 0x2000, a2: 0x1f0fff, a3: 0x1f03ff,
            a4: 0, a5: 0, ..args()
        }).unwrap();
        let process = decode_user_process(call, [0x10, 0x20, 0x3000, 0x4000, 0x5000]).unwrap();
        assert_eq!(process.process_access, 0x1f0fff);
        assert_eq!(process.thread_access, 0x1f03ff);
        assert_eq!(process.process_flags, 0x10);
        assert_eq!(process.thread_flags, 0x20);
        assert_eq!(process.process_parameters.as_u64(), 0x3000);
        assert_eq!(process.create_info.as_u64(), 0x4000);
        assert_eq!(process.attribute_list.as_u64(), 0x5000);
    }

    #[test]
    fn user_process_decode_rejects_misaligned_required_pointers() {
        let call = decode(260, SyscallArgs { a0: 0x1002, ..args() }).unwrap();
        assert_eq!(decode_user_process(call, [0x10, 0x20, 0x3000, 0x4000, 0x5000]), Err(Errno::Efault));
        let call = decode(260, SyscallArgs { a0: 0x1000, ..args() }).unwrap();
        assert_eq!(decode_user_process(call, [0x10, 0x20, 0x3002, 0x4000, 0x5000]), Err(Errno::Efault));
    }

    #[test]
    fn file_services_validate_the_outer_request_pointer() {
        let call = decode(10, SyscallArgs { a0: 0x1000, ..args() }).unwrap();
        assert!(matches!(decode_file(call), Ok(NtFileCall::Create { .. })));
        let bad = decode(12, SyscallArgs { a0: 0x1004, ..args() }).unwrap();
        assert_eq!(decode_file(bad), Err(Errno::Efault));
        assert_eq!(decode_file(decode(9, args()).unwrap()), Err(Errno::Enosys));
    }

    #[test]
    fn volume_information_preserves_direct_nt_arguments() {
        let call = decode(306, SyscallArgs { a0: 7, a1: 0x1000, a2: 0x2000, a3: 24, a4: 3, ..args() }).unwrap();
        assert_eq!(decode_file(call), Ok(NtFileCall::QueryVolumeInformation {
            handle: 7, io_status: UserPtr::new(0x1000).unwrap(), information: UserPtr::new(0x2000).unwrap(),
            length: 24, information_class: 3,
        }));
    }

    #[test]
    fn volume_information_native_service_is_not_a_request_record() {
        let call = decode(306, SyscallArgs { a0: 0xfeed, a1: 0x1000, a2: 0x2000, a3: 96, a4: 14, ..args() }).unwrap();
        assert_eq!(call.service, NtService::NtQueryVolumeInformationFile);
        assert!(matches!(decode_file(call), Ok(NtFileCall::QueryVolumeInformation {
            handle: 0xfeed, length: 96, information_class: 14, ..
        })));
    }

    #[test]
    fn set_volume_information_preserves_direct_nt_arguments() {
        let call = decode(645, SyscallArgs { a0: 7, a1: 0x1000, a2: 0x2000, a3: 32, a4: 2, ..args() }).unwrap();
        assert_eq!(decode_file(call), Ok(NtFileCall::SetVolumeInformation {
            handle: 7, io_status: UserPtr::new(0x1000).unwrap(), information: UserPtr::new(0x2000).unwrap(),
            length: 32, information_class: 2,
        }));
    }

    #[test]
    fn extended_flush_preserves_all_native_arguments() {
        let call = decode(642, SyscallArgs { a0: 7, a1: 3, a2: 0x2000, a3: 24, a4: 0x3000, ..args() }).unwrap();
        assert_eq!(decode_file(call), Ok(NtFileCall::FlushEx {
            handle: 7, flags: 3, params: 0x2000, size: 24,
            io_status: UserPtr::new(0x3000).unwrap(),
        }));
    }

    #[test]
    fn file_request_records_keep_the_x64_wire_layout() {
        assert_eq!(core::mem::size_of::<NtCreateFileRequest>(), 48);
        assert_eq!(core::mem::size_of::<NtOpenFileRequest>(), 32);
        assert_eq!(core::mem::size_of::<NtFileIoRequest>(), 40);
        assert_eq!(core::mem::size_of::<NtFileInformationRequest>(), 32);
    }
