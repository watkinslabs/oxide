#!/usr/bin/env python3
"""List ext4 KUnit registrations and their verified Oxide test mappings."""
import argparse
import re
from pathlib import Path

# Read the pinned source without building Linux. Source paths and parameter
# generators identify cases even when several registrations use one function.
PIN = "4f069ab1ec243e6b60dc438772905855c60774e8"
MAPPINGS = {
    "test_feature_set_and_compatibility": ("adapted, feature masks plus checksum type, Hurd inode layout, encryption level, casefold and DAX admission", "mount_rejects_unsupported_feature_format_selectors; unknown_ro_compat_admitted_readonly_and_rejected_on_writable_remount"),
    "test_inode_info_init": ("adapted, dynamic inode geometry, extra-isize bounds and timestamp layout", "rejects_malformed_dynamic_inode_and_descriptor_geometry; extra_inode_size_preferences_are_parsed_and_geometry_bounded; all_disk_timestamp_fields_round_trip"),
    "test_block_group_meta_and_clustersize": ("adapted, block-group count and bigalloc cluster geometry", "parses_linux_bigalloc_cluster_geometry; rejects_inconsistent_bigalloc_group_geometry; group_count_handles_partial_last_group"),
    "test_hash_info_init": ("adapted, stored hash algorithm, signedness and seed selection", "rejects_invalid_default_directory_hash; stored_algorithms_select_the_unsigned_variant_only_when_requested; explicit_seed_changes_name_hash"),
    "test_check_geometry": ("adapted, contradictory counts and device-capacity bounds", "rejects_contradictory_filesystem_geometry; declared_filesystem_must_fit_the_device"),
    "test_descriptor_loc": ("adapted, meta_bg descriptor blocks and targeted slot lookup", "meta_bg_descriptor_blocks_follow_their_group_geometry; targeted_descriptor_matches_full_table_across_meta_bg_and_slot_layouts"),
    "test_superblock_and_group_desc_csum": ("adapted, real mke2fs CRC32C plus legacy GDT CRC16 set, verify and corruption controls", "superblock_csum_reproduces; verify_rejects_corruption; legacy_gdt_checksum_is_stamped_and_verified"),
    "test_check_descriptors_and_flex_info": ("partial, descriptor ownership and flex geometry; no duplicate cached flex counters", "descriptor_geometry_requires_own_group_without_flex_bg; descriptor_metadata_ranges_must_not_overlap"),
    "test_max_sizes_stripe_and_resv_clusters": ("adapted, per-inode extent and indirect-bitmap maxbytes, stripe precedence and reserve", "max_file_size_tracks_huge_file_and_block_size; bitmap_max_file_size_tracks_pointer_tree_and_i_blocks; legacy_vfs_growth_stops_at_bitmap_maxbytes; stripe_selection_falls_back_through_disk_hints; reserved_clusters_are_two_percent_capped_and_extent_only"),
    "test_overhead_and_statfs": ("adapted, sparse/meta_bg overhead and journal-inclusive statfs", "statfs_df_modes_sparse_super2_and_distributed_descriptors; statfs_df_modes_count_the_internal_journal_and_group_metadata"),
    "test_mount_options_and_show_options": ("adapted, parser round trips plus live consumer effects", "the_behavioural_options_land_where_their_consumers_read_them; on_disk_error_policy_is_the_mount_baseline_and_errors_option_overrides_it"),
    "test_error_recording_and_update_super": ("adapted, first/later error history and byte-preserving superblock updates", "continue_policy_persists_history_without_stopping_healthy_metadata; error_record_encoding_retains_unrelated_superblock_bytes"),
    "test_generic_pointer_attrs": ("adapted, exact unconditional name/mode surface; live error fields, allocator, FITRIM, superblock-update, log-rate-limit and periodic error-report owners; unavailable source-coordinate fields explicitly accounted", "a_registered_mount_publishes_under_its_disks_name; mount_attribute_surface_exactly_accounts_for_linux; a_reported_error_reaches_the_reports; inode_goal_reaches_the_live_allocator; extent_zeroout_limit_reaches_the_live_owner; zeroout_limit_zero_splits_instead_of_initializing_the_whole_extent; group_prealloc_limit_reaches_the_live_allocator; group_prealloc_control_sizes_the_live_locality_tail; zero_group_prealloc_disables_locality_reservations; stream_request_limit_reaches_the_live_allocator; stream_request_control_selects_group_policy; scan_limits_reach_the_live_allocator; contiguous_run_counts_short_extents_toward_the_maximum; order2_limit_reaches_the_live_allocator; order2_threshold_uses_fls_request_length; best_available_trim_order_reaches_both_indexed_scan_paths; best_available_goal_list_obeys_the_live_ceiling; linear_group_limit_reaches_the_live_allocator; optimized_order_puts_the_linear_prefix_before_indexes; allocator_stats_control_gates_live_counters; bitmap_prefetch_controls_bound_the_live_allocator_batch; trim_threshold_controls_the_live_fitrim_rescan; superblock_update_controls_drive_the_commit_decision; committed_metadata_queues_and_persists_lifetime_accounting; error_ratelimit_controls_drive_error_log_admission; warning_and_message_controls_drive_independent_consumers; runtime_mmp_read_failure_reaches_the_warning_consumer; readonly_transition_reaches_the_message_consumer; superblock_shutdown_reaches_the_unmount_message_consumer; error_report_interval_is_live_bounded_and_disableable; existing_error_history_reports_after_five_minutes_and_reschedules_live; first_runtime_error_arms_the_live_report_owner; mount_controls_change_live_owners"),
    "test_validated_rw_attrs": ("partial, live writable inode-readahead and reserve bounds; allocator controls remain KI-1336", "inode_table_readahead_matches_linux_value_contract; reserved_clusters_are_two_percent_capped_and_extent_only; mount_controls_change_live_owners"),
    "test_computed_ro_and_error_time_attrs": ("adapted, delayed allocation, write totals, allocation-retry exhaustion, persistent commit task and 40-bit error times", "delayed_allocation_report_tracks_reserve_and_writeback; allocation_retry_limit_reaches_the_live_report; journal_task_names_the_worker_or_none; the_session_report_follows_the_writing_done; the_lifetime_includes_what_the_volume_already_carried; a_timestamp_carries_its_high_byte"),
    "test_feature_attrs_and_trigger_error": ("adapted, implemented feature files plus privileged error injection with empty-line no-op", "only_implemented_features_are_named; a_present_feature_reads_supported; trigger_requires_privilege_and_ignores_an_empty_line"),
    "test_sysfs_register_notify_and_unregister": ("adapted, early and late mount publication, registered-device naming and symmetric withdrawal", "mounts_are_published_whichever_side_of_the_install_they_arrive_on; a_registered_mount_publishes_under_its_disks_name"),
    "test_inodes_per_orphan_block_param": ("ported", "bounded_scan_geometry_matches_every_supported_block_size"),
    "test_orphan_file_empty": ("adapted, clean and occupied real-media slots; no mirrored free-entry counter", "repeated_orphan_file_add_and_delete_keep_one_stable_record; orphan_file_feature_uses_slots_instead_of_legacy_superblock_chain"),
    "test_orphan_add_early_exits_and_idempotency": ("partial, repeated slot/list enrollment and removal; bad-inode internal exit has no independent observer", "repeated_orphan_file_add_and_delete_keep_one_stable_record"),
    "test_orphan_add_list_chaining_and_csum": ("adapted, three durable chain positions and successful checksummed remount", "second_orphan_chains_to_first; mount_time_cleanup_reclaims_leaked_orphan"),
    "test_orphan_add_next_orphan_bounds": ("adapted, corrupt existing chain vetoes the whole prepared publication", "corrupt_existing_chain_vetoes_new_orphan_without_partial_publication"),
    "test_orphan_add_list_error_paths": ("adapted, inode and superblock preparation failures retain the prior durable chain", "failed_second_orphan_add_preparation_preserves_both_links"),
    "test_orphan_del_early_exits": ("partial, absent-record and repeated removal no-ops; no-journal mounts own no persistent record", "repeated_orphan_file_add_and_delete_keep_one_stable_record"),
    "test_orphan_del_list_positions_and_null_handle": ("adapted, head, middle and tail splices; Oxide has no second in-memory orphan list requiring null-handle removal", "orphan_del_splices_middle; orphan_del_head_advances_sb; free_orphan_removes_from_list"),
    "test_orphan_del_list_error_paths": ("adapted, head and shared-block middle failures retain every durable link", "failed_second_orphan_head_delete_preparation_preserves_both_links; same_inode_table_block_delete_composes_both_slots; inode_write_failure_remains_at_orphan_preparation_boundary"),
    "test_orphan_file_add_and_del_basic": ("adapted, one stable real-media slot added and removed", "repeated_orphan_file_add_and_delete_keep_one_stable_record"),
    "test_orphan_file_add_block_wraparound_and_last_slot": ("partial, final slot precedes legacy fallback; Oxide deterministically scans without a CPU-hashed start", "a_full_orphan_file_falls_back_to_the_legacy_chain"),
    "test_orphan_file_add_enospc_fallback_and_write_err": ("adapted, full-file fallback and atomic failed slot publication", "a_full_orphan_file_falls_back_to_the_legacy_chain; a_failed_orphan_file_add_publishes_neither_slot_nor_fallback_chain"),
    "test_orphan_file_del_edge_and_error_paths": ("partial, absent/repeated deletion and failed clear retry; invalid cached-index path does not exist", "repeated_orphan_file_add_and_delete_keep_one_stable_record; a_failed_orphan_file_delete_retains_the_slot_until_retry"),
    "test_orphan_file_block_trigger_and_frozen_data": ("adapted, checksummed slot publication and frozen-snapshot recovery marker", "corrupt_orphan_file_magic_and_checksum_are_rejected; orphan_file_recovery_marker_tracks_writable_and_frozen_lifetimes"),
    "test_init_and_release_orphan_info_lifecycle": ("adapted, valid real-media open and teardown; blocks are validated on demand rather than pinned in a second binfo cache", "orphan_file_feature_uses_slots_instead_of_legacy_superblock_chain; two_mebibyte_orphan_file_is_admitted_at_one_kibibyte_blocks"),
    "test_init_orphan_info_max_blocks_boundary": ("ported", "bounded_scan_geometry_matches_every_supported_block_size; two_mebibyte_orphan_file_is_admitted_at_one_kibibyte_blocks; oversized_orphan_file_is_rejected_before_its_data_blocks_are_scanned"),
    "test_init_orphan_info_error_paths_and_cleanup": ("partial, size, magic and checksum rejection; on-demand reads retain no partially pinned block array", "oversized_orphan_file_is_rejected_before_its_data_blocks_are_scanned; corrupt_orphan_file_magic_and_checksum_are_rejected"),
    "test_orphan_cleanup_skip_guards": ("adapted, error-marked read-only retention, writable legacy-head abandonment and corrupt-head isolation", "error_marked_writable_mount_clears_only_the_legacy_orphan_head; error_marked_readonly_mount_retains_the_legacy_orphan_head; malformed_orphan_heads_preserve_reserved_inodes_and_their_allocation_bits"),
    "test_orphan_cleanup_linked_list_unlinked_and_truncated": ("adapted, unlinked reclamation and linked interrupted-truncate resume on real media", "mount_time_cleanup_reclaims_leaked_orphan; mount_cleanup_resumes_interrupted_truncate"),
    "test_orphan_cleanup_orphan_file_and_rdonly_restore": ("adapted, orphan-file recovery, read-only retention and frozen/read-write marker restoration", "orphan_file_feature_uses_slots_instead_of_legacy_superblock_chain; error_marked_readonly_mount_retains_the_orphan_file_slot; orphan_file_recovery_marker_tracks_writable_and_frozen_lifetimes"),
    "test_orphan_cleanup_list_errors_and_truncate_fail": ("adapted, malformed heads preserve allocation and failed truncate/free keeps a retryable record", "malformed_orphan_heads_preserve_reserved_inodes_and_their_allocation_bits; failed_orphan_recovery_preserves_the_record_and_refuses_mount_until_retry"),
    "test_orphan_cleanup_quota_paths": ("adapted, hidden project quota activation and staged data, xattr and inode release across failures", "tmpfile_orphan_free_commits_quota_release_despite_dirty_failure; completed_orphan_truncation_releases_space_before_failed_final_inode_free; failed_external_detach_keeps_only_the_still_owned_block_quota"),
    "test_fsmap_unit_conversions": ("adapted", "fsmap_abi::tests::record_codec_and_pagination_offsets_are_exact; fsmap_count_stream_and_continuation_match_linux_contract"),
    "test_getfsmap_invalid_flags_devices_and_keys": ("adapted", "fsmap_rejects_non_linux_input_keys; fsmap_abi::tests::structural_validation_precedes_backend_dispatch"),
    "test_getfsmap_fixed_metadata_and_unknown_gaps": ("adapted", "fsmap_count_stream_and_continuation_match_linux_contract"),
    "test_getfsmap_cross_group_free_and_fixed_meta_coalescing": ("adapted", "fsmap_cross_group_meta_bg_and_bigalloc_geometry; fsmap_count_stream_and_continuation_match_linux_contract"),
    "test_getfsmap_1k_bofs_bigalloc_and_meta_bg": ("adapted", "fsmap_cross_group_meta_bg_and_bigalloc_geometry; fsmap_count_stream_and_continuation_match_linux_contract"),
    "test_getfsmap_count_only_pagination_and_abort": ("adapted", "fsmap_count_stream_and_continuation_match_linux_contract"),
    "test_getfsmap_external_logdev_and_multi_device": ("adapted", "mount::external_journal_tests::fsmap_reports_external_log_on_its_canonical_claimed_device"),
    "test_double_data_sem_lock_order": ("adapted", "lock_two_nondirectories_opposite_order_no_deadlock"),
    "test_mext_check_validity_rejections": ("adapted", "validity_rejections_keep_linux_order_and_errno"),
    "test_mext_check_adjust_range": ("adapted", "range_requires_matching_page_offset_and_ext4_bounds; range_clamps_to_both_eofs_and_rejects_empty_result"),
    "test_move_extents_holes_and_unwritten": ("adapted", "origin_holes_advance_without_counting_progress; unwritten_move_swaps_without_initializing_either_side"),
    "test_move_extents_written_copy_data_and_split": ("adapted", "written_move_swaps_blocks_and_preserves_origin_bytes"),
    "test_move_extents_unwritten_orig_and_ebusy": ("partial, unwritten-origin copy and atomic second-inode preparation failure; no buffer-head release layer", "written_move_swaps_blocks_and_preserves_origin_bytes; second_inode_preparation_failure_publishes_neither_side"),
    "test_mmp_csum_set_and_verify": ("ported", "checksum_covers_exact_record_prefix; checksum_is_not_required_without_metadata_csum"),
    "test_read_and_write_mmp_block": ("ported", "clean_record_is_claimed_and_clean_stop_releases_it"),
    "test_mmp_invalid_block_and_io_errors": ("ported", "checker_bad_checksum_and_bad_block_are_refused; direct_mmp_io_errors_reach_the_lifecycle_owner; mmp_validation_errors_keep_their_linux_errnos"),
    "test_mmp_clean_and_fsck_sequences": ("ported", "clean_record_is_claimed_and_clean_stop_releases_it; checker_bad_checksum_and_bad_block_are_refused"),
    "test_mmp_active_seq_conflict_and_claim": ("ported", "updater_detects_takeover_and_never_marks_the_foreign_claim_clean; failed_heartbeat_does_not_advance_the_published_claim; clean_release_revalidates_before_touching_the_record"),
    "test_mmp_interrupted_waits_and_kthread_failure": ("adapted", "active_sequence_wait_is_bounded_by_the_record_interval; per_superblock_owner_drives_mmp_without_a_registry"),
    "test_fc_replay_regions_and_scan": ("partial, validated tail prefix and allocation exclusion; allocation-growth and tag-name observability unmeasured", "only_complete_tails_apply_and_log_io_errors_propagate; committed_logical_prefix_survives_every_recovery_write_cut"),
    "test_fc_replay_inode_and_dentries": ("partial, create/link/unlink, generation, inline bytes and repeated entries; new-directory recovery unmeasured", "committed_logical_prefix_survives_every_recovery_write_cut"),
    "test_fc_replay_ranges_and_end_to_end": ("partial, logged physical relocation and removal across two inodes; native fast-commit emission unmeasured", "committed_logical_prefix_survives_every_recovery_write_cut"),
    "test_ext_pblock_48bit": ("ported", "test_ext_pblock_48bit"),
    "test_ext_unwritten_len_encoding": ("ported", "test_ext_unwritten_len_encoding"),
    "test_can_extents_be_merged": ("ported", "test_can_extents_be_merged"),
    "test_ext_tree_init_and_check_inode": ("adapted, created inode and 1 KiB image lookup", "test_ext_tree_init_and_check_inode"),
    "test_ext_block_csum_verify": ("adapted, exact 4 KiB checksum bytes checked with the verifier", "test_ext_block_csum_verify"),
    "test_ext_check_corruptions": ("partial, 4 of 13 cases via inode lookup", "test_ext_check_corruptions"),
    "test_insert_extent_grow_and_merge_up": ("adapted, exact inline promotion, parent keys and merge-up through single-block insertion", "test_insert_extent_grow_and_merge_up"),
    "test_insert_extent_merge_and_nomerge": ("partial, append and bridge geometry; no split-nomerge flag", "test_insert_extent_merge_and_nomerge"),
    "test_remove_space_multilevel_collapse": ("adapted, two real leaves and 22 freed blocks; physical addresses scaled to image", "test_remove_space_multilevel_collapse"),
    "test_fallocate_modes_and_prealloc": ("partial, VFS preallocation, growth, punching and unknown mode; encrypted/indirect/device admission excluded", "test_fallocate_modes_and_prealloc"),
    "test_zero_range_and_write_zeroes": ("partial, physical mapping and media contents; orphan event counts absent", "test_zero_range_and_write_zeroes"),
    "test_map_blocks_alloc_overlap_and_enospc": ("partial, real allocation clamping and ENOSPC cleanup; internal mapping and free flags absent", "test_map_blocks_alloc_overlap_and_enospc"),
    "test_remove_space_tail_and_hole_punch": ("adapted, exact block mappings on 1 KiB image", "test_remove_space_tail_and_hole_punch"),
    "test_collapse_range": ("partial, successful geometry and freed blocks only", "test_collapse_range"),
    "test_insert_range": ("partial, successful geometry and size only", "test_insert_range"),
    "test_convert_unwritten_extents_and_io_end": ("partial, three extent vectors; no separate atomic-write admission or converted-count result", "test_convert_unwritten_extents_and_io_end"),
    "test_release_system_zone_lifecycle": ("adapted, effective enable/disable transitions", "lifecycle_changes_zone_checks_but_retains_geometry"),
    "test_setup_multigroup_sparse_super_and_flex_bg": ("ported", "multigroup_sparse_super_and_flex_bg_placements"),
    "test_rbtree_left_right_and_bridge_merges": ("adapted, observable zone boundaries", "adjacent_and_bridging_metadata_keep_their_64bit_boundaries"),
    "test_sb_block_valid_interval_overlaps": ("ported", "ten_half_open_interval_overlaps"),
    "test_journal_inode_protection_and_ino_isolation": ("partial, real journal and data extents", "journal_extent_owner_separates_journal_and_regular_data"),
    "test_check_blockref_valid_and_sparse": ("adapted, per-slot sparse and data lookup", "ordinary_direct_block_references_and_sparse_slots"),
    "test_ind_check_inode_and_indirect_blockref": ("partial, ordinary direct and indirect slots", "ordinary_indirect_references_cover_middle_and_final_slots"),
    "test_sb_block_valid_bounds": ("ported", "test_sb_block_valid_bounds"),
    "test_ext4fs_dirhash_vectors": ("ported", "directory_hash_vectors"),
    "test_ext4fs_dirhash_seed_changes_result": ("ported", "explicit_seed_changes_name_hash"),
    "test_ext4fs_dirhash_signed_unsigned_differ_on_nonascii": ("ported", "high_name_bytes_distinguish_all_signed_and_unsigned_versions"),
    "test_ext4fs_dirhash_casefolded_names_hash_consistently": ("ported", "folded_names_share_directory_hash_and_opaque_bytes_retain_their_hash"),
    "test_ext4fs_dirhash_casefold_fallback": ("ported", "folded_names_share_directory_hash_and_opaque_bytes_retain_their_hash"),
    "inode_test_csum_set_and_verify": ("ported", "inode_checksum_scope_matches_creator_and_slot_width"),
    "inode_test_xtimestamp_decoding": ("ported", "all_disk_timestamp_fields_round_trip"),
    "inode_test_xtimestamp_encoding_roundtrip": ("ported", "independent_inode_times_survive_the_slot_width; legacy_inode_writes_leave_the_adjacent_slot_intact"),
    "test_new_blocks_simple": ("adapted, single-block clusters", "goal_group_wraparound_exhaustion_and_free_ranges"),
    "test_free_blocks_simple": ("adapted, single-block clusters", "goal_group_wraparound_exhaustion_and_free_ranges"),
    "test_ext4fs_dirhash_invalid_version_returns_einval": ("adapted", "an_invalid_version_is_rejected_without_a_hash_result"),
    "test_ext4fs_dirhash_siphash_without_key_returns_einval": ("adapted", "siphash_without_an_encryption_key_is_rejected"),
    "test_check_dir_entry_and_all_de": ("ported", "parse_multiple_entries; rejects_bad_rec_len; rejects_bad_name_len; iter_skips_deleted_entries"),
    "test_dx_detection_and_hash_pos_cookies": ("adapted", "indexed_readdir_uses_hash_order_and_hash_cookies"),
    "test_dir_open_llseek_and_release": ("adapted", "indexed_llseek_uses_hash_space_and_resets_continuation"),
    "test_htree_store_dirent_and_free": ("adapted, per-open sorted cache and continuation", "indexed_readdir_paginates_one_open_description_without_replay"),
    "test_linear_readdir": ("ported", "d_off_cookies_resume_at_the_next_entry; paginated_listing_is_complete_and_duplicate_free"),
    "test_dx_readdir": ("adapted", "indexed_readdir_uses_hash_order_and_hash_cookies; indexed_readdir_paginates_one_open_description_without_replay"),
    "test_sb_callbacks_and_setparams": ("partial, label and encryption-salt superblock callbacks; tune and UUID mutation remain KI-1368", "setfslabel_persists_zero_padded_label_across_remount; ioctl_namespace_data_and_symlink_survive_remount_on_external_media"),
    "test_validate_tune_sb_params": ("partial, label privilege and metadata-checksum version admission; tune-superblock validation remains KI-1368", "setfslabel_requires_cap_sys_admin_before_mutation; setversion_rejects_metadata_csum_like_linux"),
    "test_update_superblocks_and_overhead": ("partial, selected-superblock label persistence and computed overhead; primary-plus-backup propagation remains KI-1368", "setfslabel_persists_zero_padded_label_across_remount; statfs_df_modes_sparse_super2_and_distributed_descriptors"),
    "test_swap_inode_data_and_seed": ("partial, atomic two-inode extent exchange and generation persistence; boot-inode exchange remains KI-1369", "written_move_swaps_blocks_and_preserves_origin_bytes; second_inode_preparation_failure_publishes_neither_side; setversion_persists_generation_and_updates_ctime"),
    "test_immutable_dax_and_fileattr": ("adapted, immutable/project/DAX/fileattr admission and persistence", "hidden_project_quota_file_rejects_fileattr_change; ext4_rejects_extent_layout_toggle_without_corruption; ext4_persists_dax_flag_without_enabling_non_dax_storage; immutable_project_ext4_rejects_project_id_change; immutable_ext4_rejects_other_flag_change; projinherit_is_directory_only"),
    "test_force_shutdown_and_ioctl_dispatch": ("partial, fscrypt ownership, metadata-checksum SETVERSION and FITRIM dispatch; shutdown/state/checkpoint remain KI-1370 and fs-verity remains KI-1371", "common_owner_covers_every_fscrypt_command_number; setversion_rejects_metadata_csum_like_linux; fitrim_requires_cap_sys_admin_before_discard_check; fitrim_uses_the_live_discard_capability_and_reports_trimmed_bytes"),
}

# One function registers three different parameter families in the pinned source.
FAMILY_MAPPINGS = {
    ("test_split_convert", "kunit_array_gen_params, test_split_convert_param_init, NULL"): (
        "adapted, all 12 extent and raw-data vectors on a 1 KiB image with real ENOSPC",
        "test_split_convert_param_init; split_convert_zeroout_enospc_preserves_each_data_segment"),
    ("test_split_convert", "kunit_array_gen_params, test_convert_initialized_param_init, NULL"): (
        "partial, all 6 extent/data vectors through ZERO_RANGE; no extent-status cache assertions",
        "test_convert_initialized_param_init; create_blocks_zeroout_preserves_data_for_each_conversion_direction"),
    ("test_split_convert", "kunit_array_gen_params, test_handle_unwritten_init, NULL"): (
        "partial, 9 of 12 extent/data vectors; no zeroout-disable setting or extent-status cache",
        "test_handle_unwritten_init; create_blocks_zeroout_preserves_data_for_each_conversion_direction"),
}


def registrations(ext4):
    makefile = (ext4 / "Makefile").read_text().replace("\\\n", " ")
    objects = re.findall(r"^ext4-test-objs\s*\+=\s*(.+)$", makefile, re.MULTILINE)
    if not objects:
        raise ValueError("missing ext4-test-objs declaration")
    for obj in " ".join(objects).split():
        source = (ext4 / obj).with_suffix(".c")
        code = re.sub(r"/\*.*?\*/", "", source.read_text(), flags=re.DOTALL)
        cases = re.findall(r"^\s*(?:KUNIT_CASE\w*)\s*\(([^)]*)\)", code, re.MULTILINE)
        if not cases:
            raise ValueError(f"{source} declares no cases")
        for arguments in cases:
            name, _, params = arguments.partition(",")
            yield source.stem, name.strip(), " ".join(params.split())


def main():
    ap = argparse.ArgumentParser(description=__doc__, epilog=f"Baseline source revision {PIN}")
    ap.add_argument("ext4", type=Path, help="ext4 source directory from the Linux checkout")
    args = ap.parse_args()
    rows = list(registrations(args.ext4))
    missing = MAPPINGS.keys() - {name for _, name, _ in rows}
    missing |= FAMILY_MAPPINGS.keys() - {(name, params) for _, name, params in rows}
    if missing:
        ap.error(f"mapped registrations absent in these sources: {sorted(map(str, missing))}")
    print("area\tcase\tparameters\tstatus\toxide_test")
    for area, name, params in rows:
        status, test = FAMILY_MAPPINGS.get((name, params), MAPPINGS.get(name, ("unmapped", "")))
        print(area, name, params, status, test, sep="\t")


if __name__ == "__main__":
    main()
