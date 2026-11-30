#!/usr/bin/env python3
"""List ext4 KUnit registrations and their verified Oxide test mappings."""
import argparse
import re
from pathlib import Path

# Read the pinned source without building Linux. Source paths and parameter
# generators identify cases even when several registrations use one function.
PIN = "4f069ab1ec243e6b60dc438772905855c60774e8"
MAPPINGS = {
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
