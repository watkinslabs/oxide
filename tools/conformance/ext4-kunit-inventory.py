#!/usr/bin/env python3
"""List ext4 KUnit registrations and their verified Oxide test mappings."""
import argparse
import re
from pathlib import Path

REFERENCE = "Linux 7.2-rc4"

# Exact registration identity is `(function, parameter expression)`. Keeping
# the expression distinguishes the three extent families that share one test
# function. The equality check below rejects both an unclassified reference
# case and a stale mapping after the reference drops or renames a case.
MAPPINGS = {
    ("inode_test_xtimestamp_decoding", "ext4_inode_gen_params"): (
        "ported", "all_disk_timestamp_fields_round_trip"),
    ("test_new_blocks_simple", "mbt_layouts_gen_params"): (
        "adapted, single-block clusters", "goal_group_wraparound_exhaustion_and_free_ranges"),
    ("test_free_blocks_simple", "mbt_layouts_gen_params"): (
        "adapted, single-block clusters", "goal_group_wraparound_exhaustion_and_free_ranges"),
    ("test_mb_generate_buddy", "mbt_layouts_gen_params"): (
        "adapted, canonical bitmap summaries replace a second buddy hierarchy",
        "packed_free_orders_match_independent_bit_oracle_across_word_boundaries"),
    ("test_mb_mark_used", "mbt_layouts_gen_params"): (
        "adapted, allocation updates bitmap-derived indexes",
        "allocation_and_free_keep_bitmap_derived_indexes_exact"),
    ("test_mb_free_blocks", "mbt_layouts_gen_params"): (
        "adapted, free invalidates then exactly rebuilds bitmap-derived indexes",
        "allocation_and_free_keep_bitmap_derived_indexes_exact"),
    ("test_mark_diskspace_used", "mbt_layouts_gen_params"): (
        "adapted, real-media bitmap and counter publication",
        "goal_group_wraparound_exhaustion_and_free_ranges; allocation_and_free_keep_bitmap_derived_indexes_exact"),
    ("test_mb_mark_used_cost", "mbt_layouts_gen_params, { .speed = KUNIT_SPEED_SLOW }"): (
        "adapted, repeated mutation correctness; reference timing is informational",
        "allocation_and_free_keep_bitmap_derived_indexes_exact"),
    ("test_split_convert", "kunit_array_gen_params, test_split_convert_param_init, NULL"): (
        "adapted, all 12 extent and raw-data vectors on a 1 KiB image with real ENOSPC",
        "test_split_convert_param_init; split_convert_zeroout_enospc_preserves_each_data_segment"),
    ("test_split_convert", "kunit_array_gen_params, test_convert_initialized_param_init, NULL"): (
        "partial, all 6 extent/data vectors through ZERO_RANGE; no extent-status cache assertions",
        "test_convert_initialized_param_init; create_blocks_zeroout_preserves_data_for_each_conversion_direction"),
    ("test_split_convert", "kunit_array_gen_params, test_handle_unwritten_init, NULL"): (
        "partial, 9 of 12 extent/data vectors; no zeroout-disable setting or extent-status cache",
        "test_handle_unwritten_init; create_blocks_zeroout_preserves_data_for_each_conversion_direction"),
    ("test_ext4fs_dirhash_vectors", ""): ("ported", "directory_hash_vectors"),
    ("test_ext4fs_dirhash_seed_changes_result", ""): ("ported", "explicit_seed_changes_name_hash"),
    ("test_ext4fs_dirhash_invalid_version_returns_einval", ""): (
        "adapted", "an_invalid_version_is_rejected_without_a_hash_result"),
    ("test_ext4fs_dirhash_siphash_without_key_returns_einval", ""): (
        "adapted", "siphash_without_an_encryption_key_is_rejected"),
    ("test_ext4fs_dirhash_signed_unsigned_differ_on_nonascii", ""): (
        "ported", "high_name_bytes_distinguish_all_signed_and_unsigned_versions"),
    ("test_ext4fs_dirhash_casefolded_names_hash_consistently", ""): (
        "ported", "folded_names_share_directory_hash_and_opaque_bytes_retain_their_hash"),
    ("test_ext4fs_dirhash_casefold_fallback", ""): (
        "ported", "folded_names_share_directory_hash_and_opaque_bytes_retain_their_hash"),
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
    ap = argparse.ArgumentParser(description=__doc__, epilog=f"Reference {REFERENCE}")
    ap.add_argument("ext4", type=Path, help="fs/ext4 directory from the local Linux reference")
    args = ap.parse_args()
    rows = list(registrations(args.ext4))
    registered = {(name, params) for _, name, params in rows}
    if registered != MAPPINGS.keys():
        missing = sorted(registered - MAPPINGS.keys())
        stale = sorted(MAPPINGS.keys() - registered)
        ap.error(f"reference/mapping mismatch: missing={missing}, stale={stale}")
    print("area\tcase\tparameters\tstatus\toxide_test")
    for area, name, params in rows:
        status, test = MAPPINGS[name, params]
        print(area, name, params, status, test, sep="\t")


if __name__ == "__main__":
    main()
