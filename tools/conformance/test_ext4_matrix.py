"""Controls for fail-closed ext4 fstests classification."""
import importlib.util
from pathlib import Path
import unittest


MODULE = Path(__file__).with_name("ext4-matrix.py")
SPEC = importlib.util.spec_from_file_location("ext4_matrix", MODULE)
MATRIX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATRIX)


class Ext4Classification(unittest.TestCase):
    def test_inventory_requires_every_pinned_case_once(self):
        cases = set().union(*MATRIX.EXT4_BATCHES.values())
        names = [f"ext4/{case}" for case in cases]
        MATRIX.ext4_inventory(names)
        with self.assertRaisesRegex(ValueError, "classification mismatch"):
            MATRIX.ext4_inventory(names[:-1])
        with self.assertRaisesRegex(ValueError, "classification mismatch"):
            MATRIX.ext4_inventory(names + ["ext4/999"])
        with self.assertRaisesRegex(ValueError, "classification mismatch"):
            MATRIX.ext4_inventory(names + names[:1])

    def test_classification_records_batch_and_prerequisite(self):
        coverage, evidence = MATRIX.ext4_classification("ext4/030")
        self.assertEqual(coverage, "classified applicable: feature-specific; exact workload unrun")
        self.assertEqual(evidence, "DAX-capable paired scratch device")
        coverage, evidence = MATRIX.ext4_classification("ext4/040")
        self.assertEqual(coverage, "classified applicable: data and mapping; exact workload unrun")
        self.assertEqual(evidence, "no additional paired-harness prerequisite recorded")
        with self.assertRaisesRegex(ValueError, "unclassified ext4 case"):
            MATRIX.ext4_classification("ext4/999")


if __name__ == "__main__":
    unittest.main()
