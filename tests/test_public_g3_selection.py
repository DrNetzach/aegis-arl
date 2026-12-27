"""Public G1 selection must be independently reproducible, never a receipt."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import sys

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE/"scripts"))
import accept_g3 as gate
import review_gate
from arl6.errors import ArlError

STATIC = HERE / "arl6/g3/g1-test-groups.v1.json"


class PublicG3Selection(unittest.TestCase):
    def raw(self):
        return STATIC.read_bytes()

    def check_with(self, raw):
        # Exercise the actual pinned load path from a clean checkout-shaped
        # location with no reports or historical runtimes at all.
        with TemporaryDirectory() as td:
            root=Path(td)
            path=root/gate._G1_GROUP_MANIFEST
            path.parent.mkdir(parents=True)
            path.write_bytes(raw)
            with patch.object(gate, "HERE", root), patch.object(review_gate,"expected_on_disk",
                    return_value=review_gate.REQUIRED_TEST_IDS):
                return gate._g1_groups()

    def test_manifest_without_private_receipt(self):
        portable,historical=self.check_with(self.raw())
        self.assertEqual((len(portable),len(historical)),(101,9))
        self.assertEqual(portable|historical,review_gate.REQUIRED_TEST_IDS)
        self.assertFalse(portable&historical)
        self.assertEqual(gate._g1_groups(),(portable,historical))

    def test_wrong_digest_and_cross_group_move_blocked(self):
        raw=self.raw(); doc=json.loads(raw)
        with self.assertRaises(AssertionError):
            self.check_with(raw+b" ")
        a,b=doc["portable"],doc["requires_legacy_windows_backend"]
        a[0],b[0]=b[0],a[0];a.sort();b.sort()
        # Structurally valid 101/9 swap still invalid under pinned digest.
        changed=json.dumps(doc,separators=(",",":"),sort_keys=True).encode()
        with self.assertRaisesRegex(AssertionError,"digest"):
            self.check_with(changed)

    def test_schema_counts_types_sortedness_and_coverage(self):
        for change in ("schema","unknown_member","drop","duplicate","unsorted","type","wrong_id","overlap"):
            doc=json.loads(self.raw());a,b=doc["portable"],doc["requires_legacy_windows_backend"]
            if change=="schema": doc["schema"]="arl.test-group/99"
            elif change=="unknown_member":doc["historical_receipt"]="synthetic"
            elif change=="drop":a.pop()
            elif change=="duplicate":a[1]=a[0]
            elif change=="unsorted":a.reverse()
            elif change=="type":a[0]=1
            elif change=="wrong_id":a[0]="invented.Test.case";a.sort()
            elif change=="overlap":a[0]=b[0];a.sort()
            with self.subTest(change=change), self.assertRaises(AssertionError):
                gate._decode_g1_groups(json.dumps(doc).encode())

    def test_duplicate_keys_and_bounded_input(self):
        raw=self.raw().replace(b'"schema":"arl.test-group/1"',b'"schema":"wrong","schema":"arl.test-group/1"')
        with self.assertRaises(ArlError):
            gate._decode_g1_groups(raw)
        with self.assertRaises(ArlError):
            gate._decode_g1_groups(b' '*16384+self.raw())

    def test_missing_original_test_source_blocks_selection(self):
        portable,historical=gate._decode_g1_groups(self.raw())
        for missing in (min(portable),min(historical)):
            with patch.object(review_gate,"expected_on_disk",return_value=review_gate.REQUIRED_TEST_IDS-{missing}):
                with self.assertRaisesRegex(AssertionError,"source coverage"):
                    gate._g1_groups()


if __name__ == '__main__':
    unittest.main()
