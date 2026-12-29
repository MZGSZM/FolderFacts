import os
import unittest
from unittest import mock

from load_script import FolderTest, script


class Duplicates(FolderTest):
    def test_same_content_under_different_names(self):
        data = os.urandom(200000)
        self.write("a.bin", data)
        self.write("copy of a.bin", data)
        self.write("other.bin", os.urandom(200000))
        self.write("small1", b"\1\2\3" * 100)
        self.write("small2", b"\1\2\3" * 100)
        r = self.scan("--hash")
        found = [sorted(g["files"]) for g in r.summary["verified_duplicates"]["top"]]
        self.assertEqual(sorted(found), [["a.bin", "copy of a.bin"], ["small1", "small2"]])
        self.assertIn("each: `a.bin`, `copy of a.bin`", r.md)

    def test_difference_in_the_middle_is_found(self):
        a = bytearray(b"\1" * 300000)
        self.write("a.bin", bytes(a))
        a[150000] = 9
        self.write("b.bin", bytes(a))
        self.assertEqual(self.scan("--hash").summary["verified_duplicates"]["groups"], 0)

    def test_only_reads_files_whose_ends_match(self):
        for i in range(4):
            self.write(f"{i}.bin", os.urandom(200000))
        with mock.patch.object(script, "sha256") as full:
            self.scan("--hash")
        full.assert_not_called()

    def test_big_files_are_included_and_a_limit_is_reported(self):
        for name in ("a.bin", "b.bin"):
            self.write(name, b"\1" * (2 * 1024 * 1024))
        self.assertEqual(self.scan("--hash").summary["verified_duplicates"]["groups"], 1)
        r = self.scan("--hash", "--hash-limit", "1")
        self.assertEqual(r.summary["verified_duplicates"]["not_hashed"]["files"], 2)
        self.assertIn("**Not checked for duplicates:** 2 possible copies over 1 MB", r.md)

    def test_report_does_not_suggest_hash_after_hash(self):
        self.write("a/x", "same\n")
        self.write("b/x", "same\n")
        self.assertIn("Run with `--hash`", self.scan().md)
        self.assertNotIn("Run with `--hash`", self.scan("--hash").md)


if __name__ == "__main__":
    unittest.main()
