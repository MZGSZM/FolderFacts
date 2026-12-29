import json
import os
import shutil
import unittest

from load_script import FolderTest


class Compare(FolderTest):
    def changes(self, *args):
        r = self.scan("--compare", self.out / "old.json", *args, name="new")
        self.assertEqual(r.status, 0, r.messages)
        return r, r.doc["changes"]

    def paths(self, items):
        return [x["path"] for x in items]

    def test_files_and_folders(self):
        self.write("same.txt")
        self.write("grows.log", "one\n")
        self.write("gone.txt")
        self.write("old folder/a/b.txt")
        self.scan(name="old")
        self.write("grows.log", "one\ntwo\n")
        os.remove(self.folder / "gone.txt")
        shutil.rmtree(self.folder / "old folder")
        self.write("new.txt", "12345")
        self.write("new folder/a/b.txt")
        self.write("new folder/c.txt")
        r, c = self.changes()
        self.assertEqual(self.paths(c["added"]), ["new folder/", "new.txt"])
        self.assertEqual(self.paths(c["removed"]), ["old folder/", "gone.txt"])
        self.assertEqual(self.paths(c["changed"]), ["grows.log"])
        self.assertEqual((c["changed"][0]["old_size"], c["changed"][0]["new_size"]), (4, 8))
        self.assertIn("- `new folder/`: 4 B, 2 files", r.section("Changes since"))
        self.assertIn("- `grows.log`: 8 B (+4 B)", r.section("Changes since"))

    def test_nothing_changed(self):
        self.write("a/b.txt")
        self.scan(name="old")
        _, c = self.changes()
        self.assertEqual((c["added"], c["removed"], c["changed"], c["size_change"]), ([], [], [], 0))

    def test_a_new_snapshot_in_a_folded_folder(self):
        """Another snapshot becomes the one that's spelled out, which isn't a change to its files."""
        for day in ("20250101", "20250102", "20250103"):
            self.write(f"{day}/save.dat")
        self.scan(name="old")
        self.write("20250104/save.dat")
        self.write("20250101/save.dat", "changed\n")
        _, c = self.changes()
        self.assertEqual(self.paths(c["added"]), ["20250104/"])
        self.assertEqual(c["removed"], [])
        self.assertEqual(self.paths(c["changed"]), ["20250101/"])

    def test_folder_past_the_depth_limit(self):
        self.write("a/b/c.txt")
        self.scan("--max-depth", "1", name="old")
        self.write("a/b/d.txt")
        _, c = self.changes("--max-depth", "1")
        self.assertEqual(self.paths(c["changed"]), ["a/b/"])

    def test_different_settings_are_pointed_out(self):
        self.write("a.txt")
        self.scan(name="old")
        r, c = self.changes("--include-hidden", "--ignore", "x")
        self.assertEqual(c["different_options"], ["include_hidden", "ignore"])
        self.assertIn("used different settings", r.md)

    def test_reports_that_cannot_be_compared(self):
        self.write("a.txt")
        self.scan("--anonymize", name="old")
        r = self.scan("--compare", self.out / "old.json", name="new")
        self.assertEqual(r.status, 1)
        self.assertIn("anonymized", r.messages)
        for text in ("not json", "[]", "{}", '{"meta": {}, "tree": 1}'):
            (self.out / "old.json").write_text(text, encoding="utf-8")
            self.assertEqual(self.scan("--compare", self.out / "old.json", name="new").status, 1, text)
        self.assertEqual(self.scan("--compare", self.out / "missing.json", name="new").status, 1)
        self.assertEqual(self.scan("--compare", "x", "--anonymize", name="new").status, 2)

    def test_report_from_before_the_script_had_its_own_repo(self):
        self.write("a/b/c.txt", "12\n")
        self.write("d.txt", "1\n")
        old = {"meta": {"schema_version": 2, "root_label": "x", "generated": "2026-10-08 12:00", "anonymized": False,
                        "options": {"include_hidden": False, "max_depth": 1}},
               "tree": {"name": "x", "type": "dir", "total_size": 2, "file_count": 1, "children": [
                   {"name": "a", "type": "dir", "total_size": 0, "file_count": 0, "children": [
                       {"name": "b", "type": "dir", "truncated": True, "children": [], "total_size": 0, "file_count": 0}]},
                   {"name": "d.txt", "type": "file", "size": 2, "modified": "2000-01-01"}]}}
        (self.out / "old.json").write_text(json.dumps(old), encoding="utf-8")
        _, c = self.changes("--max-depth", "1")
        self.assertEqual(self.paths(c["changed"]), ["d.txt"])


if __name__ == "__main__":
    unittest.main()
