import os
import unittest
from unittest import mock

from load_script import FolderTest, script


class Skipped(FolderTest):
    def test_ignored_folders_are_named_and_measured(self):
        self.write("web/node_modules/x/y.js", b"\1" * 3000)
        self.write(".git/objects/1", b"\1" * 1000)
        self.write("a.txt")
        r = self.scan()
        self.assertEqual([(i["path"], i["size"], i["files"]) for i in r.summary["ignored"]],
                         [("web/node_modules", 3000, 1), (".git", 1000, 1)])
        self.assertIn("`web/node_modules` (2.9 KB, 1 file)", r.section("Skipped"))
        self.assertEqual(r.summary["total_size_bytes"], 2)

    def test_what_you_ignore_yourself_is_never_opened(self):
        self.write("nas/x")
        opened = []
        real = os.scandir
        with mock.patch.object(script.os, "scandir", side_effect=lambda p: opened.append(str(p)) or real(p)):
            r = self.scan("--ignore", "nas")
        self.assertFalse([p for p in opened if p.endswith("nas")])
        self.assertIn("**Left out with `--ignore`:** 1 item", r.md)

    def test_the_report_does_not_name_what_you_ignored(self):
        self.write("Taxes 2024/x")
        self.write("a.txt")
        r = self.scan("--ignore", "Taxes 2024")
        self.assertNotIn("Taxes", r.md + r.json_text)

    def test_trailing_slash_and_globs(self):
        self.write("build/x")
        self.write("a.tmp")
        self.write("b.txt")
        r = self.scan("--ignore", "build/", "--ignore", "*.tmp")
        self.assertEqual([c["name"] for c in r.doc["tree"]["children"]], ["b.txt"])
        self.assertEqual(self.scan("--ignore", "a/b").status, 2)

    def test_hidden_files_are_added_up(self):
        self.write(".config/a", b"\1" * 700)
        self.write(".profile", b"\1" * 300)
        self.assertEqual(self.scan().summary["hidden"], {"items": 2, "files": 2, "size": 1000})
        self.assertEqual(self.scan("--include-hidden").summary["hidden"]["items"], 0)

    def test_only_empty_folders_are_called_empty(self):
        (self.folder / "empty").mkdir()
        (self.folder / "outer" / "inner").mkdir(parents=True)
        self.write("dots/.hidden")
        self.write("repo/.git/x")
        r = self.scan("--no-collapse")
        self.assertEqual(r.summary["empty_dirs"], ["empty", "outer/inner"])
        self.assertIn("empty/  (empty)", r.tree)
        self.assertIn("outer/  (no files)", r.tree)
        self.assertIn("dots/  (no files, not listed: 1 hidden)", r.tree)
        self.assertIn("repo/  (no files, not listed: 1 ignored)", r.tree)

    @unittest.skipIf(os.name == "nt", "symlinks need extra rights on Windows")
    def test_symlinks_are_listed_and_not_followed(self):
        os.symlink(self.folder, self.folder / "loop")
        os.symlink("/nowhere", self.folder / "broken")
        r = self.scan()
        self.assertIn("loop  (symlink)", r.tree)
        self.assertEqual(r.summary["empty_dirs_count"], 0)


if __name__ == "__main__":
    unittest.main()
