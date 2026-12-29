import os
import unittest

from load_script import FolderTest


class Sizes(FolderTest):
    def test_hard_links_are_one_file(self):
        first = self.write("20250101/disk.img", os.urandom(300000))
        for day in ("20250102", "20250103"):
            (self.folder / day).mkdir()
            os.link(first, self.folder / day / "disk.img")
        r = self.scan("--hash")
        self.assertEqual(r.summary["total_size_bytes"], 900000)
        self.assertLess(r.summary["disk_size"], 400000)
        self.assertEqual(r.summary["extra_hard_links"], {"files": 2, "bytes": 600000})
        self.assertEqual(r.summary["likely_duplicates"]["groups"], 0)
        self.assertEqual(r.summary["verified_duplicates"]["wasted_bytes"], 0)
        self.assertIn("hard link, 3 names", r.tree)

    def test_sparse_file_shows_both_sizes(self):
        path = self.folder / "a.img"
        with open(path, "wb") as f:
            f.truncate(20 * 1024 * 1024)
        if getattr(path.stat(), "st_blocks", 1 << 20) * 512 > 1024 * 1024:
            self.skipTest("no sparse files here")
        r = self.scan()
        self.assertEqual(r.summary["total_size_bytes"], 20 * 1024 * 1024)
        self.assertLess(r.summary["disk_size"], 1024 * 1024)
        self.assertRegex(r.tree, r"a\.img  \(20\.0 MB, [\d.]+ K?B on disk")

    def test_folder_sizes_add_up(self):
        self.write("a/b/one.bin", b"\1" * 1000)
        self.write("a/two.bin", b"\1" * 500)
        self.write("three.bin", b"\1" * 25)
        r = self.scan()
        self.assertEqual((r.node("a")["total_size"], r.node("a/b")["total_size"]), (1500, 1000))
        self.assertEqual(r.doc["tree"]["total_size"], 1525)

    def test_long_top_level_table_says_what_is_missing(self):
        for i in range(25):
            self.write(f"d{i}/f{i}")
        self.assertIn("| _5 more_ | 10 B |", self.scan().section("Where the space is"))


class DepthLimit(FolderTest):
    def test_sizes_past_the_limit_still_count(self):
        self.write("top/a/b/c/big.bin", b"\1" * 5000)
        self.write("top/a/node_modules/x.js", b"\1" * 300)
        self.write("small.txt", "hi\n")
        r = self.scan("--max-depth", "1")
        self.assertEqual(r.summary["total_size_bytes"], 5003)
        self.assertEqual(r.summary["total_files"], 2)
        self.assertEqual(r.summary["examined_files"], 1)
        self.assertEqual(r.node("top/a")["total_size"], 5000)
        self.assertIn("a/  (4.9 KB, 1 file, past the depth limit)", r.tree)
        self.assertNotIn("(empty)", r.tree)
        self.assertEqual([i["path"] for i in r.summary["ignored"]], ["top/a/node_modules"])

    def test_very_deep_folders(self):
        path, levels = str(self.folder), 0
        try:
            while levels < 600:
                os.mkdir(os.path.join(path, "a"))
                path = os.path.join(path, "a")
                levels += 1
        except OSError:
            pass                    # Windows and macOS don't allow paths this long
        r = self.scan()
        self.assertEqual(r.status, 0)
        self.assertEqual(r.summary["total_dirs"], levels)
        self.assertEqual("past the depth limit" in r.tree, levels > 100)


if __name__ == "__main__":
    unittest.main()
