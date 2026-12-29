import os
import unittest
from types import SimpleNamespace
from unittest import mock

from load_script import FolderTest, script


def entry(**stat):
    """A stand-in for what os.scandir returns."""
    return SimpleNamespace(is_symlink=lambda: False, stat=lambda follow_symlinks: SimpleNamespace(**stat))


class Junctions(FolderTest):
    def test_recognized_by_their_tag(self):
        self.assertTrue(script.is_link(entry(st_reparse_tag=0xA0000003)))
        self.assertFalse(script.is_link(entry(st_reparse_tag=0)))
        self.assertFalse(script.is_link(entry()))
        self.assertFalse(script.is_link(entry(st_reparse_tag=0x9000701A)))      # a OneDrive folder

    @unittest.skipUnless(os.name == "nt", "junctions only exist on Windows")
    def test_a_loop_is_not_followed(self):
        import _winapi
        self.write("a/x.txt")
        _winapi.CreateJunction(str(self.folder), str(self.folder / "a" / "loop"))
        r = self.scan()
        self.assertIn("loop  (junction)", r.tree)
        self.assertEqual(r.summary["total_files"], 1)


class CloudFiles(FolderTest):
    def test_recognized(self):
        for bit in (0x1000, 0x40000, 0x400000):
            self.assertTrue(script.is_cloud_only(SimpleNamespace(st_file_attributes=bit | 0x20)))
        self.assertTrue(script.is_cloud_only(SimpleNamespace(st_flags=0x40000000)))
        self.assertFalse(script.is_cloud_only(SimpleNamespace(st_file_attributes=0x20)))
        self.assertFalse(script.is_cloud_only(SimpleNamespace()))

    def test_never_opened(self):
        self.write("a.jpg", b"\1" * 5000)
        self.write("b.jpg", b"\1" * 5000)
        with mock.patch.object(script, "is_cloud_only", return_value=True), \
                mock.patch.object(script.Scanner, "read_ends") as read, mock.patch.object(script, "sha256") as full:
            r = self.scan("--hash")
        read.assert_not_called()
        full.assert_not_called()
        self.assertIn("a.jpg  (4.9 KB, cloud-only, not downloaded", r.tree)
        self.assertEqual(r.summary["cloud_only_files"], {"count": 2, "bytes": 10000})
        self.assertEqual(r.summary["disk_size"], 0)
        self.assertEqual(r.summary["extension_mismatches_count"], 0)


class DrivesWithoutBlocks(FolderTest):
    def test_disk_column_is_left_out(self):
        """Some network mounts say every file takes up 0 blocks."""
        self.write("a.bin", b"\1" * 100000)
        real = script.file_stat

        def no_blocks(e):
            st = real(e)
            return SimpleNamespace(st_size=st.st_size, st_mtime=st.st_mtime, st_mode=st.st_mode, st_nlink=st.st_nlink,
                                   st_dev=st.st_dev, st_ino=st.st_ino, st_blocks=0)

        with mock.patch.object(script, "file_stat", side_effect=no_blocks):
            r = self.scan()
        self.assertNotIn("on disk", r.md.lower())
        self.assertNotIn("disk_size", r.json_text)


if __name__ == "__main__":
    unittest.main()
