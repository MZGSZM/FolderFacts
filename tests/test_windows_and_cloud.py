import os
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

from load_script import FolderTest, script


def entry(**stat):
    """A stand-in for what os.scandir returns."""
    return SimpleNamespace(is_symlink=lambda: False, stat=lambda follow_symlinks: SimpleNamespace(**stat))


def compress(path):
    """Turn on Windows compression for a file, or for everything that gets made in a folder."""
    subprocess.run(["compact", "/c", str(path)], check=True, stdout=subprocess.DEVNULL)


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
        self.assertEqual(r.summary["extension_mismatches_count"], 0)


@unittest.skipUnless(os.name == "nt", "only Windows can make these")
class RealOnlineOnlyFiles(FolderTest):
    def setUp(self):
        super().setUp()
        from online_only_files import make_online_only
        self.write("here.txt", "this one is on the computer\n")
        self.addCleanup(make_online_only(self.folder, {"photo.jpg": 123456, "notes.txt": 3817, "more": None}))

    def test_these_really_are_online_only(self):
        """If this fails the tests below prove nothing."""
        with self.assertRaises(OSError):
            (self.folder / "notes.txt").read_bytes()

    def check_left_alone(self, label):
        with mock.patch.object(script.Scanner, "read_ends", side_effect=script.Scanner.read_ends) as read:
            r = self.scan("--hash", "--json-keys", "--csv-headers")
        self.assertEqual([os.path.basename(c.args[0]) if hasattr(c, "args") else os.path.basename(c[0][0])
                          for c in read.call_args_list], ["here.txt"])
        self.assertIn(f"notes.txt  (3.7 KB, {label}", r.tree)
        self.assertIn(f"photo.jpg  (120.6 KB, 0 B on disk, {label}", r.tree)
        self.assertIn("here.txt  (28 B, 1 line", r.tree)
        self.assertNotIn("error", r.node("notes.txt"))
        self.assertEqual(r.summary["disk_size"], 28)
        self.assertEqual(r.node("more")["type"], "dir")
        self.assertIn("| On disk |", r.md)

    def test_left_alone(self):
        self.check_left_alone("cloud-only, not downloaded")

    def test_left_alone_without_any_marks(self):
        """A file with nothing on disk stays closed, even if nothing says it's online-only."""
        with mock.patch.object(script, "is_cloud_only", return_value=False):
            self.check_left_alone("nothing on disk, not opened")

    def test_left_alone_in_a_compressed_folder(self):
        from online_only_files import make_online_only
        folder = self.folder / "compressed"
        folder.mkdir()
        compress(folder)
        self.addCleanup(make_online_only(folder, {"song.mp3": 5000}))
        with mock.patch.object(script.Scanner, "read_ends", side_effect=script.Scanner.read_ends) as read:
            r = self.scan()
        self.assertEqual(read.call_count, 1)                    # here.txt
        self.assertIn("song.mp3  (4.9 KB, 0 B on disk, cloud-only, not downloaded", r.tree)

    def test_left_alone_when_ignored_or_too_deep(self):
        for args in (("--max-depth", "0"), ("--ignore", "*.txt")):
            self.assertEqual(self.scan(*args).status, 0)


class SizeOnDisk(FolderTest):
    def test_column_is_left_out_when_it_says_nothing(self):
        self.write("a.bin", b"\1" * 5000)
        with mock.patch.object(script, "disk_size", side_effect=lambda st, path: st.st_size):
            r = self.scan()
        self.assertNotIn("on disk", r.md.lower())
        self.assertEqual(r.summary["disk_size"], 5000)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_compressed_file(self):
        path = self.write("log.txt", "the same line over and over\n" * 20000)
        compress(path)
        r = self.scan()
        self.assertLess(r.summary["disk_size"], r.summary["total_size_bytes"] / 2)
        self.assertIn(" on disk, 20,000 lines", r.tree)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_compressed_file_full_of_zeros(self):
        """Windows says it takes up 0 bytes, but it's there, and a PDF like that is damaged."""
        path = self.write("scan.pdf", bytes(70000))
        compress(path)
        self.assertEqual(script.windows_disk_size(str(path), 70000), 0)
        r = self.scan()
        self.assertIn("scan.pdf  (68.4 KB, 0 B on disk, zero-filled", r.tree)
        self.assertEqual(r.summary["extension_mismatches_count"], 1)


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
