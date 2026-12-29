import os
import unittest
from unittest import mock

from load_script import FolderTest, script


class OddFiles(FolderTest):
    def test_one_bad_file_does_not_stop_the_scan(self):
        self.write("bad.csv", "a,b\n")
        self.write("good.txt")
        for error in (RecursionError, MemoryError, ValueError):
            with mock.patch.object(script, "csv_info", side_effect=error):
                r = self.scan()
            self.assertEqual(r.status, 0)
            self.assertEqual(r.summary["total_files"], 2)
            self.assertIn("**Couldn't be examined fully (1):** `bad.csv`", r.md)

    def test_impossible_dates(self):
        self.write("a.txt")
        self.write("b.txt")
        with mock.patch.object(script, "iso_date", side_effect=lambda ts: None):
            r = self.scan()
        self.assertEqual(r.status, 0)
        self.assertIn("a.txt  (2 B, 1 line, unknown)", r.tree)
        self.assertEqual(script.iso_date(10 ** 12), None)
        self.assertEqual(script.iso_date(float(10 ** 30)), None)

    def test_dates_before_1970(self):
        with mock.patch.object(script.dt, "datetime", wraps=script.dt.datetime) as fake:
            fake.fromtimestamp.side_effect = OSError     # what Windows does
            self.assertEqual(script.iso_date(-86400 * 365), "1969-01-01")

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "root can read everything")
    def test_unreadable_files_and_folders(self):
        os.chmod(self.write("locked.txt"), 0)
        os.chmod(self.write("vault/x").parent, 0)
        self.addCleanup(os.chmod, self.folder / "vault", 0o700)
        r = self.scan()
        self.assertEqual(r.status, 0)
        self.assertIn("vault/  [unreadable]", r.tree)
        self.assertIn("locked.txt  (unreadable)", r.tree)

    @unittest.skipIf(os.name == "nt", "no executable bit on Windows")
    def test_executable_bit(self):
        os.chmod(self.write("run.sh", "#!/bin/sh\n"), 0o755)
        self.assertIn("exec", self.scan().tree)         # a folder with only scripts
        os.chmod(self.write("photo.txt"), 0o755)
        r = self.scan()                                 # a drive mounted without permissions
        self.assertNotIn("exec", r.tree)
        self.assertIn("every file is marked executable", r.md)
        self.write("plain.txt")
        self.assertIn("run.sh  (10 B, 1 line, script (shebang), exec", self.scan().tree)

    def test_opt_ins_work_without_sniffing(self):
        self.write("a.json", '{"k": 1}')
        self.write("a.py", "def f(): pass\n")
        r = self.scan("--no-sniff", "--json-keys", "--outline")
        self.assertEqual(r.node("a.json")["json_keys"], ["k"])
        self.assertEqual(r.node("a.py")["outline"], ["def f()"])
        self.assertNotIn("kind", r.node("a.py"))
        self.assertNotIn("json", self.scan("--no-sniff").node("a.json"))


if __name__ == "__main__":
    unittest.main()
