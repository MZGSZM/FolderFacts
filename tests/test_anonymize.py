import json
import os
import re
import unittest

from load_script import FolderTest, script


class Anonymize(FolderTest):
    def test_no_real_name_gets_out(self):
        """The word goes everywhere a name can be, and may not show up in either report."""
        for name in ("Zebulon.txt", "Dr. Zebulon medical records", "Letter to J.Zebulon", "Zebulon.PDF",
                     "Zebulon/Zebulon.csv", ".Zebulon/x", ".Zebulon-secret", "node_modules/Zebulon.js",
                     "a/b/c/Zebulon/deep.txt", "zebulon.dat", "20250101/Zebulon-20250101.zip", "skip-Zebulon/x",
                     "empty.Zebulon"):
            self.write(name, "" if name.startswith("empty") else "x\n")
        (self.folder / "Zebulon empty").mkdir()
        if os.name != "nt":
            os.symlink("/", self.folder / "Zebulon link")
        for args in ((), ("--max-depth", "2"), ("--no-collapse", "--hash", "--include-hidden", "--no-default-ignore")):
            r = self.scan("--anonymize", "--ignore", "skip-Zebulon", *args)
            self.assertEqual(r.status, 0)
            self.assertNotIn("zebulon", (r.md + r.json_text).lower())
            self.assertNotIn(self.folder.name, r.md)

    def test_numbers_that_are_not_dates_are_hidden(self):
        for name in ("123-45-6789.pdf", "555-867-5309.vcf", "555.867.5309/a.txt", "4111111111111111.txt"):
            self.write(name)
        r = self.scan("--anonymize")
        for number in ("6789", "5309", "4111"):
            self.assertNotIn(number, r.md + r.json_text)

    def test_dates_and_counters_are_kept(self):
        for name in ("20250520-213146/01.dat", "2025-05-20.log", "000.txt", "README.md"):
            self.write(name)
        r = self.scan("--anonymize")
        for name in ("20250520-213146", "01.dat", "2025-05-20.log", "000.txt", "README.md"):
            self.assertIn(name, r.md)

    def test_same_name_same_placeholder(self):
        self.write("a1/report.xyz")
        self.write("b1/report.xyz", "other\n")
        r = self.scan("--anonymize", "--no-collapse")
        self.assertEqual(r.tree.count("file_0001.ext01"), 2)

    def test_map_turns_names_back_and_is_private(self):
        self.write("Budget Smith.xlsx")
        r = self.scan("--anonymize", "--save-map")
        path = self.out / "r.map.json"
        names = json.loads(path.read_text(encoding="utf-8"))["names"]
        self.assertEqual(names["file_0001.xlsx"], "Budget Smith.xlsx")
        self.assertIn("file_0001.xlsx", r.md)
        if os.name != "nt":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_a_map_is_never_overwritten(self):
        self.write("first.xlsx")
        self.scan("--anonymize", "--save-map")
        before = (self.out / "r.map.json").read_bytes()
        for args in (("--anonymize", "--save-map"), ("--anonymize",), ()):
            r = self.scan(*args)
            self.assertEqual(r.status, 1)
            self.assertIn("already exists", r.messages)
        self.assertEqual((self.out / "r.map.json").read_bytes(), before)

    def test_default_name_has_the_time_and_not_the_folder(self):
        args = script.parse_args(["--anonymize"])
        self.assertRegex(script.output_base(args, self.folder), r"^folder_report_\d{8}-\d{6}$")

    def test_save_map_needs_anonymize(self):
        self.assertEqual(self.scan("--save-map").status, 2)


class Extras(FolderTest):
    def test_the_report_says_extras_are_not_anonymized(self):
        self.write("a.py", "def zebulon(): pass\n")
        self.assertIn("`--anonymize` doesn't change them", self.scan("--anonymize", "--outline").md)
        self.assertNotIn("doesn't change them", self.scan("--outline").md)


class Extensions(unittest.TestCase):
    def test_every_extension_that_is_kept_is_a_plain_one(self):
        for ext in script.SAFE_EXTS:
            self.assertTrue(re.match(r"^\.[a-z0-9]{1,11}$", ext), ext)


if __name__ == "__main__":
    unittest.main()
