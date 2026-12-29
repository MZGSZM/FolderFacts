import os
import re
import unittest
from pathlib import Path
from unittest import mock

from load_script import FolderTest, script


class OutputFiles(FolderTest):
    def test_json_is_compact_unless_asked(self):
        self.write("a.txt")
        self.assertEqual(self.scan().json_text.count("\n"), 0)
        self.assertGreater(self.scan("--pretty").json_text.count("\n"), 20)
        self.assertEqual(self.scan("--compact").status, 0)

    def test_format(self):
        self.write("a.txt")
        self.scan("--format", "md", name="m")
        self.scan("--format", "json", name="j")
        self.assertEqual(sorted(os.listdir(self.out)), ["j.json", "m.md"])

    def test_extension_in_the_name_is_not_doubled(self):
        self.write("a.txt")
        self.run_script(self.folder, "-q", "-o", self.out / "report.md")
        self.assertEqual(sorted(os.listdir(self.out)), ["report.json", "report.md"])

    def test_folder_as_output(self):
        self.write("a.txt")
        self.run_script(self.folder, "-q", "-o", self.out)
        self.assertEqual(sorted(os.listdir(self.out)), [self.folder.name + "_report.json", self.folder.name + "_report.md"])

    def test_someone_elses_file_is_left_alone(self):
        self.write("a.txt")
        (self.out / "r.md").write_text("my notes\n", encoding="utf-8")
        r = self.scan()
        self.assertEqual(r.status, 1)
        self.assertEqual(r.md, "my notes\n")
        self.assertFalse((self.out / "r.json").exists())

    def test_an_older_report_is_replaced(self):
        self.write("a.txt")
        self.scan()
        self.write("b.txt")
        self.assertIn("b.txt", self.scan().md)

    def test_problems_show_up_before_the_scan(self):
        with mock.patch.object(script, "Scanner") as scanner:
            status, messages = self.run_script(self.folder, "-o", self.out / "missing" / "r")
        scanner.assert_not_called()
        self.assertEqual(status, 1)
        self.assertIn("doesn't exist", messages)

    def test_failed_write_keeps_the_old_report(self):
        self.write("a.txt")
        self.scan()
        before = (self.out / "r.md").read_bytes()
        with mock.patch.object(script.os, "replace", side_effect=OSError("disk full")):
            r = self.scan()
        self.assertEqual(r.status, 1)
        self.assertIn("disk full", r.messages)
        self.assertEqual((self.out / "r.md").read_bytes(), before)
        self.assertEqual(sorted(os.listdir(self.out)), ["r.json", "r.md"])

    def test_interrupted(self):
        with mock.patch.object(script.Scanner, "scan_dir", side_effect=KeyboardInterrupt):
            r = self.scan()
        self.assertEqual(r.status, 130)
        self.assertEqual(os.listdir(self.out), [])

    def test_folders_that_cannot_be_read(self):
        self.assertEqual(self.run_script(self.tmp / "missing")[0], 1)
        with mock.patch.object(script.os, "scandir", side_effect=PermissionError):
            self.assertEqual(self.scan().status, 1)
        self.assertEqual(os.listdir(self.out), [])

    def test_name_for_the_root_of_a_drive(self):
        root = Path(self.folder.anchor)
        name = script.output_base(script.parse_args([]), root)
        self.assertRegex(name, r"^(root|[A-Z])_report$")

    def test_reports_with_an_old_script_name_are_recognized(self):
        self.write("a.txt")
        self.out = self.folder
        for i, old_name in enumerate(script.OLD_NAMES):
            self.scan("--anonymize", "--save-map", name=f"old{i}")
            for ext in ("md", "json", "map.json"):
                path = self.folder / f"old{i}.{ext}"
                text = path.read_text(encoding="utf-8").replace(script.GENERATOR, old_name)
                path.write_text(text, encoding="utf-8")
        r = self.scan(name="new")
        self.assertEqual([c["name"] for c in r.doc["tree"]["children"]], ["a.txt"])

    def test_earlier_reports_are_not_scanned(self):
        self.write("a.txt")
        self.write("sales_report.md", "# Sales\n")
        self.write("old_report.json", '{\n "meta": {\n  "schema_version": 2,\n  "root_label": "x"')
        self.out = self.folder
        self.scan("--anonymize", "--save-map", name="secret")
        self.scan(name="first")
        r = self.scan(name="second")
        self.assertEqual([c["name"] for c in r.doc["tree"]["children"]], ["a.txt", "sales_report.md"])
        self.assertIn("reports from earlier runs: 6", r.md)


class Version(FolderTest):
    def test_one_line_holds_it(self):
        """The release workflow reads and stamps this line."""
        source = Path(script.__file__).read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'^VERSION = "(.+)"$', source, flags=re.M), [script.VERSION])
        self.assertEqual(self.run_script("--version"), (0, f"folder_facts.py {script.VERSION}\n"))


if __name__ == "__main__":
    unittest.main()
