import os
import unittest

from load_script import FolderTest


class Folding(FolderTest):
    def test_shows_the_newest(self):
        for i in (1, 2, 3, 9, 10):
            os.utime(self.write(f"run_{i}/out.log"), (1735700000 + i * 86400,) * 2)
        r = self.scan()
        self.assertIn("run_10/  (2 B, 1 file)", r.tree)
        self.assertIn("[x5 with identical layout: run_1 .. run_10;", r.tree)
        self.assertNotIn("run_9", r.tree)
        self.assertEqual(len(r.node("run_10")["series"]["members"]), 5)

    def test_newest_does_not_have_to_be_last(self):
        for name, age in (("a1", 3), ("a2", 1), ("a3", 2)):
            os.utime(self.write(f"{name}/x"), (1735700000 - age * 86400,) * 2)
        self.assertIn("a2/  (2 B, 1 file)", self.scan().tree)

    def test_unrelated_names_are_all_spelled_out(self):
        for name in ("alpha", "beta", "delta", "gamma"):
            self.write(f"{name}/README.md")
        self.assertIn("identical layout: alpha, beta, delta, gamma;", self.scan().tree)

    def test_dates_in_filenames_do_not_stop_it(self):
        for day in ("20250101", "20250102", "20250103", "20250104"):
            self.write(f"{day}/save.dat")
            self.write(f"{day}/backup-{day}.zip")
            self.write(f"{day}/log_{day[:4]}-{day[4:6]}-{day[6:]}.txt")
        self.assertIn("[x4 with identical layout: 20250101 .. 20250104;", self.scan().tree)
        self.assertIn("[x4 with identical layout: 20250101 .. 20250104;", self.scan("--anonymize").tree)

    def test_different_layouts_and_too_few_stay(self):
        self.write("a1/x")
        self.write("a2/x")
        self.write("a3/y")
        self.assertNotIn("identical layout:", self.scan().tree)
        self.assertIn("identical layout: a1 .. a2", self.scan("--collapse-min", "2").tree)
        self.assertNotIn("identical layout:", self.scan("--collapse-min", "2", "--no-collapse").tree)


if __name__ == "__main__":
    unittest.main()
