import datetime as dt
import unittest

from load_script import FolderTest, script


class Snapshots(FolderTest):
    def series(self, *names):
        for name in names:
            self.write(f"game/{name}/save")
        return self.scan()

    def test_hourly_snapshots_are_separate_runs(self):
        r = self.series(*(f"20250101-{h:02d}0000" for h in range(6)))
        s = r.summary["snapshot_series"][0]
        self.assertEqual((s["count"], s["runs"], s["median_gap_seconds"]), (6, 6, 3600))
        self.assertIn("1.0 hours", r.section("Snapshot series"))
        self.assertEqual(len(r.summary["backup_runs"]), 6)

    def test_median_of_an_even_number_of_gaps(self):
        s = self.series("20250101", "20250102", "20250201").summary["snapshot_series"][0]
        self.assertEqual(s["median_gap_seconds"], 15.5 * 86400)

    def test_one_run_over_many_folders(self):
        for day in ("20250101", "20250102", "20250103"):
            for minute, game in enumerate(("doom", "myst", "zork")):
                self.write(f"{game}/{day}-03{minute * 5:02d}00/save")
        runs = self.scan().summary["backup_runs"]
        self.assertEqual([r["folders"] for r in runs], [3, 3, 3])


class RunGaps(unittest.TestCase):
    def limit(self, minutes):
        start = dt.datetime(2025, 1, 1)
        return script.run_gap_limit([start + dt.timedelta(minutes=m) for m in minutes])

    def test_never_more_than_half_the_usual_gap(self):
        self.assertEqual(self.limit([0, 15, 30, 45]), 450)
        self.assertEqual(self.limit([0, 1440, 2880]), script.LONGEST_RUN_GAP)

    def test_two_snapshots_per_day_a_few_minutes_apart(self):
        self.assertEqual(self.limit([0, 5, 1440, 1445, 2880, 2885]), script.LONGEST_RUN_GAP)


class Timestamps(unittest.TestCase):
    def test_names(self):
        for name in ("20250520", "20250520-213146", "2025-05-20", "2025-05-20_21.31.46", "202505202131"):
            self.assertIsNotNone(script.parse_ts(name), name)
        for name in ("20251340", "12345678", "backup", "2025", "20250520-99"):
            self.assertIsNone(script.parse_ts(name), name)

    def test_dates_inside_names(self):
        self.assertEqual(script.without_dates("a-20250101-1200.zip"), "a-<date>.zip")
        self.assertEqual(script.without_dates("a-2025-01-01.zip"), "a-<date>.zip")
        self.assertEqual(script.without_dates("part-4820250101.bin"), "part-4820250101.bin")


if __name__ == "__main__":
    unittest.main()
