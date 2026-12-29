import re
import unittest

from load_script import SCRIPT, FolderTest


class Readme(FolderTest):
    def test_lists_exactly_the_options_the_script_has(self):
        text = (SCRIPT.parent / "README.md").read_text(encoding="utf-8")
        in_readme = set(re.findall(r"^\| `(--?[a-z-]+)", text, flags=re.M))
        status, usage = self.run_script("--help")
        self.assertEqual(status, 0)
        in_script = set()
        for short, long in re.findall(r"^  (-\w)?(?:[ A-Z]*, )?(--[a-z-]+)", usage, flags=re.M):
            in_script.add(short or long)
        self.assertEqual(in_readme, in_script - {"-h"})


if __name__ == "__main__":
    unittest.main()
