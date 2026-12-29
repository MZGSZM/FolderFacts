"""Loads folder-facts.py, since a name with a dash can't be imported the usual way, and
gives the tests a folder to fill, scan and check."""

import contextlib
import importlib.util
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "folder-facts.py"
_spec = importlib.util.spec_from_file_location("folder_facts", SCRIPT)
script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(script)

PNG = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x20" + b"\0" * 20


class Result:
    def __init__(self, status, messages, base):
        self.status = status
        self.messages = messages
        md, js = Path(f"{base}.md"), Path(f"{base}.json")
        self.md = md.read_text(encoding="utf-8") if md.exists() else ""
        self.json_text = js.read_text(encoding="utf-8") if js.exists() else ""
        self.doc = json.loads(self.json_text) if self.json_text else {}
        self.summary = self.doc.get("summary", {})
        self.tree = self.md.split("## Folder structure")[-1]

    def node(self, path):
        """The JSON entry of a file or folder."""
        found = self.doc["tree"]
        for part in path.split("/"):
            found = next(c for c in found["children"] if c["name"] == part)
        return found

    def section(self, title):
        return re.split(r"^## ", self.md.split(f"## {title}", 1)[1], flags=re.M)[0] if f"## {title}" in self.md else ""


class FolderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.folder = self.tmp / "folder-under-test"
        self.folder.mkdir()
        self.out = self.tmp / "out"
        self.out.mkdir()

    def write(self, name, data="x\n"):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def run_script(self, *args):
        messages = io.StringIO()
        with contextlib.redirect_stderr(messages), contextlib.redirect_stdout(messages):
            try:
                status = script.main([str(a) for a in args])
            except SystemExit as ex:        # how argparse stops
                status = ex.code
        return status, messages.getvalue()

    def scan(self, *args, name="r"):
        base = self.out / name
        status, messages = self.run_script(self.folder, "-q", "-o", base, *args)
        return Result(status, messages, base)
