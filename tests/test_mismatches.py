import os
import struct
import unittest

from load_script import PNG, FolderTest, script

PE = b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0" + b"\0" * 300
ZIP = b"PK\x05\x06" + b"\0" * 18
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600
TS_VIDEO = (b"\x47\x40\x00\x10" + b"\xab\x00" * 92) * 5
WEBP = b"RIFF\x00\x10\x00\x00WEBPVP8 " + b"\x01\x00" * 50


class Mismatches(FolderTest):
    def flagged(self, files):
        for name, data in files.items():
            self.write(name, data)
        r = self.scan()
        return {m["path"]: m["kind"] for m in r.summary["extension_mismatches"]}

    def test_content_that_is_not_what_the_extension_says(self):
        noise = os.urandom(50000)
        self.assertEqual(self.flagged({
            "photo.jpg": WEBP, "iphone.jpg": b"\0\0\0\x18ftypheic" + b"\0" * 50, "wiped.jpg": b"\0" * 50000,
            "scan.pdf": noise, "error.pdf": "<html>404</html>\n", "invoice.pdf": PE, "notes.txt": PNG,
            "save.dat": ZIP, "backup.zip": "not a zip at all\n", "song.mp3": b"\0" * 5000,
        }), {
            "photo.jpg": "WebP image", "iphone.jpg": "MP4/MOV/HEIF media", "wiped.jpg": "zero-filled",
            "scan.pdf": "high-entropy binary", "error.pdf": "text", "invoice.pdf": "Windows executable",
            "notes.txt": "PNG image", "save.dat": "ZIP container", "backup.zip": "text", "song.mp3": "zero-filled",
        })

    def test_formats_that_are_fine(self):
        self.assertEqual(self.flagged({
            "a.xlsm": ZIP, "b.docm": ZIP, "c.dotx": ZIP, "locked.docx": OLE, "d.kra": ZIP, "e.npz": ZIP,
            "f.pyd": PE, "g.mui": PE, "h.node": PE, "i.gpkg": b"SQLite format 3\0" + b"\0" * 90,
            "video.ts": TS_VIDEO, "code.ts": "let a: number = 1\n", "short.txt": "café\n", "thumbs.md": "ok \U0001F44D\n",
            "old.txt": "Menü für heute\n".encode("cp1252"), "a.png": PNG, "raw.dat": b"\1\2\3\4" * 9,
            "id3.txt": "ID3 tags sit at the front of an MP3 file.\n", "run.sh": b"#!/bin/sh\nexit\n" + b"\0\1\2" * 99,
            "junk.pdf": b"\n\n\0\n%PDF-1.4\n" + b"\0" * 20, "empty.jpg": b"", "._photo.jpg": b"\0\5\x16\7" + b"\0" * 60,
        }), {})

    def test_every_one_is_counted_and_paths_are_shown(self):
        for i in range(130):
            self.write(f"{i}.dat", PNG)
        r = self.scan()
        self.assertEqual(r.summary["extension_mismatch_kinds"], [{"ext": ".dat", "kind": "PNG image", "count": 130}])
        self.assertIn("`.dat` holding PNG image x130: `0.dat`", r.md)


class ImageSize(unittest.TestCase):
    def test_dimensions(self):
        self.assertEqual(script.image_dims(PNG, "PNG image"), (16, 32))


if __name__ == "__main__":
    unittest.main()
