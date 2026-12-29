import unittest

from load_script import FolderTest, script


class Lines(FolderTest):
    def stats(self, data):
        self.write("a.txt", data)
        n = self.scan().node("a.txt")
        return n["lines"], n["eol"]

    def test_line_endings(self):
        self.assertEqual(self.stats(b"one\ntwo\nthree\n"), (3, "LF"))
        self.assertEqual(self.stats(b"one\r\ntwo\r\nthree"), (3, "CRLF"))
        self.assertEqual(self.stats(b"one\rtwo\rthree\r"), (3, "CR"))
        self.assertEqual(self.stats(b"one\ntwo\r\nthree\n"), (3, "mixed"))
        self.assertEqual(self.stats(b"only one"), (1, "none"))

    def test_line_ending_split_between_two_reads(self):
        data = b"x" * (script.BLOCK - 1) + b"\r\n" + b"y" * 10 + b"\r\n"
        self.assertEqual(self.stats(data), (2, "CRLF"))

    def test_utf16_counts_the_same_as_utf8(self):
        for codec in ("utf-16", "utf-16-le", "utf-16-be"):
            text = "one\r\ntwo\r\nthree\r\n" * 10        # long enough to recognize without a mark
            self.assertEqual(self.stats(text.encode(codec)), (30, "CRLF"), codec)

    def test_utf16_characters_that_contain_a_newline_byte(self):
        self.assertEqual(self.stats("\u010a\u0a0a\n".encode("utf-16")), (1, "LF"))

    def test_longest_line(self):
        self.write("a.txt", b"12345\n123\n")
        self.assertEqual(self.scan().node("a.txt")["max_line_bytes"], 5)


class Encoding(unittest.TestCase):
    def check(self, data, expected, ext=True):
        self.assertEqual(script.text_encoding(data, data[-4096:], False, ext), expected, data[:40])

    def test_short_text(self):
        self.check("café\n".encode(), "utf-8")
        self.check("ok \U0001F44D\n".encode(), "utf-8")
        self.check(b"hi\n", "ascii")
        self.check("Menü für heute: Suppe, Brot\n".encode("cp1252"), "8-bit (not utf-8)")
        self.check("café\n".encode("cp1252"), "8-bit (not utf-8)")

    def test_short_binary(self):
        self.check(b"\x01\x02\x03\x04", None)
        self.check(b"\xe9\x8f\xff\xfe\x90\x81\xc3", None)
        self.check("Menü für heute: Suppe, Brot\n".encode("cp1252"), None, ext=False)

    def test_small_numbers_are_not_utf16(self):
        self.check(b"".join(bytes([i % 30, 0]) for i in range(200)), None)
        self.check(b"".join(bytes([0, i % 30]) for i in range(200)), None)

    def test_zero_padded(self):
        self.check(b"some readable text" + b"\0" * 500, "utf-8 (zero-padded)")


if __name__ == "__main__":
    unittest.main()
