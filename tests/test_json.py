import unittest

from load_script import FolderTest


class Json(FolderTest):
    def info(self, data, *args):
        self.write("a.json", data)
        return self.scan(*args).node("a.json")

    def test_shape_without_keys_or_values(self):
        n = self.info('{"private": {"b": [1, 2]}, "c": "hello"}')
        self.assertEqual((n["json"], n["json_keys_count"], n["json_depth"]), ("object", 2, 3))
        self.assertNotIn("private", self.scan().json_text)
        self.assertNotIn("hello", self.scan("--json-keys").json_text)

    def test_keys_when_asked(self):
        self.assertEqual(self.info('{"a": 1, "b": 2}', "--json-keys")["json_keys"], ["a", "b"])

    def test_utf16_is_valid(self):
        self.assertEqual(self.info('{"a": 1}'.encode("utf-16"))["json"], "object")

    def test_invalid(self):
        self.assertEqual(self.info("{ // a comment\n}")["json"], "invalid")

    def test_nested_too_deep(self):
        r = self.info("[" * 200000 + "]" * 200000)
        self.assertEqual(r["json"], "too deeply nested")

    def test_a_key_cannot_break_out_of_the_report(self):
        self.write("a.json", '{"x\\n```\\n## Hello": 1}')
        self.assertNotIn("\n## Hello", self.scan("--json-keys").md)


if __name__ == "__main__":
    unittest.main()
