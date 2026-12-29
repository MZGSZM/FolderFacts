import unittest

from load_script import FolderTest

CODE = '''\
import re
class Box(Base):
    size = 1
    @property
    def width(self): return 1
    async def open(self, how=lambda a, b: a): pass
    class Inner:
        def hidden(self): pass
    if True:
        def also_hidden(self): pass

@decorator
def go(path, /, limit: Dict[str, int] = {"a": 1}, *, api_key=None, **kw):
    """def fake(a): pass"""
    def nested(): pass
    return re.match("\\d", path)

async def run(*args): pass
if True:
    def inside(): pass
'''


class Outline(FolderTest):
    def outline(self, code):
        self.write("a.py", code)
        r = self.scan("--outline")
        self.assertEqual(r.status, 0)
        return r.node("a.py").get("outline")

    def test_names_and_arguments(self):
        self.assertEqual(self.outline(CODE), [
            "class Box [width, open]", "def go(path, /, limit, *, api_key, **kw)", "def run(*args)"])

    def test_code_for_a_newer_python(self):
        self.assertEqual(self.outline("def first[T](x: T) -> T: ...\ntype A = int\n"), ["def first(x)"])

    def test_byte_order_mark(self):
        self.assertEqual(self.outline(b"\xef\xbb\xbfdef hello(): pass\n"), ["def hello()"])

    def test_keeps_what_comes_before_broken_code(self):
        self.assertEqual(self.outline("def good(a): pass\nx = (((\n"), ["def good(a)"])

    def test_very_deep_code(self):
        """ast.parse takes Python 3.8 and 3.9 down with these."""
        self.outline("def a(): pass\nx = a" + ".b" * 100000 + "\n")
        self.outline("def a(): pass\nx = " + "-" * 100000 + "1\n")


if __name__ == "__main__":
    unittest.main()
