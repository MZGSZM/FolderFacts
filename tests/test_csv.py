import csv
import unittest

from load_script import FolderTest, script


class Csv(FolderTest):
    def info(self, text, encoding="utf-8"):
        self.write("a.csv", text.encode(encoding))
        return self.scan("--csv-headers").node("a.csv")

    def test_first_row_of_data_is_left_out(self):
        for text in ("Jane Roe,555-0100,12 Elm St\nJohn Doe,555-0101,14 Elm St\n",
                     "Jane Roe,Paris,Engineer\nJohn Doe,Rome,Cook\n",
                     "Jane Roe,unlisted\nJohn Doe,555-0101\nAl Poe,555-0102\n",
                     "jane@example.com\njohn@example.com\n",
                     "john_smith,active\njane_doe,active\n",
                     "Mark Price,London\nGrace Day,Leeds\n"):
            n = self.info(text)
            self.assertNotIn("headers", n, text)
            self.assertTrue(n["headers_withheld"])
            self.assertEqual(n["rows"], text.count("\n"))
            r = self.scan("--csv-headers")
            self.assertNotIn(text.split(",")[0].split("\n")[0], r.md + r.json_text)

    def test_column_names_are_included(self):
        for text, names in (("id,name\n1,ann\n", ["id", "name"]),
                            ("First Name,Zip Code,Flavor\nann,123,x\n", ["First Name", "Zip Code", "Flavor"]),
                            ("customer_id;orderTotal\n1;2,5\n2;3,5\n", ["customer_id", "orderTotal"]),
                            ("email\nanne@example.com\nbob@example.com\n", ["email"])):
            n = self.info(text)
            self.assertEqual(n.get("headers"), names)
            self.assertEqual(n["rows"], text.count("\n") - 1)

    def test_nothing_is_included_unless_asked(self):
        self.write("a.csv", "id,name\n1,ann\n")
        r = self.scan()
        self.assertNotIn("headers", r.json_text.replace("headers_", ""))

    def test_byte_order_mark_is_not_part_of_a_name(self):
        self.assertEqual(self.info("id,name\n1,a\n", "utf-8-sig")["headers"], ["id", "name"])

    def test_utf16(self):
        n = self.info("name\tcity\r\nann\tparis\r\nbob\trome\r\n", "utf-16")
        self.assertEqual((n["columns"], n["rows"], n["headers"]), (2, 2, ["name", "city"]))
        self.assertNotIn("\0", self.scan("--csv-headers").md)

    def test_one_column_is_not_split_on_a_letter(self):
        n = self.info("title\nthe hobbit\nthe matrix\nthe thing\n")
        self.assertEqual((n["columns"], n["rows"]), (1, 3))

    def test_a_text_that_breaks_the_standard_sniffer(self):
        self.assertEqual(self.scan_status('e,,," e1e,e1\r\r"\t;'), 0)

    def scan_status(self, text):
        self.write("a.csv", text)
        return self.scan().status


class Delimiter(unittest.TestCase):
    def test_common_ones(self):
        for d in ",;\t|":
            text = f"a{d}b{d}c\n1{d}2{d}3\n4{d}5{d}6\n"
            self.assertEqual(script.csv_delimiter(text), d)
            self.assertEqual(len(next(csv.reader(text.splitlines(), delimiter=d))), 3)

    def test_commas_inside_a_sentence(self):
        self.assertEqual(script.csv_delimiter("note\nhello, there\nplain\nmore\n"), ",")

    def test_decimal_commas(self):
        self.assertEqual(script.csv_delimiter("x;y\n1,5;2,5\n3,5;4,5\n"), ";")


if __name__ == "__main__":
    unittest.main()
