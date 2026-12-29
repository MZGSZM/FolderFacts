import unittest

from load_script import FolderTest

# Not a key, just shaped like one.
FAKE_KEY = "-----BEGIN RSA PRIVATE KEY-----\n" + "NotARealKey0" * 5 + "\n-----END RSA PRIVATE KEY-----\n"


class Sensitive(FolderTest):
    def flagged(self, *args):
        return {x["path"]: x["why"] for x in self.scan(*args).summary["possibly_sensitive_files"]}

    def test_hidden_files_are_flagged_without_being_listed(self):
        self.write(".env")
        self.write(".ssh/id_rsa")
        self.assertEqual(self.flagged(), {".env": "name, hidden", ".ssh/id_rsa": "name, hidden"})
        self.assertNotIn(".env", self.scan().tree)
        self.assertEqual(self.flagged("--include-hidden"), {".env": "name", ".ssh/id_rsa": "name"})

    def test_program_data_deep_in_hidden_folders_is_not(self):
        self.write(".local/share/app/lib/token.js")
        self.assertEqual(self.flagged(), {})

    def test_private_key_in_an_ordinary_file(self):
        self.write("notes.txt", FAKE_KEY)
        self.write("mixed.txt", "the key is below\n\n" + FAKE_KEY)
        self.write("howto.md", "A key starts with -----BEGIN RSA PRIVATE KEY----- on its own line.\n")
        self.assertEqual(self.flagged(), {"notes.txt": "holds a private key", "mixed.txt": "holds a private key"})
        self.assertNotIn("NotARealKey", self.scan().md + self.scan().json_text)

    def test_names(self):
        for name in ("prod.env", "client_secret.json", "server.key", "api-token.txt"):
            self.write(name)
        for name in ("secretary-list.txt", "tokenizer.py", "environment.txt", "keyboard.txt"):
            self.write("fine/" + name)
        self.assertEqual(sorted(self.flagged()), ["api-token.txt", "client_secret.json", "prod.env", "server.key"])


if __name__ == "__main__":
    unittest.main()
