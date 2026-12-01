import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import fetch


class FetchTests(unittest.TestCase):
    def test_unapproved_urls_and_redirects_are_rejected(self):
        for url in ["http://raw.githubusercontent.com/test", "https://evil.example/test", "https://token@api.github.com/test"]:
            with self.assertRaises(ValueError):
                fetch.download(url, 1024)
        with self.assertRaises(ValueError):
            fetch.NoRedirect().redirect_request(None, None, 302, None, None, "https://evil.example/")

    def test_bad_hash_preserves_existing_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "data"
            path.write_bytes(b"old")
            with self.assertRaises(ValueError):
                fetch.verified_write(path, b"changed", "0" * 64)
            self.assertEqual(path.read_bytes(), b"old")
            fetch.verified_write(path, b"new", hashlib.sha256(b"new").hexdigest())
            self.assertEqual(path.read_bytes(), b"new")

    def test_changed_license_stops_before_data_download(self):
        with tempfile.TemporaryDirectory() as root, patch.object(fetch, "download", return_value=b"changed license") as request:
            with self.assertRaises(ValueError):
                fetch.fetch(Path("sources/sources.lock.json"), Path(root), pinned=True)
            self.assertEqual(request.call_count, 1)


if __name__ == "__main__":
    unittest.main()
