import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
import fetch


class FetchTests(unittest.TestCase):
    def test_unapproved_urls_and_redirects_are_rejected(self):
        for url in ["http://raw.githubusercontent.com/test", "https://evil.example/test", "https://token@api.github.com/test", "https://api.github.com:8443/test", "https://api.github.com/test#fragment"]:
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

    def test_failed_atomic_replace_preserves_existing_file_and_cleans_temporary(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "data"
            path.write_bytes(b"old")
            with patch.object(fetch.os, "replace", side_effect=OSError("disk failure")):
                with self.assertRaises(OSError):
                    fetch.verified_write(path, b"new")
            self.assertEqual(path.read_bytes(), b"old")
            self.assertEqual([item.name for item in Path(root).iterdir()], ["data"])

    def test_transient_download_retries_are_bounded_and_success_can_recover(self):
        for recover in (False, True):
            opener = MagicMock()
            errors = [urllib.error.HTTPError("https://api.github.com/test", 503, "unavailable", {}, None) for _ in range(3)]
            opener.open.side_effect = errors[:2] + [io.BytesIO(b"ok")] if recover else errors
            with patch.object(fetch.urllib.request, "build_opener", return_value=opener), patch.object(fetch.time, "sleep") as sleep:
                if recover:
                    self.assertEqual(fetch.download("https://api.github.com/test", 10), b"ok")
                else:
                    with self.assertRaises(urllib.error.HTTPError):
                        fetch.download("https://api.github.com/test", 10)
                self.assertEqual(opener.open.call_count, 3)
                self.assertEqual(sleep.call_count, 2)

    def test_permanent_errors_and_size_limit_are_not_retried(self):
        for response in (urllib.error.HTTPError("https://api.github.com/test", 404, "missing", {}, None), io.BytesIO(b"too large")):
            opener = MagicMock()
            opener.open.side_effect = [response]
            with patch.object(fetch.urllib.request, "build_opener", return_value=opener), patch.object(fetch.time, "sleep") as sleep:
                with self.assertRaises((ValueError, urllib.error.HTTPError)):
                    fetch.download("https://api.github.com/test", 2)
                self.assertEqual(opener.open.call_count, 1)
                sleep.assert_not_called()

    def test_all_source_identities_are_checked_before_any_download(self):
        with tempfile.TemporaryDirectory() as root:
            lock = json.loads(Path("sources/sources.lock.json").read_bytes())
            lock["asn"]["files"][0]["asn"] = 1
            path = Path(root) / "lock.json"
            path.write_text(json.dumps(lock), encoding="utf-8")
            with patch.object(fetch, "download") as download:
                with self.assertRaisesRegex(ValueError, "ASN mapping"):
                    fetch.fetch(path, Path(root) / "out")
                download.assert_not_called()

    def test_adaway_source_and_license_declaration_are_pinned(self):
        lock = json.loads(Path("sources/sources.lock.json").read_bytes())
        fetch.validate_lock(lock)
        lock["ads"]["files"][0]["path"] = "unreviewed.txt"
        with self.assertRaisesRegex(ValueError, "AdAway source file"):
            fetch.validate_lock(lock)
        fetch.validate_ads_header(
            b"# AdAway default blocklist\n# License: CC Attribution 3.0\n"
        )
        with self.assertRaisesRegex(ValueError, "header/license"):
            fetch.validate_ads_header(b"# changed list\n# License: unknown\n")

    def test_credentials_are_only_sent_to_the_github_api(self):
        for host in fetch.HOSTS:
            opener = MagicMock()
            opener.open.return_value = io.BytesIO(b"ok")
            with patch.dict(fetch.os.environ, {"GH_TOKEN": "test-token"}), patch.object(fetch.urllib.request, "build_opener", return_value=opener):
                fetch.download(f"https://{host}/test", 10)
            request = opener.open.call_args.args[0]
            self.assertEqual(request.has_header("Authorization"), host == "api.github.com")


if __name__ == "__main__":
    unittest.main()
