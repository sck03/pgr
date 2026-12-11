import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import verify


def wire(header, fields, payload):
    prefix = header + struct.pack(">III", *fields)
    return prefix + hashlib.sha256(prefix + payload).digest() + payload


def ip_document(ipv6=True):
    # Losing IPv6 leaves 5/6 entries, above the old validator's 80% threshold.
    networks = [ipaddress.ip_network(f"198.18.0.{n}/32") for n in (1, 3, 5, 7, 9)]
    if ipv6:
        networks.append(ipaddress.ip_network("2001:db8::/32"))
    body = b"".join(bytes([3 if net.version == 4 else 4, net.prefixlen]) + net.network_address.packed for net in networks)
    return wire(b"PGR1\x00\x01\x00\x01", [2, len(networks), len(body)], b"{}" + body)


def domain_document():
    value = b"example.invalid"[::-1]
    body = bytes([2, 0, len(value)]) + value
    return wire(b"PGR1\x00\x01\x00\x01", [2, 1, len(body)], b"{}" + body)


def catalog(kind, sources, lost_ipv6=False, pre_ads=False):
    filename = "sites.pgr" if kind == 1 else "ip.pgr"
    required = set(verify.REQUIRED[filename])
    if pre_ads and filename == "sites.pgr":
        required.discard("ads-adaway")
    names = required | {f"fixture{n:04}" for n in range(1000 if kind == 1 else 200)}
    names.add("empty@attribute")
    entries, payload = [], bytearray()
    for name in sorted(names):
        body = b""
        if name in required:
            body = domain_document() if kind == 1 else ip_document(not (lost_ipv6 and name == "jp"))
        entries.append({"name": name, "offset": len(payload), "length": len(body), "includes": []})
        payload.extend(body)
    index = json.dumps({"metadata": {"name": "sites" if kind == 1 else "ip", "sources": sources}, "entries": entries}, separators=(",", ":")).encode()
    return wire(b"PGC1\x00\x01" + bytes([kind, 0]), [len(index), len(payload), 0], index + payload)


class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.inspector = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "debug" / ("pgr-inspect.exe" if os.name == "nt" else "pgr-inspect")
        cls.inspector = cls.inspector.resolve(strict=True)
        cls.lock = json.loads((root / "sources/sources.lock.json").read_bytes())
        def origin(key, path=None, entry=None):
            value = cls.lock[key]
            url = f"https://raw.githubusercontent.com/{value['repo']}/{value['revision']}/{path}" if path else f"https://codeload.github.com/{value['repo']}/tar.gz/{value['revision']}"
            return {"url": url, "revision": value["revision"], "sha256": (entry or value)["sha256"], "license": value["license"]}
        cls.sources = {
            "sites.pgr": [origin("sites"), origin("cn", "accelerated-domains.china.conf", cls.lock["cn"]["files"][0]), origin("ads", "hosts.txt", cls.lock["ads"]["files"][0])],
            "ip.pgr": [origin("countries")] + [origin("asn", f"as/{item['asn']}/aggregated.json", item) for item in cls.lock["asn"]["files"]],
        }
        cls.pre_ads_sources = copy.deepcopy(cls.sources)
        cls.pre_ads_sources["sites.pgr"].pop()
        cls.pre_ads_lock = copy.deepcopy(cls.lock)
        cls.pre_ads_lock.pop("ads")
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.baseline = cls.root / "baseline"
        cls.facts = cls.make_release(cls.baseline)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @classmethod
    def make_release(cls, path, legacy=False, lost_ipv6=False, pre_ads=False):
        path.mkdir()
        facts = {}
        sources = cls.pre_ads_sources if pre_ads else cls.sources
        for kind, filename in enumerate(verify.PACKAGES, 1):
            (path / filename).write_bytes(catalog(kind, sources[filename], lost_ipv6, pre_ads))
            facts[filename] = verify.inspect_package(path / filename, cls.inspector)
        manifest = {"schema": 1, "format": "PGC1/PGR1", "packages": copy.deepcopy(facts)}
        if legacy:
            for info in manifest["packages"].values():
                del info["kind"], info["statistics_by_category"]
        else:
            for info in manifest["packages"].values():
                del info["statistics_by_category"]
            report = json.dumps({"schema": 1, "packages": facts}).encode()
            (path / "verification.json").write_bytes(report)
            manifest["verification"] = {"schema": 1, "file": "verification.json", "bytes": len(report), "sha256": hashlib.sha256(report).hexdigest()}
        (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        lock = cls.pre_ads_lock if pre_ads else cls.lock
        (path / "sources.lock.json").write_text(json.dumps(lock), encoding="utf-8")
        (path / "SHA256SUMS").write_bytes("".join(f"{facts[n]['sha256']}  {n}\n" for n in verify.PACKAGES).encode())
        return facts

    def test_real_decoder_accepts_valid_release_and_empty_optional_attributes(self):
        verify.verify(self.baseline, inspector=self.inspector)
        verify.check_coverage(self.facts, self.facts)

    def test_real_ipv6_loss_is_blocked_against_legacy_manifest_and_actual_old_binary(self):
        old = self.root / "legacy"
        self.make_release(old, legacy=True)
        new = self.root / "lost-ipv6"
        facts = self.make_release(new, lost_ipv6=True)
        self.assertGreater(facts["ip.pgr"]["entries_by_category"]["jp"], self.facts["ip.pgr"]["entries_by_category"]["jp"] * 0.8)
        with self.assertRaisesRegex(ValueError, "jp: lost all ipv6"):
            verify.verify(new, previous=old, inspector=self.inspector)

    def test_pre_adaway_release_is_valid_as_previous_but_not_as_current(self):
        old = self.root / "pre-adaway"
        self.make_release(old, legacy=True, pre_ads=True)
        old_facts = verify.read_release(old, self.inspector, legacy=True)
        with self.assertRaisesRegex(ValueError, "unexpected source set"):
            verify.check_sources(old, old_facts)
        verify.verify(self.baseline, previous=old, inspector=self.inspector)

    def test_each_manifest_fact_must_match_the_decoder(self):
        for field in ("sha256", "bytes", "categories", "entries_by_category", "sources", "kind"):
            manifest = verify.load_json(self.baseline / "manifest.json")
            manifest["packages"]["ip.pgr"][field] = None
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "disagrees with decoded"):
                verify.check_metadata(manifest, self.facts)

    def test_audit_checksum_and_recomputed_statistics_are_both_checked(self):
        directory = self.root / "audit-mismatch"
        self.make_release(directory)
        manifest = verify.load_json(directory / "manifest.json")
        report = verify.load_json(directory / "verification.json")
        report["packages"]["ip.pgr"]["statistics_by_category"]["jp"]["ipv6"] = 999
        data = json.dumps(report).encode()
        (directory / "verification.json").write_bytes(data)
        with self.assertRaisesRegex(ValueError, "checksum"):
            verify.check_audit(directory, manifest, self.facts)
        manifest["verification"].update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        with self.assertRaisesRegex(ValueError, "statistics disagree"):
            verify.check_audit(directory, manifest, self.facts)

    def test_arbitrary_audit_path_is_rejected(self):
        manifest = verify.load_json(self.baseline / "manifest.json")
        manifest["verification"]["file"] = "../other.json"
        with self.assertRaisesRegex(ValueError, "schema/file"):
            verify.check_metadata(manifest, self.facts)

    def test_legacy_manifest_is_only_allowed_for_a_previous_release(self):
        manifest = {"schema": 1, "format": "PGC1/PGR1", "packages": self.facts}
        with self.assertRaisesRegex(ValueError, "schema"):
            verify.check_metadata(manifest, self.facts)
        verify.check_metadata(manifest, self.facts, legacy=True)

    def test_missing_template_category_and_empty_required_category_fail(self):
        for mode in ("remove", "empty"):
            facts = copy.deepcopy(self.facts)
            counts = facts["sites.pgr"]["entries_by_category"]
            if mode == "remove":
                del counts["icloud"]
            else:
                counts["icloud"] = 0
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                verify.check_coverage(facts)

    def test_removed_nonrequired_category_is_reported(self):
        facts = copy.deepcopy(self.facts)
        del facts["ip.pgr"]["entries_by_category"]["fixture0000"]
        with self.assertRaisesRegex(ValueError, "categories removed.*fixture0000"):
            verify.check_coverage(facts, self.facts)

    def test_address_family_thresholds_and_expansion(self):
        original = int(self.facts["ip.pgr"]["statistics_by_category"]["jp"]["ipv6_addresses"])
        for numerator, denominator in ((0, 1), (3, 4), (3, 1)):
            facts = copy.deepcopy(self.facts)
            facts["ip.pgr"]["statistics_by_category"]["jp"]["ipv6_addresses"] = str(original * numerator // denominator)
            with self.subTest(numerator=numerator), self.assertRaises(ValueError):
                verify.check_coverage(facts, self.facts)

    def test_prefix_count_changes_do_not_fake_address_coverage_regression(self):
        facts = copy.deepcopy(self.facts)
        facts["ip.pgr"]["statistics_by_category"]["jp"]["ipv4"] = 1
        verify.check_coverage(facts, self.facts)

    def test_a_previously_absent_family_is_allowed_to_remain_empty_or_be_added(self):
        old = copy.deepcopy(self.facts)
        old["ip.pgr"]["statistics_by_category"]["jp"]["ipv6"] = 0
        old["ip.pgr"]["statistics_by_category"]["jp"]["ipv6_addresses"] = "0"
        verify.check_coverage(old, old)
        verify.check_coverage(self.facts, old)

    def test_wrong_service_alias_fails(self):
        facts = copy.deepcopy(self.facts)
        facts["ip.pgr"]["statistics_by_category"]["apple"]["records_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "ASN alias"):
            verify.check_coverage(facts)

    def test_sources_must_match_embedded_provenance(self):
        facts = copy.deepcopy(self.facts)
        facts["ip.pgr"]["sources"][0]["revision"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "provenance"):
            verify.check_sources(self.baseline, facts)

    def test_duplicate_metadata_and_oversized_metadata_are_rejected(self):
        path = self.root / "bad.json"
        path.write_bytes(b'{"schema":2,"schema":1}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify.load_json(path)
        path.write_bytes(b" " * (verify.LIMIT + 1))
        with self.assertRaisesRegex(ValueError, "limit"):
            verify.load_json(path)

    def test_rehashed_invalid_catalog_cannot_be_hidden_by_outer_checksum(self):
        path = self.root / "bad.pgr"
        data = bytearray((self.baseline / "ip.pgr").read_bytes())
        data[16:20] = b"\x00\x00\x00\x01"
        data[20:52] = hashlib.sha256(data[:20] + data[52:]).digest()
        path.write_bytes(data)
        with self.assertRaises(subprocess.CalledProcessError):
            verify.inspect_package(path, self.inspector)


if __name__ == "__main__":
    unittest.main()
