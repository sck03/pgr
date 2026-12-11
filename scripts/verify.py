#!/usr/bin/env python3
"""Recompute release facts using the bounded Rust consumer decoder before publishing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PACKAGES = ("sites.pgr", "ip.pgr")
REQUIRED = {
    "sites.pgr": {"cn", "microsoft", "apple", "tencent", "icloud", "private", "category-ads-all", "ads-adaway"},
    "ip.pgr": {"cn", "us", "jp", "de", "apple", "microsoft", "tencent", "asn-714", "asn-8075", "asn-45090"},
}
LIMIT = 8 * 1024 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate metadata key: {key}")
        result[key] = value
    return result


def load_json(path, limit=LIMIT):
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("release metadata exceeds limit")
    return json.loads(data, object_pairs_hook=unique_object)


def inspect_package(path, inspector):
    # Rust bounds the input, index, recursion, expansion and regex compilation.
    with tempfile.TemporaryDirectory(prefix=".verify-", dir=path.parent) as directory:
        output = Path(directory) / "inspection.json"
        subprocess.run([str(inspector), str(path), str(output)], check=True, timeout=120,
                       stdout=subprocess.DEVNULL)
        return load_json(output)


def check_metadata(manifest, facts, legacy=False):
    if manifest.get("schema") != 1 or manifest.get("format") != "PGC1/PGR1":
        raise ValueError("unexpected release metadata schema/format")
    audit = manifest.get("verification")
    if audit is None and not legacy:
        raise ValueError("unexpected verification metadata schema")
    if audit is not None and (audit.get("file") != "verification.json" or audit.get("schema") != 1):
        raise ValueError("unexpected verification metadata schema/file")
    if set(manifest.get("packages", {})) != set(PACKAGES):
        raise ValueError("unexpected release package set")
    for filename in PACKAGES:
        info = manifest["packages"][filename]
        actual = facts[filename]
        fields = ("sha256", "bytes", "categories", "entries_by_category", "sources")
        if audit is not None:
            fields += ("kind",)
        for field in fields:
            if field not in info or info[field] != actual[field]:
                raise ValueError(f"{filename}: manifest {field} disagrees with decoded package")
        if actual["kind"] != ("sites" if filename == "sites.pgr" else "ip"):
            raise ValueError(f"{filename}: wrong package kind")


def check_audit(root, manifest, facts):
    reference = manifest.get("verification")
    if reference is None:
        return
    with (root / "verification.json").open("rb") as handle:
        data = handle.read(LIMIT + 1)
    if len(data) > LIMIT or len(data) != reference.get("bytes") or hashlib.sha256(data).hexdigest() != reference.get("sha256"):
        raise ValueError("verification asset length/checksum mismatch")
    audit = json.loads(data, object_pairs_hook=unique_object)
    if audit.get("schema") != 1 or audit.get("packages") != facts:
        raise ValueError("verification statistics disagree with decoded packages")


def check_coverage(facts, previous=None):
    for filename in PACKAGES:
        info = facts[filename]
        counts = info["entries_by_category"]
        if len(counts) < (1000 if filename == "sites.pgr" else 200) or not REQUIRED[filename] <= counts.keys():
            raise ValueError(f"{filename}: incomplete category coverage")
        if any(counts[name] == 0 for name in REQUIRED[filename]):
            raise ValueError(f"{filename}: required category is empty")
        if filename == "ip.pgr":
            for alias, asn in (("apple", 714), ("microsoft", 8075), ("tencent", 45090)):
                stats = info["statistics_by_category"]
                if stats[alias]["records_sha256"] != stats[f"asn-{asn}"]["records_sha256"]:
                    raise ValueError(f"{filename}/{alias}: approved ASN alias changed")
        if previous is None:
            continue
        old = previous[filename]
        removed = sorted(set(old["entries_by_category"]) - counts.keys())
        if removed:
            raise ValueError(f"{filename}: categories removed; review upstream: {', '.join(removed[:12])}")
        for name, before in old["statistics_by_category"].items():
            after = info["statistics_by_category"][name]
            if filename == "ip.pgr":
                for family in ("ipv4", "ipv6"):
                    old_coverage = int(before[family + "_addresses"])
                    new_coverage = int(after[family + "_addresses"])
                    # Prefix counts may fall after valid aggregation; compare exact address union.
                    if old_coverage and not new_coverage:
                        raise ValueError(f"{filename}/{name}: lost all {family}; review upstream")
                    if new_coverage * 5 < old_coverage * 4:
                        raise ValueError(f"{filename}/{name}: {family} address coverage dropped over 20%; review upstream")
                    if old_coverage and new_coverage > old_coverage * 2:
                        raise ValueError(f"{filename}/{name}: {family} address coverage more than doubled; review upstream")
            elif name in REQUIRED[filename]:
                if counts[name] * 5 < old["entries_by_category"][name] * 4:
                    raise ValueError(f"{filename}/{name}: entries dropped over 20%; review upstream")
                for kind in ("exact", "suffix", "keyword", "regex"):
                    if before[kind] and not after[kind]:
                        raise ValueError(f"{filename}/{name}: lost all {kind} records; review upstream")


def check_sources(root, facts, legacy=False):
    import fetch
    lock = load_json(root / "sources.lock.json")
    fetch.validate_lock(lock, allow_pre_ads=legacy)
    def origin(key, path=None, entry=None):
        source = lock[key]
        prefix = f"https://raw.githubusercontent.com/{source['repo']}/{source['revision']}/"
        return {"url": prefix + path if path else f"https://codeload.github.com/{source['repo']}/tar.gz/{source['revision']}",
                "revision": source["revision"], "sha256": (entry or source)["sha256"], "license": source["license"]}
    site_sources = [origin("sites"), origin("cn", "accelerated-domains.china.conf", lock["cn"]["files"][0])]
    if "ads" in lock:
        site_sources.append(origin("ads", "hosts.txt", lock["ads"]["files"][0]))
    expected = {
        "sites.pgr": site_sources,
        "ip.pgr": [origin("countries")] + [origin("asn", f"as/{entry['asn']}/aggregated.json", entry) for entry in lock["asn"]["files"]],
    }
    for filename in PACKAGES:
        if facts[filename]["sources"] != expected[filename]:
            raise ValueError(f"{filename}: embedded provenance disagrees with source lock")


def read_release(root, inspector, legacy=False):
    root = root.resolve(strict=True)
    manifest = load_json(root / "manifest.json", 1024 * 1024)
    facts = {filename: inspect_package(root / filename, inspector) for filename in PACKAGES}
    check_metadata(manifest, facts, legacy)
    check_audit(root, manifest, facts)
    with (root / "SHA256SUMS").open("r", encoding="utf-8") as handle:
        text = handle.read(513)
    expected = "".join(f"{facts[name]['sha256']}  {name}\n" for name in PACKAGES)
    if text != expected:
        raise ValueError("SHA256SUMS disagrees with decoded packages")
    check_sources(root, facts, legacy=legacy)
    return facts


def verify(root, previous=None, inspector=None):
    inspector = Path(inspector or Path(__file__).resolve().parents[1] / "target/release" /
                     ("pgr-inspect.exe" if os.name == "nt" else "pgr-inspect")).resolve(strict=True)
    facts = read_release(root, inspector)
    # Read actual old binaries too: schema-1 manifests have no address-family facts.
    old = read_release(previous, inspector, legacy=True) if previous else None
    check_coverage(facts, old)
    print("Verified both PGR packages, binary-derived metadata, provenance and category/family coverage")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--previous", type=Path, help="directory containing the complete previous release")
    parser.add_argument("--inspector", type=Path, help="path to the built pgr-inspect executable")
    args = parser.parse_args()
    verify(args.directory, args.previous, args.inspector)
