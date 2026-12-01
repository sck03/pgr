#!/usr/bin/env python3
"""Check release metadata, pair integrity, coverage and material regressions."""
import argparse
import hashlib
import json
from pathlib import Path


def verify(root, previous=None):
    manifest = json.loads((root / "manifest.json").read_bytes())
    if manifest.get("schema") != 1 or set(manifest["packages"]) != {"sites.pgr", "ip.pgr"}:
        raise ValueError("unexpected release package set")
    for filename, kind, minimum, required in [
        ("sites.pgr", 1, 1000, {"cn", "microsoft", "apple", "tencent"}),
        ("ip.pgr", 2, 200, {"cn", "us", "jp", "de", "apple", "microsoft", "tencent", "asn-714", "asn-8075", "asn-45090"}),
    ]:
        data = (root / filename).read_bytes()
        info = manifest["packages"][filename]
        if len(data) != info["bytes"] or not 52 <= len(data) <= 32 * 1024 * 1024:
            raise ValueError("invalid package length")
        if hashlib.sha256(data).hexdigest() != info["sha256"]:
            raise ValueError("package digest mismatch")
        if data[:8] != b"PGC1\x00\x01" + bytes([kind, 0]):
            raise ValueError("package kind/version mismatch")
        if hashlib.sha256(data[:20] + data[52:]).digest() != data[20:52]:
            raise ValueError("internal checksum mismatch")
        categories = info["entries_by_category"]
        if len(categories) < minimum or len(categories) != info["categories"] or not required <= categories.keys():
            raise ValueError("incomplete category coverage")
        if any(categories[name] == 0 for name in required):
            raise ValueError("required category is empty")
        if previous:
            old = previous["packages"][filename]
            if info["categories"] < old["categories"] * 0.9:
                raise ValueError("category count dropped over 10%; review upstream")
            for name in required:
                if categories[name] < old["entries_by_category"].get(name, 0) * 0.8:
                    raise ValueError(f"{filename}/{name} dropped over 20%; review upstream")
    lines = (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    expected = [f"{manifest['packages'][name]['sha256']}  {name}" for name in ("sites.pgr", "ip.pgr")]
    if lines != expected:
        raise ValueError("SHA256SUMS disagrees with manifest")
    print("Verified sites.pgr + ip.pgr, checksums and category coverage")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    verify(args.directory, json.loads(args.previous.read_bytes()) if args.previous else None)
