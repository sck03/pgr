#!/usr/bin/env python3
"""Download data at immutable revisions; never execute upstream content."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request
from urllib.parse import urlsplit

REPOS = {
    "sites": "v2fly/domain-list-community",
    "countries": "ipverse/country-ip-blocks",
    "asn": "ipverse/as-ip-blocks",
    "cn": "felixonmars/dnsmasq-china-list",
}
HOSTS = {"api.github.com", "raw.githubusercontent.com", "codeload.github.com"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("unexpected upstream redirect; review the source address")


def download(url, limit):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in HOSTS or parsed.username or parsed.password:
        raise ValueError("unapproved source URL")
    headers = {"User-Agent": "PassGo-PGR-builder/1", "Accept": "application/vnd.github+json"}
    if parsed.hostname == "api.github.com" and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("upstream size limit exceeded")
    return data


def verified_write(path, data, expected=None):
    digest = hashlib.sha256(data).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("checksum mismatch: " + path.name)
    path.write_bytes(data)
    return digest


def fetch(lock_path, output, pinned=False):
    approved = json.loads(lock_path.read_text(encoding="utf-8-sig"))
    lock = copy.deepcopy(approved)
    output.mkdir(parents=True, exist_ok=True)
    for key, repo in REPOS.items():
        source = lock[key]
        if source["repo"] != repo or source["branch"] != "master":
            raise ValueError("unapproved repository/branch")
        if not pinned:
            ref = json.loads(download(f"https://api.github.com/repos/{repo}/git/ref/heads/master", 32768))
            source["revision"] = ref["object"]["sha"]
        revision = source["revision"]
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("invalid immutable revision")
        base = f"https://raw.githubusercontent.com/{repo}/{revision}/"
        license_data = download(base + "LICENSE", 32768)
        verified_write(output / f"{key}.LICENSE", license_data, source["license_sha256"])
        if key in ("sites", "countries"):
            data = download(f"https://codeload.github.com/{repo}/tar.gz/{revision}", 32 * 1024 * 1024)
            source["sha256"] = verified_write(output / f"{key}.tar.gz", data, source["sha256"] if pinned else None)
        elif key == "cn":
            entry = source["files"][0]
            if entry["path"] != "accelerated-domains.china.conf":
                raise ValueError("unexpected CN source path")
            data = download(base + entry["path"], 8 * 1024 * 1024)
            entry["sha256"] = verified_write(output / "cn.txt", data, entry["sha256"] if pinned else None)
            source["license_revision"] = revision
        else:
            if [(item["name"], item["asn"]) for item in source["files"]] != [("apple", 714), ("microsoft", 8075), ("tencent", 45090)]:
                raise ValueError("unapproved service ASN mapping")
            for entry in source["files"]:
                asn = entry["asn"]
                data = download(base + f"as/{asn}/aggregated.json", 8 * 1024 * 1024)
                entry["sha256"] = verified_write(output / f"as{asn}.json", data, entry["sha256"] if pinned else None)
        print(f"{key}: verified {revision} ({source['license']})", flush=True)
    (output / "sources.lock.json").write_text(json.dumps(lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", type=Path, default=Path("sources/sources.lock.json"))
    parser.add_argument("--out", type=Path, default=Path(".cache/upstream"))
    parser.add_argument("--pinned", action="store_true", help="verify and reproduce all locked source revisions/hashes")
    args = parser.parse_args()
    fetch(args.lock, args.out, args.pinned)
