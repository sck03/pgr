#!/usr/bin/env python3
"""Download data at immutable revisions; never execute upstream content."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

REPOS = {
    "sites": "v2fly/domain-list-community",
    "countries": "ipverse/country-ip-blocks",
    "asn": "ipverse/as-ip-blocks",
    "cn": "felixonmars/dnsmasq-china-list",
    "ads": "AdAway/adaway.github.io",
}
HOSTS = {"api.github.com", "raw.githubusercontent.com", "codeload.github.com"}
ATTEMPTS = 3
LICENSES = {"sites": "MIT", "countries": "CC0-1.0", "asn": "CC0-1.0", "cn": "WTFPL-2.0", "ads": "CC-BY-3.0"}


def validate_lock(lock, allow_pre_ads=False):
    keys = set(lock)
    legacy_keys = set(REPOS) - {"ads"}
    if keys != set(REPOS) and not (allow_pre_ads and keys == legacy_keys):
        raise ValueError("unexpected source set")
    for key in sorted(keys):
        repo = REPOS[key]
        source = lock[key]
        if source["repo"] != repo or source["branch"] != "master":
            raise ValueError("unapproved repository/branch")
        license_path = source.get("license_path", "LICENSE")
        expected_license_path = "licenses/CC-BY-3.0.txt" if key == "ads" else "LICENSE"
        if source["license"] != LICENSES[key] or license_path != expected_license_path:
            raise ValueError("unapproved source license")
        if not re.fullmatch(r"[0-9a-f]{40}", source["revision"]):
            raise ValueError("invalid immutable revision")
        if key == "ads" and [(item["path"], item["format"]) for item in source["files"]] != [("hosts.txt", "hosts")]:
            raise ValueError("unexpected AdAway source file")
        for value in [source["license_sha256"]] + ([source["sha256"]] if key in ("sites", "countries") else [f["sha256"] for f in source["files"]]):
            if not re.fullmatch(r"[0-9a-f]{64}", value):
                raise ValueError("invalid source digest")
    if [(item["name"], item["asn"]) for item in lock["asn"]["files"]] != [("apple", 714), ("microsoft", 8075), ("tencent", 45090)]:
        raise ValueError("unapproved service ASN mapping")
    if [entry["path"] for entry in lock["cn"]["files"]] != ["accelerated-domains.china.conf"]:
        raise ValueError("unexpected CN source path")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("unexpected upstream redirect; review the source address")


def download(url, limit):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in HOSTS or parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.fragment:
        raise ValueError("unapproved source URL")
    headers = {"User-Agent": "PassGo-PGR-builder/1", "Accept": "application/vnd.github+json"}
    if parsed.hostname == "api.github.com" and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    request = urllib.request.Request(url, headers=headers)
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=60) as response:
                data = response.read(limit + 1)
            if len(data) > limit:
                raise ValueError("upstream size limit exceeded")
            return data
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt + 1 == ATTEMPTS:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt + 1 == ATTEMPTS:
                raise
        time.sleep(2 ** attempt)
    raise RuntimeError("download retry exhausted")


def verified_write(path, data, expected=None):
    digest = hashlib.sha256(data).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("checksum mismatch: " + path.name)
    # Same-directory replacement leaves a previously verified file intact on failure.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".download-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return digest


def validate_ads_header(data):
    header = data[:8192].decode("utf-8-sig", errors="strict").lower()
    if "adaway default blocklist" not in header or "cc attribution 3.0" not in header:
        raise ValueError("AdAway source header/license declaration changed")


def fetch(lock_path, output, pinned=False):
    approved = json.loads(lock_path.read_text(encoding="utf-8-sig"))
    validate_lock(approved)
    lock = copy.deepcopy(approved)
    output.mkdir(parents=True, exist_ok=True)
    for key, repo in REPOS.items():
        source = lock[key]
        if not pinned:
            ref = json.loads(download(f"https://api.github.com/repos/{repo}/git/ref/heads/master", 32768))
            source["revision"] = ref["object"]["sha"]
        revision = source["revision"]
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("invalid immutable revision")
        base = f"https://raw.githubusercontent.com/{repo}/{revision}/"
        if key == "ads":
            license_data = (Path(__file__).resolve().parents[1] / source["license_path"]).read_bytes()
        else:
            license_data = download(base + source.get("license_path", "LICENSE"), 32768)
        verified_write(output / f"{key}.LICENSE", license_data, source["license_sha256"])
        if key in ("sites", "countries"):
            data = download(f"https://codeload.github.com/{repo}/tar.gz/{revision}", 32 * 1024 * 1024)
            source["sha256"] = verified_write(output / f"{key}.tar.gz", data, source["sha256"] if pinned else None)
        elif key in ("cn", "ads"):
            entry = source["files"][0]
            data = download(base + entry["path"], 8 * 1024 * 1024)
            if key == "ads":
                validate_ads_header(data)
            filename = "cn.txt" if key == "cn" else "ads.txt"
            entry["sha256"] = verified_write(output / filename, data, entry["sha256"] if pinned else None)
            if key == "cn":
                source["license_revision"] = revision
        else:
            for entry in source["files"]:
                asn = entry["asn"]
                data = download(base + f"as/{asn}/aggregated.json", 8 * 1024 * 1024)
                entry["sha256"] = verified_write(output / f"as{asn}.json", data, entry["sha256"] if pinned else None)
        print(f"{key}: verified {revision} ({source['license']})", flush=True)
    verified_write(output / "sources.lock.json", (json.dumps(lock, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", type=Path, default=Path("sources/sources.lock.json"))
    parser.add_argument("--out", type=Path, default=Path(".cache/upstream"))
    parser.add_argument("--pinned", action="store_true", help="verify and reproduce all locked source revisions/hashes")
    args = parser.parse_args()
    fetch(args.lock, args.out, args.pinned)
