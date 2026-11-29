#!/usr/bin/env python3
"""Fetch the external tool binaries this package uses. Idempotent.

Run: python3 bin/fetch-tools.py [--force]
Every binary lands in bin/ and is versioned by its own --version output,
which the report records in the annexe.
"""
import io
import json
import os
import stat
import sys
import tarfile
import urllib.request
import zipfile

BIN = os.path.dirname(os.path.abspath(__file__))


def download(url, timeout=300):
    req = urllib.request.Request(url, headers={"User-Agent": "portal-audit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def put(name, data, mode=0o755):
    path = os.path.join(BIN, name)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)
    print(f"  -> {path} ({len(data)//1024} KB)")


def from_github(repo, needle, wanted=None, unpack="zip"):
    meta = json.loads(download(f"https://api.github.com/repos/{repo}/releases/latest"))
    asset = next((a for a in meta["assets"] if needle in a["name"]), None)
    if asset is None:
        raise SystemExit(f"no asset matching {needle!r} in {repo}: "
                         + ", ".join(a["name"] for a in meta["assets"]))
    print(f"  {repo} {meta['tag_name']} :: {asset['name']}")
    blob = download(asset["browser_download_url"])
    if unpack == "zip":
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for member in z.namelist():
                base = os.path.basename(member)
                if base and member.count("/") <= 1 and (wanted is None or base == wanted):
                    put(base, z.read(member))
    elif unpack == "tar":
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            for member in t.getmembers():
                base = os.path.basename(member.name)
                if member.isfile() and (wanted is None or base == wanted):
                    put(base, t.extractfile(member).read())
    else:
        put(wanted or asset["name"], blob)


def main():
    force = "--force" in sys.argv
    print("Fetching tool binaries into bin/")
    if force or not os.path.exists(os.path.join(BIN, "nuclei")):
        from_github("projectdiscovery/nuclei", "linux_amd64.zip", "nuclei")
    if force or not os.path.exists(os.path.join(BIN, "ffuf")):
        from_github("ffuf/ffuf", "linux_amd64.tar.gz", "ffuf", unpack="tar")
    if force or not os.path.exists(os.path.join(BIN, "subfinder")):
        from_github("projectdiscovery/subfinder", "linux_amd64.zip", "subfinder")
    if force or not os.path.exists(os.path.join(BIN, "osv-scanner")):
        from_github("google/osv-scanner", "osv-scanner_linux_amd64", "osv-scanner", unpack="raw")
    if force or not os.path.exists(os.path.join(BIN, "testssl.sh")):
        # testssl.sh is a single self-contained shell script; needs only openssl.
        url = "https://raw.githubusercontent.com/testssl/testssl.sh/v3.2.5/testssl.sh"
        print(f"  testssl.sh 3.2.5 :: {url}")
        put("testssl.sh", download(url, 120))
    print("done")


if __name__ == "__main__":
    main()
