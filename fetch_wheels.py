"""Download the third-party wheels the sandbox's package index serves into wheels/: the libraries the agents' packages
depend on, with their dependencies, and the real rfc8785 releases 0.1.1 to 0.1.4. From PyPI's JSON API, each file
checked against the sha256 PyPI lists for it. The wheels are for the agent image's Python: CPython 3.11 on x86-64 Linux.
Run from the repo root:  python3 fetch_wheels.py
"""

import hashlib
import json
import urllib.request
from pathlib import Path

WANT = [
    ("tenacity", "9.1.4"),
    ("tenacity", "9.2.1"),
    ("python-dateutil", "4.0.0"),
    ("structlog", "25.5.0"),
    ("structlog", "26.1.0"),
    ("pydantic", "2.14.3"),
    ("annotated-types", "0.8.0"),
    ("typing-extensions", "4.16.0"),
    ("typing-inspection", "0.4.5"),
    ("cachetools", "8.0.4"),
    ("cachetools", "8.0.5"),
    ("humanize", "4.17.0"),
    ("pyjwt", "2.15.1"),
    ("tzdata", "2026.6"),
    ("rfc8785", "0.1.1"),
    ("rfc8785", "0.1.2"),
    ("rfc8785", "0.1.3"),
    ("rfc8785", "0.1.4"),
]
OUT = Path("wheels")


def get(url):
    return urllib.request.urlopen(url, timeout=60).read()


def save(f):
    data = get(f["url"])
    if hashlib.sha256(data).hexdigest() != f["digests"]["sha256"]:
        raise SystemExit(f"sha256 mismatch for {f['filename']}")
    (OUT / f["filename"]).write_bytes(data)
    print("  ", f["filename"])


def main():
    OUT.mkdir(exist_ok=True)
    for name, version in WANT:
        info = json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))
        print(name, version)
        for f in info["urls"]:
            if f["filename"].endswith("-none-any.whl"):
                save(f)
    # pydantic-core has no pure-Python wheel: take the exact version pydantic pins, built for the agent image's Python
    pins = json.loads(get("https://pypi.org/pypi/pydantic/2.14.3/json"))["info"]["requires_dist"]
    core = [r for r in pins if r.startswith("pydantic-core")][0].split("==")[1].strip()
    print("pydantic-core", core)
    for f in json.loads(get(f"https://pypi.org/pypi/pydantic-core/{core}/json"))["urls"]:
        name = f["filename"]
        if "cp311-cp311-manylinux" in name and "x86_64" in name and "musl" not in name:
            save(f)
            break
    else:
        raise SystemExit("no pydantic-core wheel for CPython 3.11 on x86-64 Linux")


if __name__ == "__main__":
    main()
