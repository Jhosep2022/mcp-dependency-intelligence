"""Read installed npm packages from package-lock v2/v3 without executing project code."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


MAX_LOCKFILE_BYTES = 10 * 1024 * 1024
MAX_PACKAGES = 2000


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    locations: tuple[str, ...]
    direct: bool
    dev: bool


def package_name(location: str) -> str:
    marker = "node_modules/"
    if marker not in location:
        raise ValueError(f"Invalid npm package location: {location}")
    name = location.rsplit(marker, 1)[1]
    if not name or name == "node_modules":
        raise ValueError(f"Invalid npm package location: {location}")
    return name


def load_lockfile(path: str) -> list[Package]:
    lockfile = Path(path).expanduser().resolve(strict=True)
    if lockfile.name != "package-lock.json" or not lockfile.is_file():
        raise ValueError("Provide a package-lock.json file.")
    if lockfile.stat().st_size > MAX_LOCKFILE_BYTES:
        raise ValueError("Lockfile exceeds the 10 MB limit.")

    data = json.loads(lockfile.read_text(encoding="utf-8"))
    if data.get("lockfileVersion") not in (2, 3) or not isinstance(data.get("packages"), dict):
        raise ValueError("Only npm package-lock versions 2 and 3 are supported.")
    entries = data["packages"]
    root = entries.get("", {})
    direct_names = set(root.get("dependencies", {})) | set(root.get("devDependencies", {})) | set(root.get("optionalDependencies", {}))
    unique: dict[tuple[str, str], dict] = {}

    for location, entry in entries.items():
        if not location or not isinstance(entry, dict):
            continue
        if not isinstance(location, str) or "node_modules/" not in location:
            continue
        name = package_name(location)
        version = entry.get("version")
        if not isinstance(version, str) or not version or entry.get("link"):
            continue
        key = (name, version)
        record = unique.setdefault(key, {"locations": [], "direct": False, "dev": True})
        record["locations"].append(location)
        record["direct"] |= location == f"node_modules/{name}" and name in direct_names
        record["dev"] &= bool(entry.get("dev", False))
        if len(unique) > MAX_PACKAGES:
            raise ValueError("Lockfile exceeds the 2,000-package limit.")

    return [
        Package(name, version, tuple(sorted(record["locations"])), record["direct"], record["dev"])
        for (name, version), record in sorted(unique.items())
    ]

