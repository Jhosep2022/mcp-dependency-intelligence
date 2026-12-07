"""Analysis operations shared by MCP and tests."""

from __future__ import annotations

from datetime import datetime, timezone

from .api import get_advisory, get_package_metadata, query_osv
from .lockfile import load_lockfile


def checked_at() -> str:
    return datetime.now(timezone.utc).isoformat()


def scan_lockfile(path: str, include_dev: bool = True) -> dict:
    packages = load_lockfile(path)
    selected = [package for package in packages if include_dev or not package.dev]
    matches = query_osv([(package.name, package.version) for package in selected])
    findings = [
        {
            "name": package.name,
            "version": package.version,
            "direct": package.direct,
            "dev": package.dev,
            "locations": list(package.locations),
            "advisoryIds": matches[(package.name, package.version)],
            "advisoryUrls": [f"https://osv.dev/vulnerability/{item}" for item in matches[(package.name, package.version)]],
        }
        for package in selected if matches[(package.name, package.version)]
    ]
    findings.sort(key=lambda item: (not item["direct"], -len(item["advisoryIds"]), item["name"]))
    return {
        "checkedAt": checked_at(),
        "ecosystem": "npm",
        "packagesChecked": len(selected),
        "affectedPackages": len(findings),
        "findings": findings,
        "source": "https://osv.dev/",
        "note": "A match identifies a published advisory for an installed version. It does not establish exploitability or prove that other packages are safe.",
    }


def check_package(name: str, version: str) -> dict:
    if not name or not version or any(c.isspace() for c in name + version):
        raise ValueError("Provide a package name and an exact installed version.")
    matches = query_osv([(name, version)])[(name, version)]
    metadata = get_package_metadata(name)
    return {
        "checkedAt": checked_at(),
        "name": name,
        "version": version,
        "advisoryIds": matches,
        "advisoryUrls": [f"https://osv.dev/vulnerability/{item}" for item in matches],
        "packageMetadata": metadata,
        "note": "The default version is registry metadata, not a verified safe upgrade.",
    }


def advisory_details(advisory_id: str) -> dict:
    return {"checkedAt": checked_at(), "advisory": get_advisory(advisory_id)}

