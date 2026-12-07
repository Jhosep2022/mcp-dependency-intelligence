"""Small, bounded clients for OSV and deps.dev public APIs."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

OSV_BASE = "https://api.osv.dev/v1"
DEPS_BASE = "https://api.deps.dev/v3alpha"
USER_AGENT = "mcp-dependency-intelligence/0.1.0"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024


class UpstreamError(RuntimeError):
    pass


def request_json(url: str, payload: dict | None = None) -> dict:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT, **({"Content-Type": "application/json"} if body else {})},
        method="POST" if body else "GET",
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise UpstreamError("Upstream response exceeded 5 MB.")
                value = json.loads(raw)
                if not isinstance(value, dict):
                    raise UpstreamError("Upstream returned an invalid JSON object.")
                return value
        except urllib.error.HTTPError as error:
            if error.code in (429, 502, 503, 504) and attempt < 2:
                time.sleep(attempt + 1)
                continue
            raise UpstreamError(f"Upstream HTTP {error.code}: {url}") from error
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt < 2:
                time.sleep(attempt + 1)
                continue
            raise UpstreamError(f"Upstream unavailable: {url}") from error
        except (UnicodeError, json.JSONDecodeError) as error:
            raise UpstreamError(f"Upstream returned invalid JSON: {url}") from error
    raise UpstreamError(f"Upstream unavailable: {url}")


def query_osv(packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
    findings: dict[tuple[str, str], set[str]] = {package: set() for package in packages}
    for start in range(0, len(packages), 100):
        chunk = packages[start:start + 100]
        pending = [(index, {"package": {"ecosystem": "npm", "name": name}, "version": version}) for index, (name, version) in enumerate(chunk)]
        pages = 0
        while pending:
            response = request_json(f"{OSV_BASE}/querybatch", {"queries": [query for _, query in pending]})
            results = response.get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                raise UpstreamError("OSV batch response did not match the request.")
            next_pending = []
            for (index, query), result in zip(pending, results):
                if not isinstance(result, dict):
                    raise UpstreamError("OSV returned an invalid result.")
                for vuln in result.get("vulns", []):
                    if isinstance(vuln, dict) and isinstance(vuln.get("id"), str):
                        findings[chunk[index]].add(vuln["id"])
                token = result.get("next_page_token")
                if token:
                    next_pending.append((index, {**query, "page_token": token}))
            pending = next_pending
            pages += 1
            if pages > 20:
                raise UpstreamError("OSV pagination limit exceeded.")
    return {key: sorted(value) for key, value in findings.items()}


def get_advisory(advisory_id: str) -> dict[str, Any]:
    if not advisory_id or len(advisory_id) > 100 or not all(c.isalnum() or c in "-_" for c in advisory_id):
        raise ValueError("Invalid advisory ID.")
    data = request_json(f"{OSV_BASE}/vulns/{urllib.parse.quote(advisory_id, safe='')}")
    return {
        "id": data.get("id", advisory_id),
        "summary": data.get("summary"),
        "details": data.get("details"),
        "aliases": data.get("aliases", []),
        "published": data.get("published"),
        "modified": data.get("modified"),
        "severity": data.get("severity", []),
        "affected": data.get("affected", []),
        "references": data.get("references", []),
        "source": f"https://osv.dev/vulnerability/{urllib.parse.quote(advisory_id, safe='')}",
    }


def get_package_metadata(name: str) -> dict[str, Any]:
    if not name or len(name) > 214 or any(c.isspace() for c in name):
        raise ValueError("Invalid npm package name.")
    encoded = urllib.parse.quote(name, safe="")
    data = request_json(f"{DEPS_BASE}/systems/npm/packages/{encoded}")
    default = next((item for item in data.get("versions", []) if item.get("isDefault")), None)
    return {
        "name": data.get("packageKey", {}).get("name", name),
        "defaultVersion": default.get("versionKey", {}).get("version") if default else None,
        "defaultPublishedAt": default.get("publishedAt") if default else None,
        "source": f"https://deps.dev/npm/{encoded}",
        "apiSource": f"{DEPS_BASE}/systems/npm/packages/{encoded}",
    }

