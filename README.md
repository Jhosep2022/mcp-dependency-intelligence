# Dependency Intelligence MCP

A read-only MCP server that checks installed npm dependencies against [OSV](https://osv.dev/) and links each finding to its source. It also retrieves package metadata from [deps.dev](https://deps.dev/). Built for a concrete workflow: inspect a project's lockfile, locate affected installed versions, and review the advisories before deciding on upgrades.
![Dependency Intelligence MCP cover](assets/dependency-intelligence-cover.png)

## How it works

```mermaid
flowchart LR
    A[package-lock.json] --> B[Read exact installed versions]
    B --> C[Query OSV in batches]
    C --> D[Findings with package location and advisory links]
    E[One package and version] --> F[Check OSV and deps.dev]
    F --> G[Advisory evidence and registry metadata]
```

The scan uses OSV for vulnerability matches. The single-package tool also asks deps.dev for package metadata. Neither tool installs packages or edits the project.

## What it does

- `scan_npm_lockfile`: reads npm `package-lock.json` v2/v3, queries OSV in batches, and returns affected package names, exact versions, lockfile locations, direct/development flags, and advisory links.
- `check_npm_package`: checks one exact npm version and shows the registry default version from deps.dev.
- `get_osv_advisory`: retrieves an advisory's source record, including affected ranges and references.

Results include a UTC check time and source links. The server does not run project scripts or change dependencies. An OSV match is evidence of a published advisory for a version, not proof that a particular application is exploitable. No match is not a guarantee of safety.

## Requirements

Python 3.11 or newer. Runtime uses the Python standard library; no API key is required for these endpoints.

## Run

Clone https://github.com/Jhosep2022/mcp-dependency-intelligence and change into the repository directory, then run:

```powershell
$env:PYTHONPATH = "src"
python -m dependency_intelligence.server
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "dependency-intelligence": {
      "command": "python",
      "args": ["-m", "dependency_intelligence.server"],
      "env": {
        "PYTHONPATH": "C:\\path\\to\\mcp-dependency-intelligence\\src"
      }
    }
  }
}
```

Adjust the path and Python executable for your machine. On macOS/Linux, use the corresponding absolute path.

## Example workflow

1. Ask the assistant to call `scan_npm_lockfile` with the absolute path to a `package-lock.json`.
2. Review the affected package versions and their locations. `direct: false` means the lockfile does not identify the package as a direct root dependency.
3. Call `get_osv_advisory` for a returned ID to inspect the affected ranges and references.
4. Use `check_npm_package` to compare current and registry default versions. Verify any upgrade separately; a default version is not guaranteed safe or compatible.

## Development

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

The server speaks MCP over newline-delimited JSON-RPC on stdio and advertises protocol version `2025-11-25`. It sends protocol messages only to stdout; diagnostics go to stderr.

## Scope

npm lockfile v2/v3 only. The parser reads resolved package entries, not version ranges from `package.json`. It does not currently determine dependency paths from each vulnerable package back to a direct dependency, calculate a risk score, or recommend a specific safe upgrade. Files are capped at 10 MB and 2,000 unique package/version pairs; OSV requests are batched in groups of 100.

## Sources

- [OSV querybatch API](https://google.github.io/osv.dev/post-v1-querybatch/)
- [OSV advisory API](https://google.github.io/osv.dev/get-v1-vulns/)
- [deps.dev API](https://docs.deps.dev/api/v3alpha/)
- [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)

