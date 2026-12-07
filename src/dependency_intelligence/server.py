"""Dependency Intelligence MCP server over newline-delimited JSON-RPC stdio."""

from __future__ import annotations

import json
import sys
from typing import Any

from .service import advisory_details, check_package, scan_lockfile

VERSION = "0.1.0"
PROTOCOL_VERSION = "2025-11-25"
TOOLS = [
    {
        "name": "scan_npm_lockfile",
        "title": "Scan npm lockfile",
        "description": "Check installed npm packages in a local package-lock.json against OSV. Returns affected package locations and advisory links. Reads the named file only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to package-lock.json."},
                "includeDev": {"type": "boolean", "default": True},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "check_npm_package",
        "title": "Check npm package",
        "description": "Check one exact npm package version against OSV and retrieve package metadata from deps.dev.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "version": {"type": "string", "description": "Exact installed version, not a range."},
            },
            "required": ["name", "version"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_osv_advisory",
        "title": "Get OSV advisory",
        "description": "Get the full source record for an OSV advisory ID returned by a scan.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
]


def tool_result(data: dict, is_error: bool = False) -> dict:
    result = {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}], "isError": is_error}
    if not is_error:
        result["structuredContent"] = data
    return result


def validate_arguments(name: str, arguments: Any) -> dict:
    schema = next((tool["inputSchema"] for tool in TOOLS if tool["name"] == name), None)
    if schema is None:
        raise ValueError(f"Unknown tool: {name}")
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be an object.")
    allowed = schema["properties"]
    if set(arguments) - set(allowed):
        raise ValueError("Unexpected tool argument.")
    for key in schema["required"]:
        if key not in arguments:
            raise ValueError(f"Missing required argument: {key}")
    for key, value in arguments.items():
        expected = allowed[key]["type"]
        if expected == "string" and (not isinstance(value, str) or not value):
            raise ValueError(f"{key} must be a nonempty string.")
        if expected == "boolean" and not isinstance(value, bool):
            raise ValueError(f"{key} must be a boolean.")
    return arguments


def call_tool(name: str, arguments: Any) -> dict:
    try:
        args = validate_arguments(name, arguments)
        if name == "scan_npm_lockfile":
            data = scan_lockfile(args["path"], args.get("includeDev", True))
        elif name == "check_npm_package":
            data = check_package(args["name"], args["version"])
        else:
            data = advisory_details(args["id"])
        return tool_result(data)
    except (ValueError, OSError, json.JSONDecodeError) as error:
        return tool_result({"error": str(error)}, is_error=True)
    except Exception as error:
        return tool_result({"error": f"Tool failed: {error}"}, is_error=True)


def handle_message(message: dict) -> dict | None:
    request_id = message.get("id")
    if request_id is None:
        return None
    method = message.get("method")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid params"}}
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "dependency-intelligence", "version": VERSION},
            "instructions": "Use scan_npm_lockfile for installed npm packages. Open advisory IDs to inspect evidence. An advisory match does not prove exploitability.",
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = call_tool(params.get("name", ""), params.get("arguments", {}))
    else:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main() -> None:
    for line in sys.stdin:
        try:
            message = json.loads(line)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                continue
            response = handle_message(message)
            if response is not None:
                sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
                sys.stdout.flush()
        except Exception as error:
            print(f"MCP server error: {error}", file=sys.stderr)


if __name__ == "__main__":
    main()

