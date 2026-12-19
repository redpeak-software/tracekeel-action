"""Minimal stdio MCP server (JSON-RPC 2.0, newline-delimited) using only the stdlib.

Tools
-----
* ``session_report``  analyze a local transcript, return the summary or sanitized JSON
* ``session_replay``  write the self-contained HTML flight recorder for a transcript
* ``discover_sessions`` list local agent transcripts (read-only)

Agents can call ``session_report`` at the end of a task to self-report what they
read, ran, leaked, looped on, and cost. No network I/O.
"""
from __future__ import annotations

import json
from typing import IO, Any

from .analyzer import VERSION, load_ratecard

PROTOCOL = "2025-06-18"

TOOLS = [
    {"name": "session_report",
     "description": "Forensic report for a local coding-agent transcript (Claude Code, Codex, OpenCode, Antigravity): "
                    "cost, wasted loop cost, secret/sensitive-path touches (redacted), blast radius.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "Path to a .jsonl/.json transcript"},
         "format": {"type": "string", "enum": ["summary", "json"], "default": "summary"}},
         "required": ["path"]}},
    {"name": "session_replay",
     "description": "Write a self-contained interactive HTML flight recorder for a transcript and return its path.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"}, "out": {"type": "string", "default": "tracekeel-report.html"}},
         "required": ["path"]}},
    {"name": "discover_sessions",
     "description": "List recent local agent transcripts in the standard vendor locations (read-only).",
     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 10}}}},
]


def _call(name: str, args: dict) -> str:
    from .cli import discover, format_summary, load_report
    from .report_html import write_html
    if name == "session_report":
        r = load_report(str(args["path"]))
        if args.get("format") == "json":
            slim = {k: v for k, v in r.items() if k != "events"}
            return json.dumps(slim, indent=2, ensure_ascii=False)
        return format_summary(r, color=False)
    if name == "session_replay":
        r = load_report(str(args["path"]))
        out = write_html([r], load_ratecard(), str(args.get("out") or "tracekeel-report.html"))
        return f"wrote {out}\n{r['headline']}"
    if name == "discover_sessions":
        return json.dumps(discover(limit=int(args.get("limit") or 10)), indent=2)
    raise KeyError(name)


def handle(msg: dict) -> dict | None:
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:  # notification
        return None
    try:
        if method == "initialize":
            result: Any = {"protocolVersion": PROTOCOL, "capabilities": {"tools": {"listChanged": False}},
                           "serverInfo": {"name": "tracekeel", "version": VERSION}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name")
            if name not in {t["name"] for t in TOOLS}:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
            try:
                text = _call(name, params.get("arguments") or {})
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            except Exception as e:  # tool errors are reported in-band per MCP
                result = {"content": [{"type": "text", "text": f"tracekeel error: {e}"}], "isError": True}
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    except Exception as e:  # pragma: no cover - defensive
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(e)}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(stdin: IO[str], stdout: IO[str]) -> int:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            resp: dict | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            resp = handle(msg) if isinstance(msg, dict) else None
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
