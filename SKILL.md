---
name: tracekeel
description: Forensic flight recorder for AI coding-agent sessions. Use at the end of a task (or when asked "what did the agent do / cost / touch?") to analyze a local Claude Code, Codex, OpenCode, or Antigravity transcript for cost, wasted retry loops, secret and sensitive-path touches (always redacted), destructive commands, and blast radius. 100% local, zero network.
license: MIT
---

# TraceKeel skill

TraceKeel reads a coding-agent transcript (JSONL/JSON) from disk and produces a deterministic,
redacted forensic report. It never uploads anything and never prints raw secret values.

## When to use

- At the end of a coding task, to self-report cost, loops, and anything sensitive you touched.
- When a user asks why a session was expensive, slow, or risky.
- As a CI or pre-merge gate (`--fail-on critical|high|secrets|loops|any`).

## Commands (Python 3.10+, stdlib only)

Run from the TraceKeel folder, or anywhere after `pip install .`, where `tracekeel` replaces `python3 -m tracekeel.cli`.

```bash
# 1. Find recent local transcripts (read-only)
python3 -m tracekeel.cli discover

# 2. Summarize one session (human) or emit the sanitized JSON report
python3 -m tracekeel.cli inspect <transcript.jsonl>
python3 -m tracekeel.cli inspect <transcript.jsonl> --json

# 3. Write the interactive, self-contained HTML flight recorder
python3 -m tracekeel.cli replay <transcript.jsonl> -o tracekeel-report.html

# 4. Gate in CI: exit code 3 when the gate trips
python3 -m tracekeel.cli inspect <transcript.jsonl> --fail-on critical
```

## Where transcripts live (formats are UNVERIFIED per vendor version)

| Agent | Typical location |
|---|---|
| Claude Code | `~/.claude/projects/<project>/<session>.jsonl` |
| Codex CLI | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` |
| Antigravity | `<app-data>/brain/<conversation>/.system_generated/logs/transcript.jsonl` |
| OpenCode / others | Export to JSONL with `tool`, `args`, `output`, and `usage` fields (the generic adapter accepts many aliases) |

## How to report back to the user

1. Quote the one-line `headline` from the report.
2. List the four KPIs: total cost, wasted loop cost, secret alerts, blast radius.
3. For every CRITICAL or HIGH finding, give the event number and the `detail` text. Never try to recover a redacted value.
4. Say clearly that costs come from labelled public list-price assumptions (`rate_card.status`), not from a bill.

## MCP

`python3 -m tracekeel.cli mcp` starts a stdio MCP server with tools `session_report`, `session_replay`, and `discover_sessions`.

```json
{"mcpServers": {"tracekeel": {"command": "python3", "args": ["-m", "tracekeel.cli", "mcp"], "cwd": "/path/to/moonshot-tracekeel"}}}
```

## Exit codes

`0` ok · `1` input error (missing file, no events) · `2` usage error · `3` `--fail-on` gate tripped.
