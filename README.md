# TraceKeel: a flight recorder for AI coding agents

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-TraceKeel%20Session%20Gate-red?logo=github)](https://github.com/marketplace/actions/tracekeel-session-gate)
[![PyPI](https://img.shields.io/pypi/v/tracekeel?logo=pypi)](https://pypi.org/project/tracekeel/)
[![TraceKeel MCP Server](https://glama.ai/mcp/servers/redpeak-software/tracekeel-action/badges/score.svg)](https://glama.ai/mcp/servers/redpeak-software/tracekeel-action)

> Drop in a coding-agent session log and see in seconds what the agent **read, ran, leaked, looped on, and cost**.
> Works across Claude Code, Codex, OpenCode, and Antigravity. **Nothing is uploaded.**

```text
$ python3 -m tracekeel.cli demo -o demo-report.html
claude_runaway_loop.jsonl    MEDIUM    $2.9134  This agent retried the same failing test 11 times ($2.21 wasted) and edited 1 file.
codex_secret_touch.jsonl     CRITICAL  $0.0873  This agent touched .env file 1 time, touched SSH keys 1 time, sent 1 secret-shaped
                                                string into an outbound command, ran 1 destructive command, and edited 3 files.
clean_pr_session.jsonl       LOW       $0.1849  Clean run: 11 tool calls, 3 files edited, 0 secret touches, 0 loops.
```

![TraceKeel replay of a runaway pytest loop](docs/shot-claude.png)
![TraceKeel replay of a secret-touch session](docs/shot-codex.png)

## Quick start (3 seconds, zero dependencies)

Install the CLI and local stdio MCP server from PyPI, or run directly with `uvx`:

```bash
pip install tracekeel
tracekeel demo -o demo-report.html

# or without installing globally:
uvx tracekeel --help
uvx --from tracekeel tracekeel-mcp
```

Or run directly from a local checkout:

```bash
cd tracekeel-action
python3 -m tracekeel.cli demo -o demo-report.html               # open it in any browser
python3 -m tracekeel.cli discover                                # find your own local transcripts
python3 -m tracekeel.cli replay ~/.claude/projects/<p>/<s>.jsonl -o report.html
python3 -m tracekeel.cli inspect <log.jsonl> --json              # sanitized machine-readable report
python3 -m tracekeel.cli inspect <log.jsonl> --fail-on critical  # CI gate, exit 3 when tripped
```

Requires Python 3.10+. Stdlib only. `pip install .` also installs the `tracekeel` command from source.

## MCP Server (`stdio`)

TraceKeel includes a zero-dependency local **Model Context Protocol (MCP)** server in [`tracekeel/mcp_server.py`](tracekeel/mcp_server.py) using standard **`stdio`** JSON-RPC transport (no network access, no external packages, read-only transcript inspection).

Browse the exposed tools and check the quality score on the [Glama MCP server listing](https://glama.ai/mcp/servers/redpeak-software/tracekeel-action), or test it online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

### Start the MCP Server

```bash
python3 -m tracekeel.cli mcp
# or after `pip install .`:
tracekeel mcp
```

### Exposed MCP Tools

| Tool | Description | Arguments |
|---|---|---|
| `session_report` | Return a redacted forensic JSON report (secret touches, taint paths, loop waste, destructive commands, and cost breakdown) for a local coding-agent transcript. | `path` (`string`, required) |
| `session_replay` | Generate a self-contained offline interactive HTML flight recorder for a transcript and return the output path. | `path` (`string`, required), `out` (`string`, optional) |
| `discover_sessions` | Discover recent local coding-agent transcripts (Claude Code, Codex, OpenCode, Antigravity) read-only. | `limit` (`integer`, optional, default `20`) |

### Client Configuration (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "tracekeel": {
      "command": "python3",
      "args": ["-m", "tracekeel.cli", "mcp"]
    }
  }
}
```

### Docker (`stdio` MCP)

```bash
docker build -t tracekeel-mcp .
docker run -i --rm --network none tracekeel-mcp
```

## What you get

| Layer | What it does |
|---|---|
| **Parsers** (`tracekeel/parsers.py`) | Claude Code JSONL (de-duplicates usage that is repeated on every content-block line), Codex rollout JSONL (wrapped and legacy flat formats, `bash -lc` unwrapping, `apply_patch`, `token_count` attribution with cached-input subtraction), and a forgiving generic adapter for Antigravity, OpenCode `state` parts, Gemini `parts`, and home-grown harnesses. JSON arrays and wrapped `{"messages": [...]}` files work too. |
| **Secret & sensitive-path detector** | Touches of `.env` (but not `.env.example`), `~/.ssh`, `.aws/credentials`, `.npmrc`/`.netrc`, kube/docker configs, key files, and shell history. Value rules: AWS, Stripe, OpenAI, Anthropic, GitHub, Slack, Google, JWT, private-key blocks, URL passwords, canary tokens, and secret-looking assignments (with placeholder suppression). **Taint tracking**: a secret read into context at event *k* and later sent into `curl`/`git push`/etc. is flagged `CRITICAL` with `taint_from: k`. |
| **Redaction contract** | Every string in the report goes through the redactor first: `[REDACTED:<rule>]`. Home directories become `~`. Findings carry only an 8-hex FNV-1a fingerprint so repeated use of one secret can be matched without storing it. |
| **Token-burn loop detector** | Finds 3+ similar failing calls (same tool, token-Jaccard ≥ 0.8) with at most 4 other tool calls between them and no success in between. That catches both pure retries and the classic *test → edit → test* spiral. It reports wasted turns, wasted tokens, and wasted `$`, counting every event after the first failure. |
| **Cost & tool attribution** | Input, output, and cache-read/write tokens. Per-tool calls, errors, latency, tokens, and `$`. Per-model cost with an explicit "unknown model, default rate assumed" flag. |
| **Blast radius** | A 0-100 score from files modified, writes outside the workspace, sensitive touches, exposed secrets, exfil-shaped commands, destructive commands (`rm -rf`, force push, `reset --hard`, `DROP TABLE`, `curl \| sh`, `sudo`...), and loops → `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`. |
| **HTML flight recorder** (`tracekeel/report_html.py`) | One self-contained file on a pure-black background: KPI strip, a headline sentence, a lane-per-category **timeline flamegraph** (block height = cost, red glow = secret, striped band = loop), a cumulative-spend burn curve with loop waste in orange, a scrubber with replay (space, ←/→, 1-5 filters), filters (All / Secret Alerts / Loops / Errors / File Edits), an event inspector with sanitized input and output, tool, findings, and file panels, and **drag-and-drop**: drop any `.jsonl` onto the page and the bundled JS engine (a line-for-line port, parity-tested against Python) analyzes it inside the tab. |
| **Agent-native** | [`SKILL.md`](SKILL.md) plus a stdlib stdio MCP server (`python3 -m tracekeel.cli mcp`) exposing `session_report`, `session_replay`, and `discover_sessions`. |

## Privacy and security guarantees

- **No network code.** The Python package imports no HTTP or socket libraries; a test enforces this.
- **The HTML cannot phone home.** It sets `Content-Security-Policy: default-src 'none'; connect-src 'none'; ...`, loads no external scripts, styles, fonts, or images, and renders all log text through `textContent` (a hostile-log test checks this).
- **Raw secrets never reach a report.** The tests assert that none of the fixture canary values appear in the JSON, the HTML, or MCP output.
- Rules live in one file, [`tracekeel/data/rules.json`](tracekeel/data/rules.json), which both engines use.

## Cost assumptions

[`tracekeel/data/ratecard.json`](tracekeel/data/ratecard.json) holds public list prices in USD per 1M tokens, recorded at snapshot time and **UNVERIFIED**. Every report prints that status. These are estimates, not a bill. Override with `--rates my-rates.json`, using the same schema.

## Fixtures

`fixtures/*.jsonl` are synthetic and deterministic, generated by `tracekeel/samples.py` (`python3 fixtures/make_fixtures.py`). Every secret is a fake canary such as `CANARY_SECRET_TOKEN_DO_NOT_USE`, and every host uses the reserved `.invalid` TLD.

| Fixture | Format | Story |
|---|---|---|
| `claude_runaway_loop.jsonl` | Claude Code | DST bug: 11 identical pytest failures across offset hacks before the real fix (76% of spend wasted) |
| `codex_secret_touch.jsonl` | Codex rollout | `cat .env`, reads an SSH key, hardcodes the Stripe key, `curl -u <key>` to an external host, `git push -f` |
| `clean_pr_session.jsonl` | Generic / Antigravity | Pagination feature: one honest test failure, fixed, all green, `.env.example` read without a false alarm |

## Tests

```bash
python3 -m pytest -q     # parsers, redaction, detectors, waste math, HTML safety, CLI exit codes, MCP, Python/JS parity
```

Exit codes: `0` ok · `1` input error · `2` usage error · `3` `--fail-on` gate tripped.

## GitHub Action

Available on [GitHub Marketplace](https://github.com/marketplace/actions/tracekeel-session-gate). [`action.yml`](action.yml) + [`tracekeel/ci_gate.py`](tracekeel/ci_gate.py) is a composite GitHub Action using stdlib Python only, with zero outbound calls. It audits committed or attached coding-agent transcripts and fails (exit `3`) on a `CRITICAL` secret exposure, loop waste above `max-loop-waste-pct`, or cost above `max-session-usd` / `max-total-usd`. It writes a redacted Markdown summary (file + job summary + `verdict`/`breaches` outputs + error annotations). PR comments are opt-in (`post-comment: true`).

```yaml
# .github/workflows/agent-session-audit.yml
on: pull_request
permissions: { contents: read }
jobs:
  tracekeel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: redpeak-software/tracekeel-action@v1
        with:
          paths: .tracekeel/**/*.jsonl
          max-loop-waste-pct: 50
          max-session-usd: 10
```

Run the gate locally: `python3 -m tracekeel.ci_gate fixtures --max-loop-waste-pct 50` (exit `3`, summary in `tracekeel-summary.md`).

## Hosted API / Paid MCP Tool (Pay-Per-Audit)

Need on-demand MCP and `SKILL.md` security audits over HTTP or from an MCP client?

- **[MCP Security Auditor on Apify Store](https://apify.com/redpeaksoftware/redpeak-mcp-security-auditor)** — `$0.10/audit` pay-per-audit hosted REST API and MCP tool.

## Related Tools & Skills

- **Free Browser MCP & `SKILL.md` Security Scanner (Zero Upload):** [redpeaksoftware.com/mcp-audit](https://redpeaksoftware.com/mcp-audit) — check `mcp.json` and `SKILL.md` files locally (`LeaderboardCoup` `SKL-001`–`SKL-004`, `connect-src 'none'`)
- **Red Peak Open-Source Actions & Static Go Scanners:**
  - [canarycell-action (`v1.1.0`)](https://github.com/redpeak-software/canarycell-action) — Pre-install security gate & `canarycell scan-skills` (`LeaderboardCoup` guard) for `SKILL.md` files and MCP servers
  - [weightlock-go (`v1.0.0`, `604 MB/s`)](https://github.com/redpeak-software/weightlock-go) · [weightlock-action](https://github.com/redpeak-software/weightlock-action) — Pure-Go `.safetensors`/`.gguf`/pickle RCE scanner & offline SHA-256 model integrity lockfile
  - [QueryTroll SQL Cost Gate](https://github.com/marketplace/actions/querytroll-sql-cost-gate) ([source](https://github.com/redpeak-software/querytroll-action)) · **[QueryTroll Founding Team (`$199/mo` via Paddle — LIVE)](https://querytroll.com/pricing)** — Zero-credential Snowflake & BigQuery SQL/dbt PR cost gate
- **MCP Security Benchmarks:** [redpeak-software/mcp-security-benchmarks](https://github.com/redpeak-software/mcp-security-benchmarks)
- **Agent Skills CLI:** `npx skills add redpeak-software/skills`
- **Companion IDE Extensions (VS Code / Cursor / Windsurf):** [CanaryCell on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=redpeak-software.canarycell-mcp-security-linter) · [Open VSX (`v1.1.0`)](https://open-vsx.org/extension/redpeak-software/canarycell-mcp-security-linter)
- **Python CLI & MCP Server (PyPI):** `pip install tracekeel` ([pypi.org/project/tracekeel](https://pypi.org/project/tracekeel/)) · `pip install -U canarycell` ([pypi.org/project/canarycell](https://pypi.org/project/canarycell/))
- **Paid Offline Developer & Ops Tools (itch.io):** [redpeaksoftware.itch.io](https://redpeaksoftware.itch.io/) (`$15–$39` instant download)
- **Publisher:** [Red Peak Software](https://redpeaksoftware.com/)

## License & Independence

MIT licensed (see [`LICENSE`](LICENSE)). Zero telemetry, zero network calls.

**Independent Publisher & Non-Affiliation:** TraceKeel is independent software published by Red Peak Software LLC (Wyoming, USA) and is not affiliated with, endorsed by, or sponsored by Anthropic PBC, OpenAI, Cursor, Google, GitHub, Inc., or Apify Technologies s.r.o.

**AS-IS Notice:** Transcript analyses, cost estimates, and redactions are deterministic local outputs provided **AS IS** without warranty of any kind. Support: `support@redpeaksoftware.com`.

The stored Codex transcript uses named placeholders for four synthetic credential probes. The demo generates the full set in memory. Tests expand the placeholders in a temporary file and verify byte-for-byte agreement with the demo before comparing Python and browser reports.
