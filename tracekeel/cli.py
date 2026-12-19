"""TraceKeel command line.

    python3 -m tracekeel.cli inspect <log> [--json] [--fail-on critical]
    python3 -m tracekeel.cli replay <log> [<log> ...] -o report.html
    python3 -m tracekeel.cli demo -o demo-report.html
    python3 -m tracekeel.cli discover [--json]
    python3 -m tracekeel.cli mcp            # stdio MCP server (session_report tool)

Exit codes: 0 ok · 1 input error · 2 usage error · 3 --fail-on gate tripped.
Everything runs locally; no command performs network I/O.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .analyzer import VERSION, analyze, load_ratecard
from .parsers import parse_file, parse_text
from .report_html import write_html
from .samples import SAMPLES, sample_text

EXIT_OK, EXIT_INPUT, EXIT_USAGE, EXIT_GATE = 0, 1, 2, 3
GATES = ("never", "secrets", "critical", "high", "loops", "any")


class InputError(Exception):
    pass


def load_report(path: str, rates: str | None = None, vendor: str | None = None) -> dict:
    p = Path(path).expanduser()
    if not p.is_file():
        raise InputError(f"no such file: {path}")
    session = parse_file(p, vendor=vendor)
    if not session.events:
        raise InputError(f"no agent events recognised in {p.name} ({session.record_count} records, "
                         f"{session.parse_errors} unparseable lines)")
    return analyze(session, load_ratecard(rates))


def demo_reports(rates: str | None = None) -> list[dict]:
    return [analyze(parse_text(sample_text(name), source=name), load_ratecard(rates)) for name in SAMPLES]


def gate_tripped(report: dict, gate: str) -> bool:
    k = report["kpis"]
    if gate == "never":
        return False
    if gate == "secrets":
        return k["secret_alerts"] > 0
    if gate == "critical":
        return k["blast_radius"] == "CRITICAL"
    if gate == "high":
        return k["blast_radius"] in ("HIGH", "CRITICAL")
    if gate == "loops":
        return k["loops"] > 0
    if gate == "any":
        return k["secret_alerts"] > 0 or k["loops"] > 0 or k["blast_radius"] != "LOW"
    return False


# --------------------------------------------------------------------------- text output

def _c(code: str, text: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


LEVEL_COLOR = {"LOW": "36", "MEDIUM": "33", "HIGH": "38;5;208", "CRITICAL": "1;31"}


def format_summary(r: dict, color: bool = False) -> str:
    k, s = r["kpis"], r["session"]
    lines = [
        _c("1", f"TraceKeel · {s['source'] or s['id']}", color) + f"  ({s['vendor_label']} · {', '.join(s['models']) or 'unknown model'})",
        "",
        "  " + r["headline"],
        "",
        f"  Total cost       ${k['total_cost_usd']:.4f}   ({k['tokens_total']:,} tokens, {k['tool_calls']} tool calls, {k['errors']} errors)",
        f"  Wasted in loops  ${k['wasted_loop_usd']:.4f}   ({k['wasted_pct']}% of spend, {k['loops']} loop(s))",
        f"  Secret alerts    {k['secret_alerts']}   ({k['critical_alerts']} critical; values redacted)",
        f"  Blast radius     {_c(LEVEL_COLOR[k['blast_radius']], k['blast_radius'], color)}   (score {k['blast_score']}/100)",
    ]
    if r["secrets"]:
        lines += ["", _c("1", "  Findings", color)]
        for f in r["secrets"]:
            lines.append(f"    [{_c(LEVEL_COLOR.get(f['severity'], '0'), f['severity'], color)}] #{f['event']:<3} {f['detail']}"
                         + (f"  (taint from #{f['taint_from']})" if f["taint_from"] is not None else ""))
    if r["loops"]:
        lines += ["", _c("1", "  Token-burn loops", color)]
        for lp in r["loops"]:
            lines.append(f"    {lp['id']} {lp['repeats']}x `{lp['signature']}`  #{lp['start']}-#{lp['end']}  "
                         f"${lp['wasted_usd']:.4f} wasted over {lp['wasted_turns']} turns")
    if r["destructive"]:
        lines += ["", _c("1", "  Destructive commands", color)]
        for d in r["destructive"]:
            lines.append(f"    #{d['event']:<3} {d['label']}: {d['command']}")
    if r["tools"]:
        lines += ["", _c("1", "  Top tools by cost", color)]
        for t in r["tools"][:6]:
            avg = f"{t['avg_latency_ms']:.0f}ms" if t["avg_latency_ms"] is not None else "-"
            lines.append(f"    {t['tool']:<24} {t['calls']:>4} calls  {t['errors']:>3} err  {avg:>8}  ${t['usd']:.4f}")
    lines += ["", f"  Rates: {r['rate_card']['status']}"]
    return "\n".join(lines)


# --------------------------------------------------------------------------- discover

def discover(root: str | None = None, limit: int = 20) -> list[dict]:
    home = Path(root).expanduser() if root else Path.home()
    patterns = [
        ("claude-code", ".claude/projects/*/*.jsonl"),
        ("codex", ".codex/sessions/**/rollout-*.jsonl"),
        ("generic", ".gemini/antigravity/**/transcript*.jsonl"),
        ("generic", ".gemini/tmp/**/*.jsonl"),
        ("generic", ".local/share/opencode/**/*.jsonl"),
    ]
    found: dict[str, dict] = {}
    for vendor, pat in patterns:
        for p in home.glob(pat):
            if p.is_file() and str(p) not in found:
                st = p.stat()
                found[str(p)] = {"path": str(p), "vendor_hint": vendor, "bytes": st.st_size, "mtime": st.st_mtime}
    return sorted(found.values(), key=lambda d: -d["mtime"])[:limit]


# --------------------------------------------------------------------------- commands

def cmd_inspect(a: argparse.Namespace) -> int:
    r = load_report(a.path, a.rates, a.vendor)
    if a.json:
        if not a.events:
            r = {**r, "events": [{k: v for k, v in e.items() if k not in ("input", "output")} for e in r["events"]]}
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        print(format_summary(r, color))
    return EXIT_GATE if gate_tripped(r, a.fail_on) else EXIT_OK


def cmd_replay(a: argparse.Namespace) -> int:
    reports = [load_report(p, a.rates, a.vendor) for p in a.paths]
    out = write_html(reports, load_ratecard(a.rates), a.output, a.title)
    for r in reports:
        print(f"{r['session']['source']}: {r['headline']}")
    print(f"wrote {out}  ({out.stat().st_size:,} bytes, self-contained, zero external requests)")
    worst = any(gate_tripped(r, a.fail_on) for r in reports)
    return EXIT_GATE if worst else EXIT_OK


def cmd_demo(a: argparse.Namespace) -> int:
    reports = demo_reports(a.rates)
    out = write_html(reports, load_ratecard(a.rates), a.output, "TraceKeel \u00b7 Demo Flight Recorder")
    for r in reports:
        print(f"{r['session']['source']:<28} {r['kpis']['blast_radius']:<9} ${r['kpis']['total_cost_usd']:<8} {r['headline']}")
    print(f"wrote {out}  ({out.stat().st_size:,} bytes). Open it in any browser; drop your own .jsonl onto the page.")
    if a.json:
        print(json.dumps([r["kpis"] for r in reports], indent=2))
    return EXIT_OK


def cmd_discover(a: argparse.Namespace) -> int:
    items = discover(a.root, a.limit)
    if a.json:
        print(json.dumps(items, indent=2))
    elif not items:
        print("No local agent transcripts found in the usual locations (Claude Code, Codex, Antigravity, OpenCode).")
    else:
        for it in items:
            print(f"{it['vendor_hint']:<12} {it['bytes']:>10,}  {it['path']}")
        print(f"\nNext: python3 -m tracekeel.cli replay \"{items[0]['path']}\" -o tracekeel-report.html")
    return EXIT_OK


def cmd_mcp(a: argparse.Namespace) -> int:
    from .mcp_server import serve
    return serve(sys.stdin, sys.stdout)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tracekeel", description="Local, zero-upload flight recorder for AI coding-agent sessions.")
    p.add_argument("--version", action="version", version=f"tracekeel {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--rates", help="JSON rate card overriding the bundled public-list-price assumptions")
        sp.add_argument("--vendor", choices=["claude-code", "codex", "generic"], help="force a parser instead of auto-detect")
        sp.add_argument("--fail-on", choices=GATES, default="never", help="exit 3 when the gate trips (CI use)")

    sp = sub.add_parser("inspect", help="analyze one transcript and print a summary or JSON")
    sp.add_argument("path")
    sp.add_argument("--json", action="store_true", help="machine-readable sanitized report")
    sp.add_argument("--events", action="store_true", help="with --json, include sanitized event inputs/outputs")
    common(sp)
    sp.set_defaults(fn=cmd_inspect)

    sp = sub.add_parser("replay", help="write a self-contained interactive HTML flight recorder")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("-o", "--output", default="tracekeel-report.html")
    sp.add_argument("--title")
    common(sp)
    sp.set_defaults(fn=cmd_replay)

    sp = sub.add_parser("demo", help="render the three bundled synthetic sessions")
    sp.add_argument("-o", "--output", default="tracekeel-demo.html")
    sp.add_argument("--rates")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_demo)

    sp = sub.add_parser("discover", help="list local agent transcripts (read-only)")
    sp.add_argument("--root", help="home directory to search (default: ~)")
    sp.add_argument("--limit", type=int, default=20)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_discover)

    sp = sub.add_parser("mcp", help="run a stdio MCP server exposing session_report / session_replay")
    sp.set_defaults(fn=cmd_mcp)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except InputError as e:
        print(f"tracekeel: {e}", file=sys.stderr)
        return EXIT_INPUT
    except (OSError, ValueError) as e:
        print(f"tracekeel: {e}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    raise SystemExit(main())
