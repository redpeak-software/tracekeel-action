"""TraceKeel CI gate: audit committed or attached coding-agent transcripts in CI.

    python3 -m tracekeel.ci_gate [PATH|GLOB ...] \\
        --secret-policy critical --max-loop-waste-pct 50 --max-session-usd 10 \\
        --summary-file tracekeel-summary.md

For every transcript it finds, the gate runs the same local analyzer as the CLI
and checks three policies:

* secrets      ``critical`` (default) fails on any CRITICAL finding, such as a secret
               read into context and then sent into an outbound command. ``any``
               fails on every secret alert. ``off`` only reports.
* loop waste   ``--max-loop-waste-pct``: share of session spend burned in
               token-burn loops (retry spirals).
* budget       ``--max-session-usd`` per session and ``--max-total-usd`` across
               all sessions (estimates from the bundled public list prices).

It writes a clean Markdown summary (for a PR comment or the job summary) that
contains only sanitized data: secret values are redacted before rendering and
never appear in the output. The summary carries no promotional content.

Exit codes: 0 pass · 1 input error · 2 usage error · 3 policy breach.
The gate performs no network I/O. Posting the summary as a PR comment is left
to the workflow (see ``action.yml``).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from pathlib import Path

from .analyzer import VERSION, Redactor, analyze, load_ratecard, load_rules, scrub_home
from .parsers import parse_file

EXIT_OK, EXIT_INPUT, EXIT_USAGE, EXIT_BREACH = 0, 1, 2, 3
SECRET_POLICIES = ("critical", "any", "off")
BLAST_POLICIES = ("off", "high", "critical")
TRANSCRIPT_SUFFIXES = (".jsonl", ".ndjson", ".json")
MARKER = "<!-- tracekeel-ci-gate -->"
MAX_SUMMARY_CHARS = 60_000  # GitHub caps comments at 65,536 characters
MAX_FINDINGS_PER_SESSION = 25


class GateInputError(Exception):
    pass


# --------------------------------------------------------------------------- discovery

def _has_glob(s: str) -> bool:
    return any(ch in s for ch in "*?[")


def discover(patterns: list[str], max_files: int = 200) -> tuple[list[Path], list[str]]:
    """Expand files, directories and globs. Returns (files, missing explicit paths)."""
    found: dict[str, Path] = {}
    missing: list[str] = []
    for raw in patterns:
        for pat in (p for p in raw.replace(",", "\n").split("\n")):
            pat = pat.strip()
            if not pat:
                continue
            pat = os.path.expanduser(pat)
            if _has_glob(pat):
                hits = [Path(h) for h in glob.glob(pat, recursive=True)]
                for h in hits:
                    if h.is_file() and h.suffix.lower() in TRANSCRIPT_SUFFIXES:
                        found.setdefault(str(h.resolve()), h)
            else:
                p = Path(pat)
                if p.is_dir():
                    for h in p.rglob("*"):
                        if h.is_file() and h.suffix.lower() in TRANSCRIPT_SUFFIXES and ".git" not in h.parts:
                            found.setdefault(str(h.resolve()), h)
                elif p.is_file():
                    found.setdefault(str(p.resolve()), p)
                else:
                    missing.append(pat)
    files = sorted(found.values(), key=lambda q: str(q))
    if len(files) > max_files:
        raise GateInputError(f"{len(files)} transcripts matched; raise --max-files (currently {max_files}) or narrow the paths")
    return files, missing


def display_name(p: Path) -> str:
    """Repo-relative path when inside the working directory, else just the file name.

    Absolute runner paths (which can carry user names) never reach the summary."""
    try:
        rel = os.path.relpath(p.resolve(), Path.cwd().resolve())
        if not rel.startswith(".."):
            return rel.replace(os.sep, "/")
    except ValueError:  # pragma: no cover - different drive on Windows
        pass
    return scrub_home(p.name)


# --------------------------------------------------------------------------- policy

def evaluate(report: dict, args: argparse.Namespace) -> list[str]:
    k = report["kpis"]
    out: list[str] = []
    if args.secret_policy == "critical" and k["critical_alerts"] > 0:
        out.append(f"CRITICAL secret exposure: {k['critical_alerts']} critical finding(s)")
    elif args.secret_policy == "any" and k["secret_alerts"] > 0:
        out.append(f"secret touches: {k['secret_alerts']} alert(s), {k['critical_alerts']} critical")
    if args.max_loop_waste_pct is not None and k["wasted_pct"] > args.max_loop_waste_pct:
        out.append(f"loop waste {k['wasted_pct']:g}% exceeds limit {args.max_loop_waste_pct:g}% "
                   f"(${k['wasted_loop_usd']:.4f} burned in {k['loops']} loop(s))")
    if args.max_session_usd is not None and k["total_cost_usd"] > args.max_session_usd:
        out.append(f"estimated cost ${k['total_cost_usd']:.4f} exceeds session budget ${args.max_session_usd:.2f}")
    if args.fail_on_blast == "critical" and k["blast_radius"] == "CRITICAL":
        out.append("blast radius CRITICAL")
    elif args.fail_on_blast == "high" and k["blast_radius"] in ("HIGH", "CRITICAL"):
        out.append(f"blast radius {k['blast_radius']}")
    return out


def run_gate(args: argparse.Namespace) -> dict:
    files, missing = discover(args.paths or [".tracekeel"], args.max_files)
    explicit_missing = [m for m in missing if m not in (".tracekeel",)]
    if explicit_missing and args.strict:
        raise GateInputError("no such file or directory: " + ", ".join(scrub_home(m) for m in explicit_missing))
    ratecard = load_ratecard(args.rates)
    red = Redactor(load_rules())
    sessions, skipped = [], []
    for f in files:
        name = red.redact(display_name(f))[0]
        try:
            session = parse_file(f)
        except (OSError, UnicodeDecodeError, ValueError) as e:
            skipped.append({"file": name, "reason": f"unreadable ({type(e).__name__})"})
            continue
        if not session.events:
            skipped.append({"file": name, "reason": "no agent events recognised"})
            continue
        report = analyze(session, ratecard)
        breaches = evaluate(report, args)
        sessions.append({"file": name, "report": report, "breaches": breaches})
    total = round(sum(s["report"]["kpis"]["total_cost_usd"] for s in sessions), 4)
    global_breaches = []
    if args.max_total_usd is not None and total > args.max_total_usd:
        global_breaches.append(f"total estimated cost ${total:.4f} exceeds budget ${args.max_total_usd:.2f}")
    if args.strict and not sessions:
        raise GateInputError("no agent session transcripts found (strict mode)")
    breach_count = sum(len(s["breaches"]) for s in sessions) + len(global_breaches)
    return {
        "version": VERSION,
        "verdict": "breach" if breach_count else "pass",
        "breaches": breach_count,
        "global_breaches": global_breaches,
        "sessions": sessions,
        "skipped": skipped,
        "missing": [red.redact(display_name(Path(m)))[0] for m in explicit_missing],
        "total_cost_usd": total,
        "wasted_loop_usd": round(sum(s["report"]["kpis"]["wasted_loop_usd"] for s in sessions), 4),
        "policy": {
            "secret_policy": args.secret_policy,
            "max_loop_waste_pct": args.max_loop_waste_pct,
            "max_session_usd": args.max_session_usd,
            "max_total_usd": args.max_total_usd,
            "fail_on_blast": args.fail_on_blast,
        },
        "ratecard_status": "UNVERIFIED" if "UNVERIFIED" in str(ratecard.get("status", "UNVERIFIED")) else "user-supplied rate card",
    }


# --------------------------------------------------------------------------- markdown

def md(text: object, limit: int = 220) -> str:
    """Escape untrusted text for a single Markdown table cell / list item."""
    s = " ".join(str(text).split())
    if len(s) > limit:
        s = s[: limit - 1] + "\u2026"
    s = (s.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("*", "\\*").replace("_", "\\_")
         .replace("[", "\\[").replace("]", "\\]").replace("<", "&lt;").replace(">", "&gt;")
         .replace("@", "@\u200b").replace("#", "#\u200b"))
    return s


def html_text(text: object, limit: int = 300) -> str:
    """Escape untrusted text for raw HTML context (e.g. inside <summary>)."""
    import html as _html
    s = " ".join(str(text).split())
    if len(s) > limit:
        s = s[: limit - 1] + "\u2026"
    return _html.escape(s, quote=True).replace("@", "@\u200b").replace("#", "#\u200b")


def code(text: object, limit: int = 120) -> str:
    s = " ".join(str(text).split()).replace("`", "'").replace("|", "\u2502")
    if len(s) > limit:
        s = s[: limit - 1] + "\u2026"
    return f"`{s}`"


def _policy_line(p: dict) -> str:
    parts = [f"secrets = {p['secret_policy']}"]
    parts.append(f"max loop waste = {p['max_loop_waste_pct']:g}%" if p["max_loop_waste_pct"] is not None else "max loop waste = off")
    parts.append(f"max session cost = ${p['max_session_usd']:.2f}" if p["max_session_usd"] is not None else "max session cost = off")
    if p["max_total_usd"] is not None:
        parts.append(f"max total cost = ${p['max_total_usd']:.2f}")
    if p["fail_on_blast"] != "off":
        parts.append(f"blast radius gate = {p['fail_on_blast']}")
    return " \u00b7 ".join(parts)


def render_markdown(result: dict) -> str:
    ok = result["verdict"] == "pass"
    sessions = result["sessions"]
    verdict = "\u2705 Pass" if ok else "\u274c Policy breach"
    lines = [MARKER, "## TraceKeel session audit: " + verdict, ""]
    if not sessions:
        lines += ["No agent session transcripts were found, so nothing was audited.", ""]
    else:
        lines += [f"{len(sessions)} session(s) analyzed \u00b7 {result['breaches']} breach(es) \u00b7 "
                  f"estimated cost ${result['total_cost_usd']:.4f} \u00b7 loop waste ${result['wasted_loop_usd']:.4f}", "",
                  "| Session | Agent | Est. cost | Loop waste | Secret alerts | Blast radius | Result |",
                  "|---|---|---:|---:|---:|---|---|"]
        for s in sessions:
            k, sess = s["report"]["kpis"], s["report"]["session"]
            result_cell = "\u274c " + md("; ".join(b.split(":")[0].split(" exceeds")[0] for b in s["breaches"]), 80) if s["breaches"] else "\u2705 pass"
            lines.append(f"| {code(s['file'], 80)} | {md(sess.get('vendor_label', ''), 40)} | ${k['total_cost_usd']:.4f} | "
                         f"{k['wasted_pct']:g}% (${k['wasted_loop_usd']:.4f}) | {k['secret_alerts']} ({k['critical_alerts']} critical) | "
                         f"{k['blast_radius']} | {result_cell} |")
        lines.append("")
    all_breaches = [(s["file"], b) for s in sessions for b in s["breaches"]] + [("all sessions", b) for b in result["global_breaches"]]
    if all_breaches:
        lines += ["### Policy breaches", ""]
        lines += [f"- {code(f, 80)}: {md(b)}" for f, b in all_breaches]
        lines.append("")
    detail_blocks = []
    for s in sessions:
        r = s["report"]
        if not (r["secrets"] or r["loops"] or r["destructive"]):
            continue
        k = r["kpis"]
        block = [f"<details><summary>{html_text(s['file'], 100)}: {html_text(r['headline'], 300)}</summary>", ""]
        if r["secrets"]:
            block += ["| Severity | Event | Finding |", "|---|---:|---|"]
            for f in r["secrets"][:MAX_FINDINGS_PER_SESSION]:
                taint = f" (read into context at event {f['taint_from']})" if f.get("taint_from") is not None and "read into context" not in f["detail"] else ""
                block.append(f"| {f['severity']} | {f['event']} | {md(f['detail'] + taint)} |")
            if len(r["secrets"]) > MAX_FINDINGS_PER_SESSION:
                block.append(f"| | | {len(r['secrets']) - MAX_FINDINGS_PER_SESSION} more finding(s) omitted |")
            block.append("")
        if r["loops"]:
            block += ["**Token-burn loops**", ""]
            for lp in r["loops"]:
                block.append(f"- {lp['id']}: {lp['repeats']}x {code(lp['signature'])} at events {lp['start']} to {lp['end']}, "
                             f"${lp['wasted_usd']:.4f} wasted over {lp['wasted_turns']} turns")
            block.append("")
        if r["destructive"]:
            block += ["**Destructive commands**", ""]
            for d in r["destructive"]:
                block.append(f"- event {d['event']}, {md(d['label'], 60)}: {code(d['command'])}")
            block.append("")
        block += [f"Blast radius score {k['blast_score']}/100.", "", "</details>", ""]
        detail_blocks.append("\n".join(block))
    if detail_blocks:
        lines += ["### Findings", ""] + detail_blocks
    if result["skipped"]:
        lines += ["<details><summary>Skipped files</summary>", ""]
        lines += [f"- {code(x['file'], 80)}: {md(x['reason'])}" for x in result["skipped"]]
        lines += ["", "</details>", ""]
    if result["missing"]:
        lines += ["Paths not found: " + ", ".join(code(m, 80) for m in result["missing"]), ""]
    lines += [f"**Policy:** {md(_policy_line(result['policy']), 400)}", "",
              f"<sub>TraceKeel v{result['version']} ran inside this CI job. Transcript contents never left the runner; "
              "secret values are redacted and only short fingerprints are kept. Costs are estimates based on public list "
              f"prices ({md(result['ratecard_status'], 40)}).</sub>", ""]
    text = "\n".join(lines)
    if len(text) > MAX_SUMMARY_CHARS:
        cut = text[: MAX_SUMMARY_CHARS - 200]
        nl = cut.rfind("\n")
        if nl != -1:
            cut = cut[:nl]
        unclosed = cut.count("<details>") - cut.count("</details>")
        if unclosed > 0:
            cut += "\n\n</details>" * unclosed
        text = cut + "\n\n_Summary truncated to fit the comment size limit. Run TraceKeel locally for the full report._\n"
    return text


# --------------------------------------------------------------------------- GitHub integration

def _wf_escape(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def github_annotations(result: dict) -> list[str]:
    out = []
    for s in result["sessions"]:
        for b in s["breaches"]:
            out.append(f"::error title=TraceKeel policy breach::{_wf_escape(s['file'] + ': ' + b)}")
    for b in result["global_breaches"]:
        out.append(f"::error title=TraceKeel policy breach::{_wf_escape(b)}")
    return out


def write_github_outputs(result: dict, summary_path: str | None) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if not out:
        return
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(f"verdict={result['verdict']}\n")
        fh.write(f"breaches={result['breaches']}\n")
        fh.write(f"sessions={len(result['sessions'])}\n")
        fh.write(f"total-cost-usd={result['total_cost_usd']}\n")
        if summary_path:
            safe_path = str(summary_path).replace("\r", "").replace("\n", "")
            fh.write(f"summary-path={safe_path}\n")


# --------------------------------------------------------------------------- CLI

def _opt_float(v: str) -> float | None:
    v = (v or "").strip().lower()
    if v in ("", "off", "none", "false"):
        return None
    x = float(v)
    if x < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return x


def _bool(v: str) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tracekeel-ci-gate",
                                description="Audit coding-agent transcripts in CI: secrets, loop waste, and budget.")
    p.add_argument("paths", nargs="*", help="files, directories or globs (default: .tracekeel)")
    p.add_argument("--secret-policy", choices=SECRET_POLICIES, default="critical")
    p.add_argument("--max-loop-waste-pct", type=_opt_float, default=None, metavar="PCT")
    p.add_argument("--max-session-usd", type=_opt_float, default=None, metavar="USD")
    p.add_argument("--max-total-usd", type=_opt_float, default=None, metavar="USD")
    p.add_argument("--fail-on-blast", choices=BLAST_POLICIES, default="off")
    p.add_argument("--summary-file", default="tracekeel-summary.md", help="Markdown summary output ('' to skip)")
    p.add_argument("--step-summary", type=_bool, default=True, help="append to $GITHUB_STEP_SUMMARY when set")
    p.add_argument("--rates", help="JSON rate card overriding the bundled list-price assumptions")
    p.add_argument("--max-files", type=int, default=200)
    p.add_argument("--strict", action="store_true", help="exit 1 when nothing is found or an explicit path is missing")
    p.add_argument("--json", action="store_true", help="print the gate result (without event data) as JSON")
    p.add_argument("--version", action="version", version=f"tracekeel-ci-gate {VERSION}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run_gate(args)
    except GateInputError as e:
        print(f"tracekeel-ci-gate: {e}", file=sys.stderr)
        return EXIT_INPUT
    except (OSError, ValueError) as e:
        print(f"tracekeel-ci-gate: {e}", file=sys.stderr)
        return EXIT_INPUT
    summary = render_markdown(result)
    summary_path = None
    if args.summary_file:
        sp = Path(args.summary_file)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(summary, encoding="utf-8")
        summary_path = str(sp)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step and args.step_summary:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(summary + "\n")
    write_github_outputs(result, summary_path)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in github_annotations(result):
            print(line)
    if args.json:
        slim = dict(result)
        slim["sessions"] = [{"file": s["file"], "kpis": s["report"]["kpis"], "headline": s["report"]["headline"],
                             "breaches": s["breaches"]} for s in result["sessions"]]
        print(json.dumps(slim, indent=2))
    else:
        for s in result["sessions"]:
            k = s["report"]["kpis"]
            status = "BREACH" if s["breaches"] else "pass"
            print(f"{status:<7} {s['file']}  ${k['total_cost_usd']:.4f}  waste {k['wasted_pct']:g}%  "
                  f"secrets {k['secret_alerts']} ({k['critical_alerts']} critical)  blast {k['blast_radius']}")
            for b in s["breaches"]:
                print(f"        - {b}")
        for b in result["global_breaches"]:
            print(f"BREACH  {b}")
        if not result["sessions"]:
            print("No agent session transcripts found; nothing to audit.")
        print(f"TraceKeel gate: {result['verdict'].upper()} ({result['breaches']} breach(es))"
              + (f"; summary written to {summary_path}" if summary_path else ""))
    return EXIT_BREACH if result["verdict"] == "breach" else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
