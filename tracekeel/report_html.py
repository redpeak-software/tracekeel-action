"""Self-contained, zero-external-dependency HTML Flight Recorder generator.

The output is ONE .html file: inline CSS, inline JS (UI + in-browser engine),
and the sanitized report JSON. A strict Content-Security-Policy with
``connect-src 'none'`` means the page cannot make network requests even if a
dropped log contained hostile content; all untrusted text is rendered via
``textContent``.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .analyzer import VERSION, load_rules

STATIC = Path(__file__).resolve().parent / "static"
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; "
       "connect-src 'none'; form-action 'none'; base-uri 'none'; frame-src 'none'; object-src 'none'")


def _safe_json(obj: object) -> str:
    """JSON that is safe to embed inside <script type="application/json">."""
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (s.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _asset(name: str) -> str:
    text = (STATIC / name).read_text(encoding="utf-8")
    if "</script" in text.lower() or "</style" in text.lower():  # pragma: no cover - guard
        raise ValueError(f"static asset {name} contains a closing tag")
    return text


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="TraceKeel {version}">
<title>{title}</title>
<style>
{css}
</style>
</head>
<body>
<div id="app">
  <header class="top">
    <div class="brand"><span class="rec" aria-hidden="true"></span><b>TraceKeel</b><span class="ver">v{version}</span></div>
    <div class="tag">Flight recorder for AI coding agents &middot; Claude Code &middot; Codex &middot; OpenCode &middot; Antigravity &middot; <span class="lock">100% local, zero upload</span></div>
    <div class="actions">
      <label class="btn primary" title="Parsed in this tab only">Load log&hellip;<input type="file" id="file" accept=".jsonl,.json,.log,.txt,.ndjson" multiple hidden></label>
      <button class="btn" id="export" title="Download the sanitized report as JSON">Export JSON</button>
    </div>
  </header>
  <nav id="tabs" aria-label="Sessions"></nav>
  <section id="hero"><div id="headline"></div><div id="meta"></div></section>
  <section id="kpis"></section>
  <div id="mini"></div>
  <section class="panel" id="tape-panel">
    <div class="tape-head">
      <div id="filters"></div>
      <div class="transport">
        <button class="tbtn" id="firstbtn" title="First event (Home)">|&#x25C0;</button>
        <button class="tbtn" id="prevbtn" title="Previous (&larr;)">&#x25C0;</button>
        <button class="tbtn play" id="playbtn" title="Replay (space)">&#x25B6;</button>
        <button class="tbtn" id="nextbtn" title="Next (&rarr;)">&#x25B6;&#xFE0E;</button>
        <button class="tbtn" id="lastbtn" title="Last event (End)">&#x25B6;|</button>
        <select class="tsel" id="speed" title="Replay speed"><option value="0.5">0.5&times;</option><option value="1" selected>1&times;</option><option value="2">2&times;</option><option value="4">4&times;</option></select>
        <select class="tsel" id="mode" title="X axis"><option value="index">by step</option><option value="time">by time</option></select>
        <span id="ticker"></span>
      </div>
    </div>
    <div id="tape"></div>
    <input type="range" id="scrub" min="0" max="0" value="0" aria-label="Tape scrubber">
  </section>
  <section class="split">
    <div class="panel"><h3>Tape events <span class="hint" id="listcount"></span></h3><div id="evlist"></div></div>
    <div class="panel" id="inspector"></div>
  </section>
  <section class="grid3">
    <div class="panel"><h3>Cost &amp; tool attribution</h3><div id="tools"></div></div>
    <div class="panel"><h3>Forensic findings</h3><div id="findings" class="scroll"></div></div>
    <div class="panel"><h3>Files</h3><div id="files" class="scroll"></div></div>
  </section>
  <footer>
    <span>TraceKeel v{version} &middot; deterministic &middot; generated {generated}</span>
    <span>Secrets are redacted before rendering &middot; CSP connect-src 'none' &middot; costs use labelled public list-price assumptions (UNVERIFIED)</span>
  </footer>
</div>
<div id="drop"><div>Drop a .jsonl agent transcript<small>Parsed and analyzed inside this tab. The page's security policy blocks every network connection.</small></div></div>
<div id="toast" role="status"></div>
<script id="tk-rules" type="application/json">{rules}</script>
<script id="tk-ratecard" type="application/json">{ratecard}</script>
<script id="tk-data" type="application/json">{data}</script>
<script>
{engine}
</script>
<script>
{app}
</script>
</body>
</html>
"""


def render_html(reports: Iterable[dict], ratecard: dict, title: str = "TraceKeel \u00b7 Flight Recorder",
                rules: dict | None = None) -> str:
    rules = rules or load_rules()
    reports = list(reports)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    import html as _html
    return TEMPLATE.format(
        csp=CSP, version=VERSION, title=_html.escape(title), css=_asset("style.css"),
        generated=generated, rules=_safe_json(rules), ratecard=_safe_json(ratecard),
        data=_safe_json({"reports": reports, "generated": generated}),
        engine=_asset("engine.js"), app=_asset("app.js"),
    )


def write_html(reports: Iterable[dict], ratecard: dict, out: str | Path, title: str | None = None) -> Path:
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(reports, ratecard, title or "TraceKeel \u00b7 Flight Recorder"), encoding="utf-8")
    return path
