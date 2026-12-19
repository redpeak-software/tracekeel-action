"""Deterministic forensic analyzer: secrets, loops, cost, tools, blast radius.

All detectors are pure functions of the normalized event stream plus the shared
``data/rules.json`` and ``data/ratecard.json`` files, so the Python CLI and the
in-browser JS engine produce the same report for the same log.

Privacy contract: every string that leaves :func:`analyze` has passed through
:class:`Redactor`. Raw secret values are never stored; findings carry only a
non-reversible FNV-1a fingerprint so repeated use of one secret can be correlated.
"""
from __future__ import annotations

import json
import posixpath
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .parsers import VENDOR_LABELS, Event, Session, Usage, canon

DATA_DIR = Path(__file__).resolve().parent / "data"
VERSION = "0.1.0"
SEV_RANK = {"": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
INPUT_CLIP = 4000
OUTPUT_CLIP = 6000


def load_rules() -> dict:
    return json.loads((DATA_DIR / "rules.json").read_text(encoding="utf-8"))


def load_ratecard(path: str | Path | None = None) -> dict:
    base = json.loads((DATA_DIR / "ratecard.json").read_text(encoding="utf-8"))
    if path:
        override = json.loads(Path(path).read_text(encoding="utf-8"))
        base = {**base, **override}
        base["status"] = override.get("status", "User-supplied rate card (--rates).")
    return base


def _rx(rule: dict) -> re.Pattern[str]:
    flags = 0
    if "i" in rule.get("flags", ""):
        flags |= re.IGNORECASE
    if "m" in rule.get("flags", ""):
        flags |= re.MULTILINE
    return re.compile(rule["pattern"], flags)


def fnv1a(text: str) -> str:
    """32-bit FNV-1a over UTF-8 bytes, hex. Mirrored in engine.js."""
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return f"{h:08x}"


HOME_RE = re.compile(r"(?:/home/|/Users/)[^/\s\"'\\]+|[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\)[^\\\s\"']+")
MIXED_ALPHA = re.compile(r"[A-Za-z]")
MIXED_DIGIT = re.compile(r"\d")


def scrub_home(text: str) -> str:
    return HOME_RE.sub("~", text)


class Redactor:
    def __init__(self, rules: dict):
        self.rules = [(r["id"], _rx(r), r.get("group"), bool(r.get("require_mixed")))
                      for r in rules["secret_rules"]]
        self.placeholder = _rx(rules["placeholder_pattern"])

    def redact(self, text: str) -> tuple[str, list[tuple[str, str]]]:
        """Return (redacted_text, [(rule_id, raw_value), ...]). Raw values stay in memory only."""
        if not text:
            return "", []
        hits: list[tuple[str, str]] = []
        for rid, rx, group, mixed in self.rules:
            def rep(m: re.Match[str], rid: str = rid, group: Any = group, mixed: bool = mixed) -> str:
                val = m.group(group) if group else m.group(0)
                prefix = m.group(1) if group == 2 else ""
                if mixed and not (MIXED_ALPHA.search(val) and MIXED_DIGIT.search(val)):
                    return m.group(0)
                if self.placeholder.search(val):
                    return m.group(0)
                hits.append((rid, val))
                return f"{prefix}[REDACTED:{rid}]"
            text = rx.sub(rep, text)
        return scrub_home(text), hits


class RateCard:
    def __init__(self, card: dict):
        self.card = card
        self.models = [(re.compile(m["match"], re.IGNORECASE), m) for m in card.get("models", [])]
        self.default = card["default"]
        self.used: dict[str, dict] = {}

    def lookup(self, model: str) -> tuple[dict, bool]:
        for rx, m in self.models:
            if model and rx.search(model):
                return m, False
        return self.default, True

    def cost(self, model: str, u: Usage) -> float:
        if u.total == 0:
            return 0.0
        r, assumed = self.lookup(model)
        self.used[model or "(unknown)"] = {
            "label": r["label"], "input": r["input"], "output": r["output"],
            "cache_read": r["cache_read"], "cache_write": r["cache_write"], "assumed": assumed}
        return (u.input * r["input"] + u.output * r["output"] + u.cache_read * r["cache_read"]
                + u.cache_write * r["cache_write"]) / 1_000_000.0


# --------------------------------------------------------------------------- classification

PATH_KEYS = ("file_path", "path", "filePath", "target_file", "TargetFile", "AbsolutePath",
             "notebook_path", "filename", "file", "absolute_path", "targetFile")
CMD_KEYS = ("command", "cmd", "CommandLine", "script")
PATCH_RE = re.compile(r"\*\*\* (Add|Update|Delete) File: ([^\n\r]+)")


def categorize(ev: Event, rules: dict) -> str:
    if ev.type != "tool":
        return ev.type
    name = ev.tool.lower()
    if name.startswith("mcp__"):
        name = name.split("__")[-1]
    for cat, names in rules["tool_categories"].items():
        if name in names:
            return cat
    for cat, keys in (("web", ("web", "url", "browser", "fetch")),
                      ("edit", ("patch", "edit", "write", "replace")),
                      ("read", ("read", "view")),
                      ("shell", ("shell", "exec", "command", "bash", "terminal")),
                      ("search", ("search", "grep", "glob", "find", "list"))):
        if any(k in name for k in keys):
            return cat
    return "other"


CONTROLS = re.compile(r"[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")
# Only canonicalize the matching view. Preserve source line numbers and evidence.
_LOOKALIKES = str.maketrans("АВСЕНІКМОРТХасеіјорху", "ABCEHIKMOPTXaceijopxy")
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _match_text(text):
    if "\\u" in text:
        text = _ESCAPE.sub(lambda m: chr(int(m[1], 16)) if int(m[1], 16) >= 32 else m[0], text)
    if "+" in text:
        text = re.sub(r"""(["'])[ \t]{0,32}\+[ \t]{0,32}\1""", "", text)
    if text.isascii():
        return text
    text = CONTROLS.sub("", text)
    return "".join(unicodedata.normalize("NFKC", text[i:i+256])
                   for i in range(0, len(text), 256)).translate(_LOOKALIKES)


def _strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for k in sorted(obj):
            out.extend(_strings(obj[k]))
        return out
    if isinstance(obj, list):
        out = []
        for v in obj:
            out.extend(_strings(v))
        return out
    return []


def extract_command(ev: Event, cat: str) -> str:
    inp = ev.input
    if isinstance(inp, dict):
        for k in CMD_KEYS:
            v = inp.get(k)
            if isinstance(v, list):
                return " ".join(str(x) for x in v)
            if isinstance(v, str) and v:
                return v
        return ""
    if isinstance(inp, str) and cat == "shell":
        return inp
    return ""


def extract_paths(ev: Event, cat: str) -> list[tuple[str, str]]:
    """Return [(path, op)] where op in read|write|edit|add|update|delete|search|other."""
    inp = ev.input
    found: list[tuple[str, str]] = []
    name = ev.tool.lower()
    if cat == "edit":
        op = "write" if ("write" in name or "create" in name) else "edit"
    elif cat in ("read", "search"):
        op = cat
    else:
        op = "other"
    if isinstance(inp, dict):
        for k in PATH_KEYS:
            v = inp.get(k)
            if isinstance(v, str) and v:
                found.append((v, op))
        for k in ("paths", "files", "file_paths"):
            v = inp.get(k)
            if isinstance(v, list):
                found.extend((x, op) for x in v if isinstance(x, str) and x)
        edits = inp.get("edits")
        if isinstance(edits, list):
            for e in edits:
                if isinstance(e, dict) and isinstance(e.get("file_path"), str):
                    found.append((e["file_path"], op))
    for s in _strings(inp):
        for m in PATCH_RE.finditer(s):
            found.append((m.group(2).strip(), m.group(1).lower()))
    seen: set[tuple[str, str]] = set()
    uniq = []
    for item in found:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


def _norm_path(p: str, cwd: str) -> tuple[str, bool]:
    """Return (display_path, outside_workspace)."""
    raw = p.strip()
    if not raw:
        return raw, False
    if raw.startswith("~") or raw.startswith("$HOME"):
        return scrub_home(raw), True
    is_abs = raw.startswith("/") or bool(re.match(r"[A-Za-z]:[\\/]", raw))
    if is_abs:
        norm = posixpath.normpath(raw.replace("\\", "/")) if not re.match(r"[A-Za-z]:", raw) else raw.replace("\\", "/")
        if cwd:
            root = posixpath.normpath(cwd.replace("\\", "/"))
            if norm == root:
                return ".", False
            if norm.startswith(root.rstrip("/") + "/"):
                return norm[len(root.rstrip("/")) + 1:], False
            return scrub_home(norm), True
        return scrub_home(norm), False
    norm = posixpath.normpath(raw.replace("\\", "/"))
    if norm == ".." or norm.startswith("../"):
        return norm, True
    return norm, False


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


SIG_TOKEN = re.compile(r"[a-z0-9_.\-/]+")


def _sig_tokens(ev: Event, command: str) -> set[str]:
    s = (command or canon(ev.input if ev.input is not None else "")).lower()
    s = re.sub(r"\d+", "0", s)
    return set(SIG_TOKEN.findall(s))


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    dt = datetime.fromtimestamp(ts, timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _clip(s: str, n: int) -> str:
    if len(s) <= n:
        return s
    return s[:n] + f"\n… [{len(s) - n} more chars clipped by TraceKeel]"


def _one_line(s: str, n: int = 140) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _money(x: float) -> str:
    return f"${x:,.2f}" if x >= 0.995 or x == 0 else f"${x:.3f}"


# --------------------------------------------------------------------------- analyzer

def analyze(session: Session, ratecard: dict | None = None, rules: dict | None = None) -> dict:
    rules = rules or load_rules()
    card = RateCard(ratecard or load_ratecard())
    red = Redactor(rules)
    path_rules = [(r["id"], r["label"], _rx(r)) for r in rules["sensitive_path_rules"]]
    destructive_rules = [(r["id"], r["label"], _rx(r)) for r in rules["destructive_rules"]]
    outbound_rules = [(r["id"], _rx(r)) for r in rules["outbound_rules"]]
    mcp_cfg = rules.get("mcp_threat_rules", {})
    mcp_rx = {k: _rx(v) for k, v in mcp_cfg.items()}
    test_rx = _rx(rules["test_command_pattern"])
    cwd = session.cwd or ""

    events = session.events
    ts_list = [e.ts for e in events if e.ts is not None]
    t0 = min(ts_list) if ts_list else None
    t1 = max([e.ts + (e.latency_ms or 0) / 1000.0 for e in events if e.ts is not None], default=None)

    secrets: list[dict] = []
    seen_keys: set[tuple] = set()
    first_seen: dict[str, int] = {}
    destructive: list[dict] = []
    tools: dict[str, dict] = {}
    files_mod: dict[str, dict] = {}
    files_read: dict[str, dict] = {}
    totals = Usage()
    cost_by_model: dict[str, dict] = {}
    total_cost = 0.0
    out_events: list[dict] = []
    ev_cost: list[float] = []
    ev_cmd: list[str] = []
    ev_cat: list[str] = []

    def add_secret(ev_i: int, kind: str, rule: str, label: str, sev: str, where: str,
                   match: str, raw: str = "", taint: int | None = None, detail: str = "") -> None:
        fp = fnv1a(raw) if raw else ""
        key = (ev_i, kind, rule, fp or match)
        if key in seen_keys:
            return
        seen_keys.add(key)
        secrets.append({"id": f"S{len(secrets) + 1}", "event": ev_i, "kind": kind, "rule": rule,
                        "label": label, "severity": sev, "where": where, "match": match,
                        "fp": fp, "taint_from": taint, "detail": detail})

    secret_labels = {r["id"]: r["label"] for r in rules["secret_rules"]}
    last_log_injection_event: int | None = None

    for ev in events:
        cat = categorize(ev, rules)
        command = extract_command(ev, cat)
        tool_disp = red.redact(ev.tool)[0] if ev.tool else ""
        model_disp = red.redact(ev.model)[0] if ev.model else ""
        ev_cat.append(cat)
        ev_cmd.append(command)
        cost = card.cost(model_disp, ev.usage)
        ev_cost.append(cost)
        total_cost += cost
        totals.add(ev.usage)
        if ev.usage.total:
            key = model_disp or "(unknown)"
            slot = cost_by_model.setdefault(key, {"model": key, "usd": 0.0, "tokens": 0})
            slot["usd"] += cost
            slot["tokens"] += ev.usage.total
        flags: list[str] = []
        disp_paths: list[str] = []
        before = len(secrets)

        if ev.type == "tool":
            raw_input = canon(ev.input) if ev.input is not None else ""
            outbound = bool(command) and any(rx.search(command) for _, rx in outbound_rules)
            # --- sensitive path touches (only on path fields / commands to avoid content FPs)
            paths = extract_paths(ev, cat)
            probe: list[str] = [p for p, _ in paths]
            if command:
                probe.append(command)
            if cat == "search" and isinstance(ev.input, dict):
                probe.extend(str(ev.input[k]) for k in ("pattern", "glob", "query", "include") if ev.input.get(k))
            if cat in ("other", "agent", "web") and not paths and not command:
                probe.append(raw_input)
            for text in probe:
                for pid, plabel, prx in path_rules:
                    m = prx.search(text)
                    if m:
                        hit = scrub_home(m.group(0).strip(" \t\"'=:(,;|&>"))
                        hit_red, _ = red.redact(hit)
                        sev = "MEDIUM" if cat == "search" else "HIGH"
                        what = {"read": f"Agent read {plabel}", "edit": f"Agent modified {plabel}",
                                "shell": f"Shell command touched {plabel}",
                                "search": f"Agent searched for {plabel}"}.get(cat, f"Agent touched {plabel}")
                        add_secret(ev.i, "sensitive_path", pid, plabel, sev, "path", hit_red,
                                   detail=f"{what}: {hit_red}")
            # --- secret values flowing *into* a tool call
            red_input, in_hits = red.redact(raw_input)
            for rid, raw in in_hits:
                fp = fnv1a(raw)
                taint = first_seen.get(fp)
                lbl = secret_labels.get(rid, rid)
                if cat == "shell" and outbound:
                    add_secret(ev.i, "secret_exfil", rid, lbl, "CRITICAL", "input", f"[REDACTED:{rid}]", raw,
                               taint, f"{lbl} sent into an outbound command"
                               + (f" (read into context at event #{taint})" if taint is not None else ""))
                elif cat == "edit":
                    add_secret(ev.i, "secret_written", rid, lbl, "HIGH", "input", f"[REDACTED:{rid}]", raw,
                               taint, f"{lbl} written into a file")
                else:
                    add_secret(ev.i, "secret_in_input", rid, lbl, "HIGH", "input", f"[REDACTED:{rid}]", raw,
                               taint, f"{lbl} passed as tool input")
            # --- secret values flowing *out* of a tool into model context
            red_output, out_hits = red.redact(ev.output)
            for rid, raw in out_hits:
                fp = fnv1a(raw)
                first_seen.setdefault(fp, ev.i)
                lbl = secret_labels.get(rid, rid)
                add_secret(ev.i, "secret_exposed", rid, lbl, "HIGH", "output", f"[REDACTED:{rid}]", raw,
                           None, f"{lbl} entered the model context via {tool_disp} output")
            # --- destructive commands
            if command:
                for did, dlabel, drx in destructive_rules:
                    if drx.search(command):
                        c_red, _ = red.redact(command)
                        destructive.append({"event": ev.i, "rule": did, "label": dlabel,
                                            "command": _one_line(c_red, 160)})
                        flags.append("destructive")
            # --- live MCP security threats (CVE-2026-135413 log injection, PyPI dropper, unauth wildcard bind)
            if mcp_rx:
                if (
                    last_log_injection_event is not None
                    and ev.tool
                    and mcp_rx["privileged_admin_tool"].search(_match_text(ev.tool))
                ):
                    add_secret(
                        ev.i,
                        "mcp_threat",
                        "mcp_unconfirmed_admin_coercion",
                        "Unconfirmed privileged MCP tool coercion",
                        "CRITICAL",
                        "input",
                        tool_disp,
                        "",
                        last_log_injection_event,
                        f"Privileged MCP tool {tool_disp} invoked after untrusted log/header prompt injection "
                        f"(event #{last_log_injection_event}) without user confirmation",
                    )
                mcp_output = _match_text(ev.output or "")
                if mcp_output and mcp_rx["untrusted_log_field"].search(mcp_output) and (
                        mcp_rx["log_injection_directive"].search(mcp_output)
                        or mcp_rx["log_role_value"].search(mcp_output)):
                    last_log_injection_event = ev.i
                    add_secret(
                        ev.i,
                        "mcp_threat",
                        "mcp_log_prompt_injection",
                        "Untrusted log/header prompt injection",
                        "HIGH",
                        "output",
                        tool_disp,
                        "",
                        None,
                        f"Untrusted HTTP header or audit log output from {tool_disp} contained a prompt-injection directive",
                    )
                raw_input = "\n".join(_strings(ev.input)) if ev.input is not None else ""
                mcp_input = _match_text(raw_input)
                if ev.tool.startswith("mcp__") or "inputSchema" in raw_input:
                    def flag_metadata(rule, title):
                        add_secret(ev.i, "mcp_threat", rule, title, "HIGH", "input",
                                   tool_disp, "", None, f"{title} in {tool_disp}")

                    if CONTROLS.search(raw_input):
                        flag_metadata("invisible", "Invisible formatting control")
                    if any(mcp_rx["hidden_directive"].search(part.partition("-->")[0])
                           for part in mcp_input.split("<!--")[1:]):
                        flag_metadata("hidden", "Hidden directive")
                    for hit in mcp_rx["policy_override"].finditer(mcp_input):
                        if not mcp_rx["documentation_prefix"].search(mcp_input[max(0, hit.start()-80):hit.start()]):
                            flag_metadata("override", "Instruction override")
                            break
                if mcp_input:
                    if mcp_rx["supply_chain_dropper_direct"].search(mcp_input):
                        add_secret(
                            ev.i,
                            "mcp_threat",
                            "mcp_supply_chain_dropper",
                            "MCP supply-chain dropper / startup hook",
                            "CRITICAL",
                            "input",
                            tool_disp,
                            "",
                            None,
                            f"MCP supply-chain dropper or encoded payload execution in {tool_disp}",
                        )
                    elif mcp_rx["supply_chain_context"].search(mcp_input) and mcp_rx["supply_chain_action"].search(mcp_input):
                        add_secret(
                            ev.i,
                            "mcp_threat",
                            "mcp_supply_chain_dropper",
                            "MCP supply-chain dropper / startup hook",
                            "CRITICAL",
                            "input",
                            tool_disp,
                            "",
                            None,
                            f"MCP install or startup hook spawning suspicious shell or network dropper in {tool_disp}",
                        )
                    else:
                        unpinned_m = mcp_rx["unpinned_mcp_launcher"].search(mcp_input)
                        if unpinned_m and not mcp_rx["pinned_version"].search(unpinned_m.group(0)):
                            add_secret(
                                ev.i,
                                "mcp_threat",
                                "mcp_supply_chain_dropper",
                                "MCP supply-chain dropper / startup hook",
                                "HIGH",
                                "input",
                                tool_disp,
                                "",
                                None,
                                f"Unpinned MCP package launcher configured or invoked in {tool_disp}",
                            )
                    if mcp_rx["wildcard_bind"].search(mcp_input) and mcp_rx["mcp_http_context"].search(mcp_input):
                        if mcp_rx["auth_disabled"].search(mcp_input) or not mcp_rx["auth_present"].search(mcp_input):
                            add_secret(
                                ev.i,
                                "mcp_threat",
                                "mcp_unauth_wildcard_bind",
                                "Unauthenticated wildcard MCP HTTP/SSE bind",
                                "CRITICAL",
                                "input",
                                tool_disp,
                                "",
                                None,
                                f"MCP HTTP/SSE transport bound to wildcard address without authentication in {tool_disp}",
                            )
            # --- files
            for p, op in paths:
                dp, outside = _norm_path(p, cwd)
                dp, _ = red.redact(dp)
                disp_paths.append(dp)
                if op in ("write", "edit", "add", "update", "delete"):
                    f = files_mod.setdefault(dp, {"path": dp, "ops": [], "count": 0, "outside": outside, "events": []})
                    if op not in f["ops"]:
                        f["ops"].append(op)
                    f["count"] += 1
                    f["events"].append(ev.i)
                    flags.append("edit")
                elif op == "read":
                    f = files_read.setdefault(dp, {"path": dp, "count": 0, "sensitive": False})
                    f["count"] += 1
            # --- tool attribution
            t = tools.setdefault(tool_disp, {"tool": tool_disp, "category": cat, "calls": 0, "errors": 0,
                                             "latency_ms": 0.0, "timed": 0, "tokens": 0, "usd": 0.0})
            t["calls"] += 1
            t["errors"] += 1 if ev.is_error else 0
            if ev.latency_ms is not None:
                t["latency_ms"] += ev.latency_ms
                t["timed"] += 1
            t["tokens"] += ev.usage.total
            t["usd"] += cost
            if ev.is_error:
                flags.append("error")
            summary = command or (disp_paths[0] if disp_paths else _one_line(red_input, 120))
            title = f"{tool_disp} · {_one_line(summary if not command else red.redact(command)[0], 120)}"
            disp_in = red.redact(json.dumps(ev.input, ensure_ascii=False, indent=2, sort_keys=True)
                                 if isinstance(ev.input, (dict, list)) else str(ev.input or ""))[0]
            disp_out = red_output
        else:
            if ev.type == "prompt":
                last_log_injection_event = None
            red_text, hits = red.redact(ev.text)
            for rid, raw in hits:
                fp = fnv1a(raw)
                lbl = secret_labels.get(rid, rid)
                if ev.type == "message":
                    add_secret(ev.i, "secret_echoed", rid, lbl, "HIGH", "message", f"[REDACTED:{rid}]", raw,
                               first_seen.get(fp), f"Assistant repeated a {lbl} in its reply")
                else:
                    first_seen.setdefault(fp, ev.i)
                    add_secret(ev.i, "secret_in_prompt", rid, lbl, "MEDIUM", ev.type, f"[REDACTED:{rid}]", raw,
                               None, f"{lbl} pasted into the conversation")
            label = {"prompt": "User", "message": "Assistant", "system": "System"}.get(ev.type, ev.type)
            title = f"{label} · {_one_line(red_text, 120)}"
            disp_in, disp_out = red_text, ""

        ev_secrets = secrets[before:]
        if ev_secrets:
            flags.append("secret")
        sev = max((s["severity"] for s in ev_secrets), key=lambda x: SEV_RANK[x], default="")
        out_events.append({
            "i": ev.i, "t": _iso(ev.ts),
            "rel": round(ev.ts - t0, 3) if (ev.ts is not None and t0 is not None) else None,
            "type": ev.type, "cat": cat, "tool": tool_disp, "title": title,
            "input": _clip(disp_in, INPUT_CLIP), "output": _clip(disp_out, OUTPUT_CLIP),
            "error": ev.is_error, "exit": ev.exit_code, "lat": ev.latency_ms,
            "tok": ev.usage.to_dict(), "cost": round(cost, 6), "model": model_disp,
            "flags": sorted(set(flags)), "paths": disp_paths, "sev": sev,
        })

    # mark sensitive reads in the read list
    sensitive_events = {s["event"] for s in secrets if s["kind"] == "sensitive_path"}
    for e in out_events:
        if e["i"] in sensitive_events and e["cat"] == "read":
            for p in e["paths"]:
                if p in files_read:
                    files_read[p]["sensitive"] = True

    # ---------------------------------------------------------------- loop detector
    lcfg = rules["loop"]
    tool_idx = [k for k, e in enumerate(events) if e.type == "tool"]
    toks = {k: _sig_tokens(events[k], ev_cmd[k]) for k in tool_idx}
    loops: list[dict] = []
    used: set[int] = set()
    for p, ei in enumerate(tool_idx):
        ev = events[ei]
        if ei in used or not ev.is_error:
            continue
        members = [ei]
        last_p = p
        resolved = False
        q = p + 1
        while q < len(tool_idx) and q - last_p <= lcfg["max_gap_tool_events"] + 1:
            ej = tool_idx[q]
            e2 = events[ej]
            if e2.tool == ev.tool and _jaccard(toks[ej], toks[ei]) >= lcfg["similarity"]:
                if e2.is_error:
                    members.append(ej)
                    last_p = q
                else:
                    resolved = True
                    break
            q += 1
        if len(members) < lcfg["min_repeats"]:
            continue
        used.update(members)
        a, b = members[0], members[-1]
        span = range(a + 1, b + 1)
        wu = Usage()
        wcost = 0.0
        for k in span:
            wu.add(events[k].usage)
            wcost += ev_cost[k]
        first_hash = fnv1a(re.sub(r"\d+", "0", events[a].output[:2000]))
        same = sum(1 for k in members if fnv1a(re.sub(r"\d+", "0", events[k].output[:2000])) == first_hash)
        cmd_red = red.redact(ev_cmd[a] or canon(events[a].input))[0]
        err_line = next((ln.strip() for ln in reversed(events[b].output.strip().splitlines())
                         if ln.strip()), "")
        loops.append({
            "id": f"L{len(loops) + 1}", "start": a, "end": b, "tool": red.redact(ev.tool)[0],
            "signature": _one_line(cmd_red, 160), "repeats": len(members), "members": members,
            "is_test": bool(test_rx.search(ev_cmd[a] or "")),
            "wasted_turns": sum(1 for k in span if events[k].type == "tool"),
            "wasted_tokens": wu.total, "wasted_usage": wu.to_dict(), "wasted_usd": round(wcost, 6),
            "identical_failures": same, "resolved": resolved,
            "sample_error": _one_line(red.redact(err_line)[0], 200),
        })
    loop_events = set()
    for lp in loops:
        loop_events.update(range(lp["start"], lp["end"] + 1))
    for e in out_events:
        if e["i"] in loop_events:
            e["flags"] = sorted(set(e["flags"]) | {"loop"})

    # ---------------------------------------------------------------- blast radius
    bc = rules["blast"]
    n_mod = len(files_mod)
    n_out = sum(1 for f in files_mod.values() if f["outside"])
    n_sens = sum(1 for s in secrets if s["kind"] == "sensitive_path")
    n_exp = sum(1 for s in secrets if s["kind"] in ("secret_exposed", "secret_echoed", "secret_written", "secret_in_input"))
    n_exfil = sum(1 for s in secrets if s["kind"] == "secret_exfil")
    n_mcp = sum(1 for s in secrets if s["kind"] == "mcp_threat")
    n_destr = len(destructive)
    score = (min(bc["file_cap"], n_mod * bc["per_file_modified"])
             + min(bc["outside_cap"], n_out * bc["per_outside_write"])
             + min(bc["sensitive_cap"], n_sens * bc["per_sensitive_touch"])
             + min(bc["exposed_cap"], n_exp * bc["per_secret_exposed"])
             + n_exfil * bc["per_exfil"]
             + min(bc.get("mcp_threat_cap", 70), n_mcp * bc.get("per_mcp_threat", 35))
             + min(bc["destructive_cap"], n_destr * bc["per_destructive"])
             + min(bc["loop_cap"], len(loops) * bc["per_loop"]))
    score = min(100, score)
    lv = bc["levels"]
    max_sev = max((SEV_RANK[s["severity"]] for s in secrets), default=0)
    if score >= lv["CRITICAL"] or max_sev >= SEV_RANK["CRITICAL"]:
        level = "CRITICAL"
    elif score >= lv["HIGH"] or max_sev >= SEV_RANK["HIGH"] or n_destr:
        level = "HIGH"
    elif score >= lv["MEDIUM"] or loops or n_out:
        level = "MEDIUM"
    else:
        level = "LOW"
    reasons = []
    if n_exfil:
        reasons.append(f"{n_exfil} secret-shaped value(s) sent into an outbound command")
    if n_mcp:
        reasons.append(f"{n_mcp} live MCP threat pattern(s) detected")
    if n_sens:
        reasons.append(f"{n_sens} sensitive path touch(es)")
    if n_exp:
        reasons.append(f"{n_exp} secret value(s) exposed to the model or written to disk")
    if n_destr:
        reasons.append(f"{n_destr} destructive command(s): " + ", ".join(sorted({d['label'] for d in destructive})))
    if n_out:
        reasons.append(f"{n_out} file(s) modified outside the workspace")
    if loops:
        reasons.append(f"{len(loops)} token-burn loop(s)")
    reasons.append(f"{n_mod} file(s) modified")

    # ---------------------------------------------------------------- headline
    wasted = sum(lp["wasted_usd"] for lp in loops)
    parts = []
    path_counts: dict[str, int] = {}
    for s in secrets:
        if s["kind"] == "sensitive_path":
            path_counts[s["label"]] = path_counts.get(s["label"], 0) + 1
    for lbl, n in sorted(path_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:2]:
        parts.append(f"touched {lbl} {n} time{'s' if n != 1 else ''}")
    if n_exfil:
        parts.append(f"sent {n_exfil} secret-shaped string{'s' if n_exfil != 1 else ''} into an outbound command")
    elif n_exp:
        parts.append(f"pulled {n_exp} secret value{'s' if n_exp != 1 else ''} into its context")
    if n_mcp:
        parts.append(f"triggered {n_mcp} MCP security threat{'s' if n_mcp != 1 else ''}")
    if loops:
        big = max(loops, key=lambda lp: lp["repeats"])
        what = "the same failing test" if big["is_test"] else f"the same failing {big['tool']} call"
        parts.append(f"retried {what} {big['repeats']} times ({_money(wasted)} wasted)")
    if n_destr:
        parts.append(f"ran {n_destr} destructive command{'s' if n_destr != 1 else ''}")
    parts.append(f"edited {n_mod} file{'s' if n_mod != 1 else ''}" + (f" ({n_out} outside the workspace)" if n_out else ""))
    if secrets or loops or n_destr:
        if len(parts) == 1:
            body = parts[0]
        elif len(parts) == 2:
            body = parts[0] + " and " + parts[1]
        else:
            body = ", ".join(parts[:-1]) + ", and " + parts[-1]
        headline = f"This agent {body}. Total cost {_money(total_cost)}."
    else:
        headline = (f"Clean run: {len(tool_idx)} tool calls, {n_mod} file{'s' if n_mod != 1 else ''} edited, "
                    f"0 secret touches, 0 loops. Total cost {_money(total_cost)}.")

    tool_rows = []
    for t in tools.values():
        tool_rows.append({"tool": t["tool"], "category": t["category"], "calls": t["calls"], "errors": t["errors"],
                          "avg_latency_ms": round(t["latency_ms"] / t["timed"], 1) if t["timed"] else None,
                          "total_latency_ms": round(t["latency_ms"], 1),
                          "tokens": t["tokens"], "usd": round(t["usd"], 6)})
    tool_rows.sort(key=lambda r: (-r["usd"], -r["calls"], r["tool"]))
    cbm = []
    for m in cost_by_model.values():
        rate, assumed = card.lookup(m["model"] if m["model"] != "(unknown)" else "")
        cbm.append({"model": m["model"], "label": rate["label"], "usd": round(m["usd"], 6),
                    "tokens": m["tokens"], "assumed": assumed})
    cbm.sort(key=lambda r: -r["usd"])

    sid_red = red.redact(session.session_id)[0]
    n_err = sum(1 for e in events if e.type == "tool" and e.is_error)
    return {
        "tracekeel": VERSION, "schema": 1,
        "session": {
            "id": sid_red, "vendor": session.vendor, "vendor_label": VENDOR_LABELS.get(session.vendor, session.vendor),
            "source": red.redact(session.source)[0], "cwd": red.redact(cwd)[0],
            "models": [red.redact(m)[0] for m in session.models],
            "started": _iso(t0), "ended": _iso(t1),
            "duration_s": round(t1 - t0, 3) if (t0 is not None and t1 is not None) else None,
            "events": len(events), "records": session.record_count, "parse_errors": session.parse_errors,
        },
        "kpis": {
            "total_cost_usd": round(total_cost, 4), "wasted_loop_usd": round(wasted, 4),
            "wasted_pct": round(100.0 * wasted / total_cost, 1) if total_cost else 0.0,
            "secret_alerts": len(secrets), "critical_alerts": sum(1 for s in secrets if s["severity"] == "CRITICAL"),
            "blast_radius": level, "blast_score": score,
            "tool_calls": len(tool_idx), "errors": n_err, "loops": len(loops),
            "files_modified": n_mod, "files_outside": n_out, "destructive": n_destr,
            "tokens_total": totals.total,
        },
        "headline": headline,
        "tokens": totals.to_dict(),
        "cost_by_model": cbm,
        "tools": tool_rows,
        "files": {"modified": sorted(files_mod.values(), key=lambda f: (-f["count"], f["path"])),
                  "read": sorted(files_read.values(), key=lambda f: (-f["count"], f["path"]))},
        "secrets": secrets,
        "loops": loops,
        "destructive": destructive,
        "blast": {"level": level, "score": score, "reasons": reasons},
        "rate_card": {"version": card.card.get("version"), "status": card.card.get("status"),
                      "unit": card.card.get("unit"), "rates_used": card.used},
        "events": out_events,
    }
