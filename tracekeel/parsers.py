"""Multi-vendor local transcript parsers -> one normalized TraceKeel event schema.

Adapters
--------
* ``claude-code``  Claude Code project JSONL (``~/.claude/projects/**/<session>.jsonl``)
* ``codex``        Codex CLI rollout JSONL (``~/.codex/sessions/**/rollout-*.jsonl``),
                   both the wrapped ``{"type": "response_item", "payload": ...}`` form
                   and the older flat form.
* ``generic``      Forgiving tool-call JSONL / JSON used for Antigravity, OpenCode,
                   Gemini-style ``parts`` and any home-grown agent harness.

Every adapter emits :class:`Session` with a flat list of :class:`Event` objects.
Tool calls are paired with their results (latency, exit code, error flag) and
token usage is attached to the event that the model turn produced.

Vendor log formats change often; each adapter is tolerant by design and the
format of each vendor version is treated as UNVERIFIED until a fixture proves it.
Nothing here performs network I/O.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = [
    "Usage", "Event", "Session", "parse_text", "parse_file", "read_records",
    "detect_vendor", "parse_ts", "VENDOR_LABELS",
]

VENDOR_LABELS = {
    "claude-code": "Claude Code",
    "codex": "Codex CLI",
    "generic": "Generic / Antigravity / OpenCode",
}

EXIT_RE = re.compile(
    r"(?:^|\n)\s*(?:exit code|process exited with code|exit status|exited with code)[: ]+(-?\d+)",
    re.IGNORECASE,
)


@dataclass
class Usage:
    """Token usage. ``input`` is always *uncached* input tokens."""

    input: int = 0
    output: int = 0
    cache_read: int = 0
    cache_write: int = 0

    @property
    def total(self) -> int:
        return self.input + self.output + self.cache_read + self.cache_write

    def add(self, other: "Usage") -> None:
        self.input += other.input
        self.output += other.output
        self.cache_read += other.cache_read
        self.cache_write += other.cache_write

    def to_dict(self) -> dict[str, int]:
        return {"input": self.input, "output": self.output,
                "cache_read": self.cache_read, "cache_write": self.cache_write}


@dataclass
class Event:
    i: int
    type: str  # prompt | message | tool | system
    ts: float | None = None
    tool: str = ""
    input: Any = None
    output: str = ""
    text: str = ""
    is_error: bool = False
    exit_code: int | None = None
    latency_ms: float | None = None
    call_id: str = ""
    model: str = ""
    usage: Usage = field(default_factory=Usage)
    has_result: bool = False


@dataclass
class Session:
    vendor: str
    session_id: str = ""
    cwd: str = ""
    events: list[Event] = field(default_factory=list)
    source: str = ""
    parse_errors: int = 0
    record_count: int = 0

    @property
    def models(self) -> list[str]:
        seen: list[str] = []
        for ev in self.events:
            if ev.model and ev.model not in seen:
                seen.append(ev.model)
        return seen


# --------------------------------------------------------------------------- helpers

def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def parse_ts(v: Any) -> float | None:
    """Parse ISO-8601 strings or epoch seconds/milliseconds into epoch seconds."""
    if v is None or v == "" or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        x = float(v)
        return x / 1000.0 if x > 1e11 else x
    if isinstance(v, str):
        s = v.strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", s):
            return parse_ts(float(s))
        m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)(\.\d+)?(Z|[+-]\d{2}:?\d{2})?", s)
        if not m:
            return None
        date, clock, frac, tz = m.groups()
        if len(clock) == 5:
            clock += ":00"
        frac = (frac or ".0")[1:]
        frac = (frac + "000000")[:6]
        tz = tz or "Z"
        if tz == "Z":
            tz = "+00:00"
        elif ":" not in tz:
            tz = tz[:3] + ":" + tz[3:]
        try:
            dt = datetime.fromisoformat(f"{date}T{clock}.{frac}{tz}")
        except ValueError:
            return None
        return dt.timestamp()
    return None


def _text_of(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (int, float, bool)):
        return json.dumps(content)
    if isinstance(content, list):
        return "\n".join(t for t in (_text_of(c) for c in content) if t)
    if isinstance(content, dict):
        if content.get("type") in ("image", "input_image", "image_url"):
            return "[image omitted]"
        for k in ("text", "content", "output", "result", "value", "stdout", "message"):
            if k in content:
                return _text_of(content[k])
        return canon(content)
    return str(content)


def canon(obj: Any) -> str:
    """Canonical, key-sorted, compact JSON (mirrored exactly by the JS engine)."""
    if isinstance(obj, str):
        return obj
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _maybe_json(v: Any) -> Any:
    if isinstance(v, str):
        s = v.strip()
        if s[:1] in ("{", "["):
            try:
                return json.loads(s)
            except ValueError:
                return v
    return v


def _first(d: dict, *keys: str) -> Any:
    for k in keys:
        if k in d and d[k] is not None and d[k] != "":
            return d[k]
    return None


def _set_result(ev: Event, out: str, ts: float | None, is_error: bool,
                exit_code: Any = None, duration_s: Any = None) -> None:
    ev.output = out or ""
    ev.has_result = True
    code: int | None
    if exit_code is None or exit_code == "":
        m = EXIT_RE.search(ev.output[:600])
        code = int(m.group(1)) if m else None
    else:
        try:
            code = int(exit_code)
        except (TypeError, ValueError):
            code = None
    ev.exit_code = code
    ev.is_error = bool(is_error) or (code is not None and code != 0)
    if isinstance(duration_s, (int, float)) and not isinstance(duration_s, bool):
        ev.latency_ms = round(float(duration_s) * 1000.0, 1)
    elif ts is not None and ev.ts is not None and ts >= ev.ts:
        ev.latency_ms = round((ts - ev.ts) * 1000.0, 1)


def _attach(group: list[Event], usage: Usage, carry: Usage) -> bool:
    """Attach usage to the first tool event of a model turn (else first event)."""
    if not group:
        return False
    target = next((e for e in group if e.type == "tool"), group[0])
    target.usage.add(carry)
    target.usage.add(usage)
    carry.input = carry.output = carry.cache_read = carry.cache_write = 0
    return True


# --------------------------------------------------------------------------- loading

def read_records(text: str) -> tuple[list[dict], int, dict]:
    """Return (records, parse_errors, wrapper_meta) for JSONL or JSON input."""
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return [], 0, {}
    if stripped[0] in "[{":
        try:
            whole = json.loads(stripped)
        except ValueError:
            whole = None
        if isinstance(whole, list):
            return [r for r in whole if isinstance(r, dict)], 0, {}
        if isinstance(whole, dict):
            for k in ("events", "messages", "records", "items", "entries", "transcript", "history"):
                if isinstance(whole.get(k), list):
                    meta = {kk: v for kk, v in whole.items() if kk != k and not isinstance(v, (list, dict))}
                    return [r for r in whole[k] if isinstance(r, dict)], 0, meta
            return [whole], 0, {}
    records: list[dict] = []
    errors = 0
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            errors += 1
            continue
        if isinstance(obj, dict):
            records.append(obj)
        else:
            errors += 1
    return records, errors, {}


CODEX_WRAPPED = ("session_meta", "response_item", "event_msg", "turn_context", "compacted")
CODEX_FLAT = ("function_call", "function_call_output", "reasoning", "local_shell_call",
              "custom_tool_call", "custom_tool_call_output")


def detect_vendor(records: list[dict]) -> str:
    claude = codex = 0
    for r in records[:300]:
        t = r.get("type")
        if t in ("user", "assistant") and isinstance(r.get("message"), dict):
            claude += 2
        elif t == "summary" and "leafUuid" in r:
            claude += 1
        if t in CODEX_WRAPPED and isinstance(r.get("payload"), dict):
            codex += 2
        elif t in CODEX_FLAT and "payload" not in r:
            codex += 1
        elif t == "message" and isinstance(r.get("content"), list) and any(
            isinstance(c, dict) and c.get("type") in ("input_text", "output_text") for c in r["content"]
        ):
            codex += 1
    if claude == 0 and codex == 0:
        return "generic"
    return "claude-code" if claude >= codex else "codex"


# --------------------------------------------------------------------------- Claude Code

def parse_claude(records: list[dict], meta: dict) -> Session:
    s = Session(vendor="claude-code")
    events = s.events
    calls: dict[str, Event] = {}
    msg_events: dict[str, list[Event]] = {}
    msg_usage: dict[str, Usage] = {}
    msg_order: list[str] = []

    def new(**kw: Any) -> Event:
        ev = Event(i=len(events), **kw)
        events.append(ev)
        return ev

    for n, r in enumerate(records):
        if not s.session_id and r.get("sessionId"):
            s.session_id = str(r["sessionId"])
        if not s.cwd and r.get("cwd"):
            s.cwd = str(r["cwd"])
        t = r.get("type")
        msg = r.get("message")
        if t not in ("user", "assistant") or not isinstance(msg, dict):
            continue
        ts = parse_ts(r.get("timestamp"))
        content = msg.get("content")
        if t == "assistant":
            model = str(msg.get("model") or "")
            if model == "<synthetic>":
                model = ""
            mid = str(msg.get("id") or r.get("requestId") or r.get("uuid") or f"line-{n}")
            if mid not in msg_order:
                msg_order.append(mid)
            u = msg.get("usage")
            if isinstance(u, dict):
                nu = Usage(_int(u.get("input_tokens")), _int(u.get("output_tokens")),
                           _int(u.get("cache_read_input_tokens")), _int(u.get("cache_creation_input_tokens")))
                prev = msg_usage.get(mid)
                # Claude Code repeats the same usage on every content-block line of a
                # message; keep the max per field instead of double counting.
                msg_usage[mid] = nu if prev is None else Usage(
                    max(prev.input, nu.input), max(prev.output, nu.output),
                    max(prev.cache_read, nu.cache_read), max(prev.cache_write, nu.cache_write))
            blocks = content if isinstance(content, list) else (
                [{"type": "text", "text": content}] if isinstance(content, str) and content else [])
            for b in blocks:
                if not isinstance(b, dict):
                    continue
                bt = b.get("type")
                if bt == "text" and str(b.get("text") or "").strip():
                    ev = new(type="message", ts=ts, text=str(b["text"]), model=model)
                elif bt == "tool_use":
                    ev = new(type="tool", ts=ts, tool=str(b.get("name") or "tool"),
                             input=b.get("input"), call_id=str(b.get("id") or ""), model=model)
                    if ev.call_id:
                        calls[ev.call_id] = ev
                else:
                    continue
                msg_events.setdefault(mid, []).append(ev)
        else:
            if isinstance(content, str):
                if content.strip():
                    is_sys = bool(r.get("isMeta")) or content.lstrip().startswith(
                        ("<command-", "<local-command", "Caveat:", "<system-reminder"))
                    new(type="system" if is_sys else "prompt", ts=ts, text=content)
            elif isinstance(content, list):
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    bt = b.get("type")
                    if bt == "tool_result":
                        cid = str(b.get("tool_use_id") or "")
                        ev = calls.get(cid)
                        if ev is None:
                            ev = new(type="tool", ts=ts, tool="unknown", call_id=cid)
                        _set_result(ev, _text_of(b.get("content")), ts, bool(b.get("is_error")))
                    elif bt == "text" and str(b.get("text") or "").strip():
                        txt = str(b["text"])
                        is_sys = bool(r.get("isMeta")) or txt.startswith(("[Request interrupted", "<system-reminder"))
                        new(type="system" if is_sys else "prompt", ts=ts, text=txt)

    carry = Usage()
    for mid in msg_order:
        u = msg_usage.get(mid)
        if u is None:
            continue
        if not _attach(msg_events.get(mid, []), u, carry):
            carry.add(u)
    if carry.total and events:
        events[-1].usage.add(carry)
    return s


# --------------------------------------------------------------------------- Codex

def _codex_input(name: str, args: Any) -> Any:
    args = _maybe_json(args)
    if isinstance(args, str):
        return {"patch": args} if "patch" in name.lower() else {"input": args}
    if not isinstance(args, dict):
        return args
    out = dict(args)
    cmd = args.get("command", args.get("cmd"))
    if cmd is None and isinstance(args.get("exec"), dict):
        cmd = args["exec"].get("command")
    if isinstance(cmd, list):
        parts = [str(c) for c in cmd]
        if len(parts) >= 3 and parts[0].split("/")[-1] in ("bash", "sh", "zsh") and parts[1] in ("-lc", "-c"):
            cmd = parts[2]
        else:
            cmd = " ".join(parts)
    if isinstance(cmd, str):
        out["command"] = cmd
        out.pop("cmd", None)
    return out


def parse_codex(records: list[dict], meta: dict) -> Session:
    s = Session(vendor="codex")
    events = s.events
    calls: dict[str, Event] = {}
    group: list[Event] = []
    carry = Usage()
    prev_total: dict | None = None
    model = ""

    def new(**kw: Any) -> Event:
        ev = Event(i=len(events), **kw)
        events.append(ev)
        return ev

    for r in records:
        ts = parse_ts(r.get("timestamp"))
        t = r.get("type")
        payload = r.get("payload")
        if isinstance(payload, dict):
            p = payload
            kind = p.get("type") if t == "response_item" else t
        else:
            p = r
            kind = t
        if kind == "session_meta":
            s.session_id = s.session_id or str(p.get("id") or "")
            s.cwd = s.cwd or str(p.get("cwd") or "")
            continue
        if kind == "turn_context":
            model = str(p.get("model") or model)
            s.cwd = s.cwd or str(p.get("cwd") or "")
            continue
        if t == "event_msg":
            if p.get("type") != "token_count":
                continue
            info = p.get("info") or {}
            total = info.get("total_token_usage") if isinstance(info, dict) else None
            last = info.get("last_token_usage") if isinstance(info, dict) else None
            if isinstance(total, dict) and prev_total is not None and total == prev_total:
                continue  # Codex sometimes repeats the same token_count event
            if not isinstance(last, dict) and isinstance(total, dict):
                base = prev_total or {}
                last = {k: _int(total.get(k)) - _int(base.get(k)) for k in total}
            if isinstance(total, dict):
                prev_total = total
            if isinstance(last, dict):
                inp = _int(last.get("input_tokens"))
                cached = _int(last.get("cached_input_tokens") or last.get("cache_read_input_tokens"))
                u = Usage(max(inp - cached, 0), _int(last.get("output_tokens")), cached, 0)
                if _attach(group, u, carry):
                    group = []
                else:
                    carry.add(u)
            continue
        if kind == "message":
            role = p.get("role")
            txt = _text_of(p.get("content"))
            if not txt.strip():
                continue
            if role == "user":
                typ = "system" if txt.lstrip().startswith(
                    ("<environment_context", "<user_instructions", "# AGENTS.md", "<permissions")) else "prompt"
            elif role == "assistant":
                typ = "message"
            else:
                typ = "system"
            ev = new(type=typ, ts=ts, text=txt, model=model if typ == "message" else "")
            if typ == "message":
                group.append(ev)
        elif kind in ("function_call", "custom_tool_call", "local_shell_call"):
            name = str(p.get("name") or ("local_shell" if kind == "local_shell_call" else "tool"))
            if kind == "function_call":
                args = p.get("arguments")
            elif kind == "custom_tool_call":
                args = p.get("input")
            else:
                args = p.get("action")
            ev = new(type="tool", ts=ts, tool=name, input=_codex_input(name, args),
                     call_id=str(p.get("call_id") or p.get("id") or ""), model=model)
            if ev.call_id:
                calls[ev.call_id] = ev
            group.append(ev)
        elif kind in ("function_call_output", "custom_tool_call_output", "local_shell_call_output"):
            cid = str(p.get("call_id") or "")
            ev = calls.get(cid)
            if ev is None:
                ev = new(type="tool", ts=ts, tool="unknown", call_id=cid)
            raw = p.get("output")
            parsed = _maybe_json(raw) if isinstance(raw, str) else raw
            exit_code = duration = None
            if isinstance(parsed, dict) and "output" in parsed:
                text = _text_of(parsed.get("output"))
                md = parsed.get("metadata") if isinstance(parsed.get("metadata"), dict) else {}
                exit_code = md.get("exit_code")
                duration = md.get("duration_seconds")
            else:
                text = _text_of(raw)
            _set_result(ev, text, ts, p.get("success") is False, exit_code, duration)
    if carry.total and events:
        events[-1].usage.add(carry)
    return s


# --------------------------------------------------------------------------- Generic

TOOL_CALL_TYPES = {"tool_call", "tool_use", "function_call", "toolcall", "tool_request", "call"}
TOOL_RESULT_TYPES = {"tool_result", "function_result", "tool_output", "function_response",
                     "toolresult", "function_call_output", "tool_response", "result"}


def _generic_usage(u: Any) -> Usage:
    if not isinstance(u, dict):
        return Usage()
    out = _int(_first(u, "output_tokens", "completion_tokens", "candidatesTokenCount", "output"))
    cache_write = _int(_first(u, "cache_creation_input_tokens", "cache_write", "cache_write_tokens"))
    if "cache_read_input_tokens" in u or "cache_read" in u:
        inp = _int(_first(u, "input_tokens", "prompt_tokens", "input"))
        cr = _int(_first(u, "cache_read_input_tokens", "cache_read"))
        return Usage(inp, out, cr, cache_write)
    inp = _int(_first(u, "input_tokens", "prompt_tokens", "promptTokenCount", "input"))
    details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
    cr = _int(_first(u, "cached_tokens", "cached_input_tokens", "cachedContentTokenCount") or details.get("cached_tokens"))
    return Usage(max(inp - cr, 0), out, cr, cache_write)


def parse_generic(records: list[dict], meta: dict) -> Session:
    s = Session(vendor="generic")
    s.session_id = str(meta.get("session_id") or meta.get("id") or "")
    s.cwd = str(meta.get("cwd") or "")
    current_model = str(meta.get("model") or "")
    events = s.events
    calls: dict[str, Event] = {}
    carry = Usage()

    def new(**kw: Any) -> Event:
        ev = Event(i=len(events), **kw)
        events.append(ev)
        return ev

    def find_call(cid: str, name: str) -> Event | None:
        if cid and cid in calls:
            return calls[cid]
        pending = [e for e in events if e.type == "tool" and not e.has_result]
        if name:
            named = [e for e in pending if e.tool == name]
            if named:
                return named[-1]
        return pending[-1] if pending else None

    for r in records:
        typ = str(r.get("type") or "").lower()
        role = str(r.get("role") or "").lower()
        if typ in ("session", "session_meta", "meta", "session_start"):
            s.session_id = s.session_id or str(_first(r, "session_id", "sessionId", "id") or "")
            s.cwd = s.cwd or str(_first(r, "cwd", "workspace", "workdir") or "")
            current_model = str(r.get("model") or current_model)
            continue
        ts = parse_ts(_first(r, "timestamp", "ts", "time", "created_at", "createdAt"))
        if r.get("model"):
            current_model = str(r["model"])
        model = current_model
        usage = _generic_usage(_first(r, "usage", "tokens", "usageMetadata"))
        created: list[Event] = []
        state = r.get("state")
        if typ == "tool" and isinstance(state, dict):  # OpenCode message part
            name = str(_first(r, "tool", "name") or "tool")
            ev = new(type="tool", ts=ts, tool=name, input=_maybe_json(state.get("input")),
                     call_id=str(_first(r, "callID", "call_id", "id") or ""), model=model)
            created.append(ev)
            if ev.call_id:
                calls[ev.call_id] = ev
            st = str(state.get("status") or "")
            if st in ("completed", "error"):
                tm = state.get("time") if isinstance(state.get("time"), dict) else {}
                start, end = parse_ts(tm.get("start")), parse_ts(tm.get("end"))
                if ev.ts is None:
                    ev.ts = start
                dur = (end - start) if (start is not None and end is not None and end >= start) else None
                out = _text_of(_first(state, "output", "error"))
                _set_result(ev, out, None, st == "error", _first(state, "exit_code", "exitCode"), dur)
        elif isinstance(r.get("parts"), list):  # Gemini-style content parts
            for part in r["parts"]:
                if not isinstance(part, dict):
                    continue
                if isinstance(part.get("functionCall"), dict):
                    fc = part["functionCall"]
                    ev = new(type="tool", ts=ts, tool=str(fc.get("name") or "tool"),
                             input=_maybe_json(fc.get("args")), call_id=str(fc.get("id") or ""), model=model)
                    if ev.call_id:
                        calls[ev.call_id] = ev
                    created.append(ev)
                elif isinstance(part.get("functionResponse"), dict):
                    fr = part["functionResponse"]
                    ev = find_call(str(fr.get("id") or ""), str(fr.get("name") or ""))
                    if ev is None:
                        ev = new(type="tool", ts=ts, tool=str(fr.get("name") or "unknown"))
                    resp = fr.get("response")
                    err = isinstance(resp, dict) and bool(resp.get("error"))
                    _set_result(ev, _text_of(resp), ts, err)
                elif str(part.get("text") or "").strip():
                    is_user = role in ("user", "human")
                    created.append(new(type="prompt" if is_user else "message", ts=ts,
                                       text=str(part["text"]), model="" if is_user else model))
        elif typ in TOOL_CALL_TYPES or (role in ("assistant", "model") and typ not in TOOL_RESULT_TYPES
                                         and _first(r, "tool", "tool_name", "function")):
            fn = r.get("function") if isinstance(r.get("function"), dict) else {}
            name = str(_first(r, "tool", "tool_name", "name") or fn.get("name") or "tool")
            args = _maybe_json(_first(r, "args", "arguments", "input", "parameters", "params")
                               or fn.get("arguments"))
            ev = new(type="tool", ts=ts, tool=name, input=args,
                     call_id=str(_first(r, "call_id", "tool_call_id", "tool_use_id", "id") or ""), model=model)
            if ev.call_id:
                calls[ev.call_id] = ev
            created.append(ev)
            if any(k in r for k in ("output", "result", "stdout")):
                err = bool(r.get("error") or r.get("is_error")) or str(r.get("status") or "") in ("error", "failed")
                dur = _first(r, "duration_s")
                ms = _first(r, "duration_ms", "latency_ms")
                if dur is None and isinstance(ms, (int, float)):
                    dur = ms / 1000.0
                _set_result(ev, _text_of(_first(r, "output", "result", "stdout")), None, err,
                            _first(r, "exit_code", "exitCode"), dur)
        elif typ in TOOL_RESULT_TYPES or role in ("tool", "function"):
            ev = find_call(str(_first(r, "call_id", "tool_call_id", "tool_use_id", "id") or ""),
                           str(_first(r, "tool", "tool_name", "name") or ""))
            if ev is None:
                ev = new(type="tool", ts=ts, tool=str(_first(r, "tool", "tool_name", "name") or "unknown"))
            out = _text_of(_first(r, "output", "result", "content", "stdout", "response"))
            error = r.get("error")
            if isinstance(error, str) and not out:
                out = error
            err = bool(error) or bool(r.get("is_error")) or str(r.get("status") or "") in ("error", "failed")
            dur = _first(r, "duration_s")
            ms = _first(r, "duration_ms", "latency_ms")
            if dur is None and isinstance(ms, (int, float)):
                dur = ms / 1000.0
            _set_result(ev, out, ts, err, _first(r, "exit_code", "exitCode"), dur)
        else:
            text = _text_of(_first(r, "text", "content", "message"))
            if text.strip():
                if role in ("user", "human") or typ in ("user", "prompt", "user_message"):
                    created.append(new(type="prompt", ts=ts, text=text))
                elif role in ("system", "developer") or typ in ("system", "system_message"):
                    created.append(new(type="system", ts=ts, text=text))
                else:
                    created.append(new(type="message", ts=ts, text=text, model=model))
        if usage.total:
            if not _attach(created, usage, carry):
                carry.add(usage)
    if carry.total and events:
        events[-1].usage.add(carry)
    return s


PARSERS = {"claude-code": parse_claude, "codex": parse_codex, "generic": parse_generic}


def parse_text(text: str, source: str = "", vendor: str | None = None) -> Session:
    records, errors, meta = read_records(text)
    v = vendor if vendor in PARSERS else detect_vendor(records)
    session = PARSERS[v](records, meta)
    session.source = source
    session.parse_errors = errors
    session.record_count = len(records)
    return session


def parse_file(path: str | Path, vendor: str | None = None) -> Session:
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    return parse_text(text, source=p.name, vendor=vendor)
