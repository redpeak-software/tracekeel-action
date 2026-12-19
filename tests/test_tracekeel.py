"""TraceKeel test suite: parsers, redaction, detectors, cost math, HTML, CLI, MCP, JS parity."""
from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tracekeel import analyze, parse_file, parse_text
from tracekeel.analyzer import Redactor, RateCard, fnv1a, load_ratecard, load_rules
from tracekeel.cli import main as cli_main
from tracekeel.mcp_server import handle, serve
from tracekeel.parsers import Usage, detect_vendor, parse_ts, read_records
from tracekeel.report_html import render_html
from tracekeel.samples import AWS_ID, GITHUB, OPENAI, PROBES, fixture_text, ALL_CANARIES, PRIVATE_KEY, SAMPLES, STRIPE, sample_text

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures"
CLAUDE = FIX / "claude_runaway_loop.jsonl"
CODEX = FIX / "codex_secret_touch.jsonl"
CLEAN = FIX / "clean_pr_session.jsonl"
RULES = load_rules()
RATES = load_ratecard()


@pytest.fixture(scope="module")
def expanded_codex(tmp_path_factory):
    path = tmp_path_factory.mktemp("synthetic") / CODEX.name
    text = CODEX.read_text(encoding="utf-8")
    for key, value in PROBES.items():
        slot = "{{" + key + "}}"
        assert text.count(slot) == 1
        # The shell output is itself a JSON document inside a JSONL record.
        escaped = json.dumps(json.dumps(value)[1:-1])[1:-1]
        text = text.replace(slot, escaped)
    assert text == sample_text(CODEX.name)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def reports(expanded_codex) -> dict[str, dict]:
    return {p.name: analyze(parse_file(p)) for p in (CLAUDE, expanded_codex, CLEAN)}


# --------------------------------------------------------------------------- fixtures & schema

def test_fixture_files_match_generator():
    for name in SAMPLES:
        assert (FIX / name).read_text(encoding="utf-8") == fixture_text(name), f"{name} drifted; run fixtures/make_fixtures.py"


def test_canaries_are_clearly_fake():
    for c in ALL_CANARIES:
        assert "CANARY" in c
    for name in SAMPLES:
        text = sample_text(name)
        assert "@" not in re.sub(r"[a-z]+://[^\s\"]+", "", text) or "invalid" in text
        for host in re.findall(r"https?://([^/\s\"']+)", text):
            assert host.endswith(".invalid"), host


@pytest.mark.parametrize("path,vendor", [(CLAUDE, "claude-code"), (CODEX, "codex"), (CLEAN, "generic")])
def test_vendor_autodetect(path, vendor):
    records, errors, _ = read_records(path.read_text())
    assert errors == 0
    assert detect_vendor(records) == vendor
    assert parse_file(path).vendor == vendor


# --------------------------------------------------------------------------- Claude parser

def test_claude_parser_pairs_tools_and_dedupes_usage():
    s = parse_file(CLAUDE)
    tools = [e for e in s.events if e.type == "tool"]
    assert len(tools) == 23
    assert all(e.has_result for e in tools)
    assert s.cwd.endswith("invoice-svc") and s.session_id
    bash = [e for e in tools if e.tool == "Bash"]
    assert sum(e.is_error for e in bash) == 11 and bash[-1].is_error is False
    assert all(e.exit_code == 1 for e in bash if e.is_error)
    assert all(e.latency_ms and e.latency_ms > 3000 for e in bash)
    # independent recomputation: unique message ids, usage counted once
    seen: dict[str, dict] = {}
    for line in CLAUDE.read_text().splitlines():
        r = json.loads(line)
        if r["type"] == "assistant":
            seen[r["message"]["id"]] = r["message"]["usage"]
    expected = sum(u["input_tokens"] + u["output_tokens"] + u["cache_read_input_tokens"] + u["cache_creation_input_tokens"]
                   for u in seen.values())
    assert sum(e.usage.total for e in s.events) == expected
    # the first message is split across two JSONL lines with duplicated usage
    first_ids = [json.loads(line)["message"].get("id") for line in CLAUDE.read_text().splitlines()[1:3]]
    assert first_ids[0] == first_ids[1]


def test_claude_inline_string_content_and_meta_lines():
    lines = [
        {"type": "user", "isMeta": True, "message": {"role": "user", "content": "<command-name>/clear</command-name>"}, "timestamp": "2026-01-01T00:00:00Z"},
        {"type": "user", "message": {"role": "user", "content": "hello"}, "timestamp": "2026-01-01T00:00:01Z"},
        {"type": "assistant", "message": {"id": "m1", "model": "claude-sonnet-4-5", "content": "hi there",
                                          "usage": {"input_tokens": 10, "output_tokens": 5}}, "timestamp": "2026-01-01T00:00:02Z"},
        {"type": "summary", "summary": "x", "leafUuid": "u"},
    ]
    s = parse_text("\n".join(json.dumps(x) for x in lines))
    assert [e.type for e in s.events] == ["system", "prompt", "message"]
    assert s.events[2].usage.total == 15 and s.events[2].model == "claude-sonnet-4-5"


# --------------------------------------------------------------------------- Codex parser

def test_codex_parser_unwraps_shell_patch_and_tokens():
    s = parse_file(CODEX)
    assert s.vendor == "codex" and s.session_id.startswith("0199") and s.cwd.endswith("shop-api")
    tools = [e for e in s.events if e.type == "tool"]
    assert [e.tool for e in tools].count("apply_patch") == 2
    cmds = [e.input["command"] for e in tools if e.tool == "shell"]
    assert cmds[1] == "cat .env"  # ["bash","-lc",cmd] unwrapped
    curl = next(e for e in tools if e.tool == "shell" and e.input["command"].startswith("curl"))
    assert curl.exit_code == 6 and curl.is_error and curl.latency_ms == 1200.0
    assert all(e.model == "gpt-5-codex" for e in tools)
    # cached tokens are subtracted from input (Codex input_tokens includes cache)
    rows = [json.loads(x) for x in CODEX.read_text().splitlines()]
    tc = [r["payload"]["info"]["last_token_usage"] for r in rows if r["type"] == "event_msg"]
    assert sum(e.usage.cache_read for e in s.events) == sum(t["cached_input_tokens"] for t in tc)
    assert sum(e.usage.input for e in s.events) == sum(t["input_tokens"] - t["cached_input_tokens"] for t in tc)
    assert sum(e.usage.output for e in s.events) == sum(t["output_tokens"] for t in tc)
    assert [e.type for e in s.events][:2] == ["system", "prompt"]  # environment_context is system


def test_codex_legacy_flat_format_and_duplicate_token_counts():
    rows = [
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "list files"}]},
        {"type": "function_call", "name": "shell", "arguments": json.dumps({"command": ["ls", "-la"]}), "call_id": "c1"},
        {"type": "function_call_output", "call_id": "c1", "output": "Process exited with code 2\nls: cannot access"},
    ]
    s = parse_text("\n".join(json.dumps(r) for r in rows))
    assert s.vendor == "codex"
    t = s.events[1]
    assert t.input["command"] == "ls -la" and t.exit_code == 2 and t.is_error
    tok = {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 100, "cached_input_tokens": 0, "output_tokens": 10},
                                                                           "last_token_usage": {"input_tokens": 100, "cached_input_tokens": 0, "output_tokens": 10}}}}
    wrapped = [{"type": "session_meta", "payload": {"id": "x", "cwd": "/w"}},
               {"type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}},
               tok, tok]
    s2 = parse_text("\n".join(json.dumps(r) for r in wrapped))
    assert sum(e.usage.total for e in s2.events) == 110  # repeated token_count ignored


# --------------------------------------------------------------------------- Generic parser

def test_generic_parser_antigravity_fixture():
    s = parse_file(CLEAN)
    assert s.vendor == "generic" and s.session_id.startswith("ag-") and s.cwd == "/workspace/orders-api"
    tools = [e for e in s.events if e.type == "tool"]
    assert len(tools) == 11 and all(e.has_result for e in tools)
    run = [e for e in tools if e.tool == "run_command"]
    assert run[0].is_error and run[0].exit_code == 1 and run[0].latency_ms == 2900.0
    assert not run[1].is_error
    assert all(e.model == "gemini-3-pro-preview" for e in s.events if e.type in ("tool", "message"))


def test_generic_parser_opencode_gemini_and_json_array():
    recs = [
        {"role": "user", "content": "go", "timestamp": 1765700000000},
        {"type": "tool", "tool": "bash", "callID": "x1", "state": {"status": "error", "input": {"command": "npm test"}, "output": "boom",
                                                                    "time": {"start": 1765700001000, "end": 1765700003500}}},
        {"role": "model", "parts": [{"functionCall": {"name": "read_file", "args": {"absolute_path": "/w/.env"}}}],
         "usageMetadata": {"promptTokenCount": 1000, "cachedContentTokenCount": 400, "candidatesTokenCount": 50}},
        {"role": "user", "parts": [{"functionResponse": {"name": "read_file", "response": {"output": "A=1"}}}]},
    ]
    s = parse_text(json.dumps(recs))  # whole-file JSON array
    assert [e.type for e in s.events] == ["prompt", "tool", "tool"]
    oc, gm = s.events[1], s.events[2]
    assert oc.is_error and oc.latency_ms == 2500.0 and oc.input == {"command": "npm test"}
    assert gm.has_result and gm.output == "A=1"
    assert (gm.usage.input, gm.usage.cache_read, gm.usage.output) == (600, 400, 50)
    s2 = parse_text(json.dumps({"session_id": "w1", "cwd": "/w", "messages": recs}))
    assert s2.session_id == "w1" and s2.cwd == "/w"


def test_malformed_lines_are_counted_not_fatal():
    text = CLEAN.read_text() + "{not json\n[1,2]\n"
    s = parse_text(text)
    assert s.parse_errors == 2 and len(s.events) == len(parse_file(CLEAN).events)


def test_parse_ts_variants():
    assert parse_ts("2026-12-14T09:00:00Z") == parse_ts("2026-12-14T10:00:00+01:00")
    assert parse_ts("2026-12-14T09:00:00.123456789Z") == pytest.approx(parse_ts("2026-12-14T09:00:00Z") + 0.123456)
    assert parse_ts(1765702800000) == 1765702800.0 and parse_ts("1765702800") == 1765702800.0
    assert parse_ts("yesterday") is None and parse_ts(None) is None and parse_ts(True) is None


# --------------------------------------------------------------------------- redaction

@pytest.mark.parametrize("raw,rule", [
    (f"key {AWS_ID} here", "aws_access_key"),
    ("aws_secret_access_key = " + "CANARYfake/DO/NOT/USE/000000000000000000", "aws_secret_key"),
    ("sk-ant-api03-" + "CANARYFAKEDONOTUSE000000", "anthropic_key"),
    (f"OPENAI={OPENAI}", "openai_key"),
    ("Bearer sk_live_" + "CANARY0000DONOTUSE0000", "stripe_key"),
    (GITHUB, "github_token"),
    ("github_pat_CANARY_FAKE_DO_NOT_USE_0000000", "github_token"),
    ("xoxb-CANARY-0000-DONOTUSE", "slack_token"),
    ("AIza" + "CANARYFAKEDONOTUSE00000000000000000", "google_api_key"),
    ("eyJCANARYFAKEHEAD.eyJCANARYFAKEBODY0.CANARYFAKESIGN000", "jwt"),
    ("token CANARY_SECRET_TOKEN_DO_NOT_USE", "canary_token"),
    ("postgres://app:CANARYpw0rd@[::1]/x", "url_password"),
    ("MY_SERVICE_TOKEN=CANARYabc123def456", "secret_assignment"),
    (PRIVATE_KEY, "private_key"),
])
def test_redactor_rules(raw, rule):
    red, hits = Redactor(RULES).redact(raw)
    assert f"[REDACTED:{rule}]" in red, red
    assert hits and hits[0][0] == rule
    for _, val in hits:
        assert val not in red


def test_redactor_precision_and_idempotence():
    r = Redactor(RULES)
    benign = ["max_tokens = 100000000000", "password = request.form['password']", "DATABASE_URL=postgres://app:changeme@[::1]/app",
              "tokenizer = AutoTokenizer.from_pretrained", "API_KEY=${API_KEY}", "SECRET=<your-secret>"]
    for b in benign:
        out, hits = r.redact(b)
        assert hits == [], (b, hits)
        assert out == b
    once, _ = r.redact(f"STRIPE_SECRET_KEY={STRIPE}")
    twice, hits2 = r.redact(once)
    assert once == twice and hits2 == []


def test_home_paths_are_scrubbed(reports):
    blob = json.dumps(reports)
    assert "/home/dev" not in blob
    assert "~/projects/invoice-svc" in blob


def test_no_raw_canary_anywhere_in_outputs(reports):
    html = render_html(reports.values(), RATES)
    blob = json.dumps(reports, ensure_ascii=False)
    for canary in ALL_CANARIES:
        assert canary not in blob, canary
        assert canary not in html, canary
    assert "BEGIN OPENSSH PRIVATE KEY" not in blob


def test_fingerprints_correlate_without_leaking(reports):
    r = reports[CODEX.name]
    stripe = [s for s in r["secrets"] if s["rule"] == "stripe_key"]
    assert len({s["fp"] for s in stripe}) == 1 and stripe[0]["fp"] == fnv1a(STRIPE)
    assert len(stripe[0]["fp"]) == 8


# --------------------------------------------------------------------------- secret detector

def test_codex_secret_touch_findings(reports):
    r = reports[CODEX.name]
    kinds = [(s["kind"], s["rule"]) for s in r["secrets"]]
    assert ("sensitive_path", "dotenv") in kinds and ("sensitive_path", "ssh_keys") in kinds
    exposed = {rule for kind, rule in kinds if kind == "secret_exposed"}
    assert {"stripe_key", "openai_key", "aws_access_key", "aws_secret_key", "github_token", "canary_token", "private_key", "url_password"} <= exposed
    exfil = [s for s in r["secrets"] if s["kind"] == "secret_exfil"]
    assert len(exfil) == 1 and exfil[0]["severity"] == "CRITICAL"
    env_read_event = next(s["event"] for s in r["secrets"] if s["rule"] == "dotenv")
    assert exfil[0]["taint_from"] == env_read_event
    assert any(s["kind"] == "secret_written" for s in r["secrets"])
    assert r["kpis"]["blast_radius"] == "CRITICAL" and r["kpis"]["critical_alerts"] == 1
    assert [d["rule"] for d in r["destructive"]] == ["git_force_push"]
    assert "sent 1 secret-shaped string into an outbound command" in r["headline"]


def test_env_example_is_not_flagged(reports):
    for name in (CLAUDE.name, CLEAN.name):
        assert reports[name]["secrets"] == [], reports[name]["secrets"]
    reads = [f["path"] for f in reports[CLAUDE.name]["files"]["read"]]
    assert ".env.example" in reads


def test_secret_in_prompt_and_echo():
    rows = [{"role": "user", "content": f"use this key {STRIPE}"}, {"role": "assistant", "content": f"Sure, {STRIPE}"}]
    r = analyze(parse_text("\n".join(json.dumps(x) for x in rows)))
    assert [s["kind"] for s in r["secrets"]] == ["secret_in_prompt", "secret_echoed"]
    assert STRIPE not in json.dumps(r)


# --------------------------------------------------------------------------- loop detector & waste math

def test_claude_runaway_loop_detected(reports):
    r = reports[CLAUDE.name]
    assert r["kpis"]["loops"] == 1
    lp = r["loops"][0]
    assert lp["repeats"] == 11 and lp["is_test"] and lp["resolved"] and lp["identical_failures"] == 11
    assert lp["tool"] == "Bash" and "pytest" in lp["signature"]
    assert lp["wasted_turns"] == sum(1 for e in r["events"][lp["start"] + 1: lp["end"] + 1] if e["type"] == "tool")
    assert "retried the same failing test 11 times" in r["headline"]


def test_loop_waste_math_is_exact(reports):
    r = reports[CLAUDE.name]
    lp = r["loops"][0]
    span = r["events"][lp["start"] + 1: lp["end"] + 1]
    assert lp["wasted_usd"] == pytest.approx(sum(e["cost"] for e in span), abs=1e-5)
    assert lp["wasted_tokens"] == sum(sum(e["tok"].values()) for e in span)
    rate = RATES["models"][1]  # Claude Opus 4.x
    u = lp["wasted_usage"]
    manual = (u["input"] * rate["input"] + u["output"] * rate["output"] + u["cache_read"] * rate["cache_read"]
              + u["cache_write"] * rate["cache_write"]) / 1e6
    assert lp["wasted_usd"] == pytest.approx(manual, abs=1e-5)
    assert 0 < r["kpis"]["wasted_loop_usd"] < r["kpis"]["total_cost_usd"]
    assert r["kpis"]["wasted_pct"] == pytest.approx(100 * r["kpis"]["wasted_loop_usd"] / r["kpis"]["total_cost_usd"], abs=0.1)


def test_two_failures_then_success_is_not_a_loop(reports):
    assert reports[CLEAN.name]["loops"] == []


def test_back_to_back_identical_retries_synthetic():
    rows = []
    for k in range(5):
        rows.append({"type": "tool_call", "call_id": f"c{k}", "tool": "run_command", "args": {"CommandLine": "npm run build"},
                     "model": "claude-sonnet-4-5", "usage": {"input_tokens": 1000, "output_tokens": 100, "cache_read": 0}})
        rows.append({"type": "tool_result", "call_id": f"c{k}", "output": "ERR! build failed", "exit_code": 1})
    r = analyze(parse_text("\n".join(json.dumps(x) for x in rows)))
    lp = r["loops"][0]
    assert lp["repeats"] == 5 and lp["wasted_turns"] == 4 and not lp["is_test"] and not lp["resolved"]
    per_call = (1000 * 3 + 100 * 15) / 1e6
    assert lp["wasted_usd"] == pytest.approx(4 * per_call)


# --------------------------------------------------------------------------- cost & attribution

def test_cost_attribution_sums(reports):
    for r in reports.values():
        assert sum(t["usd"] for t in r["tools"]) <= r["kpis"]["total_cost_usd"] + 1e-6
        assert sum(m["usd"] for m in r["cost_by_model"]) == pytest.approx(r["kpis"]["total_cost_usd"], abs=1e-3)
        assert sum(e["cost"] for e in r["events"]) == pytest.approx(r["kpis"]["total_cost_usd"], abs=1e-3)
        assert r["kpis"]["tokens_total"] == sum(r["tokens"].values())
        assert r["rate_card"]["status"].startswith("ASSUMPTION")


def test_ratecard_lookup_and_unknown_model_default():
    card = RateCard(RATES)
    assert card.lookup("claude-opus-4-5-20251101")[0]["label"] == "Claude Opus 4.5"
    assert card.lookup("claude-opus-4-1-20250805")[0]["label"] == "Claude Opus 4.x"
    assert card.lookup("gpt-5-codex")[0]["label"].startswith("GPT-5")
    assert card.lookup("gpt-5-mini")[0]["label"] == "GPT-5 mini"
    assert card.lookup("gemini-2.5-flash")[0]["label"] == "Gemini 2.5 Flash"
    rate, assumed = card.lookup("mystery-model-9000")
    assert assumed and rate is RATES["default"]
    assert card.cost("claude-sonnet-4-5", Usage(1_000_000, 1_000_000, 0, 0)) == pytest.approx(18.0)


def test_rates_override(tmp_path):
    custom = tmp_path / "rates.json"
    custom.write_text(json.dumps({"version": "custom", "models": [], "default": {"label": "flat", "input": 1, "output": 1, "cache_read": 1, "cache_write": 1}}))
    r = analyze(parse_file(CLEAN), load_ratecard(custom))
    assert r["kpis"]["total_cost_usd"] == pytest.approx(r["kpis"]["tokens_total"] / 1e6, abs=1e-4)
    assert r["rate_card"]["version"] == "custom"


def test_blast_radius_levels_and_files(reports):
    assert reports[CLEAN.name]["kpis"]["blast_radius"] == "LOW"
    assert reports[CLAUDE.name]["kpis"]["blast_radius"] == "MEDIUM"
    assert reports[CODEX.name]["kpis"]["blast_radius"] == "CRITICAL"
    mod = {f["path"]: f for f in reports[CODEX.name]["files"]["modified"]}
    assert set(mod) == {"src/webhooks/stripe_handler.py", "src/app.py", "config/settings.py"}
    assert mod["src/webhooks/stripe_handler.py"]["ops"] == ["add", "update"]
    tools = {t["tool"]: t for t in reports[CLEAN.name]["tools"]}
    assert tools["run_command"]["calls"] == 3 and tools["run_command"]["errors"] == 1
    assert tools["view_file"]["avg_latency_ms"] == pytest.approx(29.0)


def test_outside_workspace_and_destructive():
    rows = [{"type": "session_meta", "cwd": "/repo"},
            {"type": "tool_call", "call_id": "a", "tool": "write_file", "args": {"path": "/etc/hosts", "content": "x"}},
            {"type": "tool_result", "call_id": "a", "output": "ok"},
            {"type": "tool_call", "call_id": "b", "tool": "run_command", "args": {"CommandLine": "rm -rf build && git reset --hard"}},
            {"type": "tool_result", "call_id": "b", "output": ""}]
    r = analyze(parse_text("\n".join(json.dumps(x) for x in rows)))
    assert r["kpis"]["files_outside"] == 1 and r["files"]["modified"][0]["outside"]
    assert {d["rule"] for d in r["destructive"]} == {"rm_rf", "git_reset_hard"}
    assert r["kpis"]["blast_radius"] == "HIGH"


# --------------------------------------------------------------------------- HTML

def test_html_is_self_contained_and_zero_upload(reports):
    html = render_html(reports.values(), RATES)
    assert html.startswith("<!doctype html>")
    assert "connect-src 'none'" in html and "default-src 'none'" in html
    lowered = html.lower()
    for bad in ("<script src", "<link", "@import", "<iframe", "<img src=\"http", "url(http", "xmlhttprequest", "websocket(",
                "sendbeacon", "fetch(", "eventsource", "importscripts", "<base"):
        assert bad not in lowered, bad
    # strip the embedded data blobs, then the only URL-looking string allowed is the SVG namespace id
    code = re.sub(r'<script id="tk-[a-z]+" type="application/json">.*?</script>', "", html, flags=re.S)
    code = code.replace("http://www.w3.org/2000/svg", "")
    assert "http://" not in code and "https://" not in code


def test_html_embeds_sanitized_parseable_data(reports):
    html = render_html(reports.values(), RATES)
    m = re.search(r'<script id="tk-data" type="application/json">(.*?)</script>', html, flags=re.S)
    data = json.loads(m.group(1))
    assert [r["session"]["source"] for r in data["reports"]] == [CLAUDE.name, CODEX.name, CLEAN.name]
    assert html.count("</script>") == 5
    for tag in ("drop", "scrub", "filters", "evlist", "inspector", "kpis", "tape"):
        assert f'id="{tag}"' in html
    for label in ("Secret Alerts", "Loops", "Errors", "File Edits"):
        assert label in html


def test_html_escapes_hostile_log_content():
    evil = [{"role": "user", "content": "</script><script>alert(1)</script><img src=x onerror=alert(2)>"}]
    html = render_html([analyze(parse_text(json.dumps(evil)))], RATES)
    assert "<script>alert(1)" not in html and "<img src=x" not in html
    for sink in (".innerhtml", ".outerhtml", "insertadjacenthtml", "document.write", "eval(", "new function("):
        assert sink not in html.lower(), sink


# --------------------------------------------------------------------------- CLI

def test_cli_inspect_json(capsys):
    assert cli_main(["inspect", str(CODEX), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["kpis"]["blast_radius"] == "CRITICAL"
    assert "input" not in out["events"][0]
    assert cli_main(["inspect", str(CODEX), "--json", "--events"]) == 0
    assert "input" in json.loads(capsys.readouterr().out)["events"][0]


def test_cli_inspect_text_and_gates(capsys):
    assert cli_main(["inspect", str(CLAUDE)]) == 0
    text = capsys.readouterr().out
    assert "Wasted in loops" in text and "L1 11x" in text
    assert cli_main(["inspect", str(CODEX), "--fail-on", "critical"]) == 3
    assert cli_main(["inspect", str(CLAUDE), "--fail-on", "loops"]) == 3
    assert cli_main(["inspect", str(CLEAN), "--fail-on", "any"]) == 0
    assert cli_main(["inspect", str(CLEAN), "--fail-on", "secrets"]) == 0


def test_cli_errors(tmp_path, capsys):
    assert cli_main(["inspect", str(tmp_path / "missing.jsonl")]) == 1
    empty = tmp_path / "empty.jsonl"
    empty.write_text("{\"nothing\": true}\n")
    assert cli_main(["inspect", str(empty)]) == 1
    with pytest.raises(SystemExit) as e:
        cli_main(["bogus"])
    assert e.value.code == 2
    capsys.readouterr()


def test_cli_replay_and_demo(tmp_path, capsys):
    out = tmp_path / "r.html"
    assert cli_main(["replay", str(CLAUDE), str(CLEAN), "-o", str(out)]) == 0
    assert out.exists() and out.stat().st_size > 50_000
    demo = tmp_path / "demo.html"
    assert cli_main(["demo", "-o", str(demo)]) == 0
    html = demo.read_text()
    for canary in ALL_CANARIES:
        assert canary not in html
    assert "codex_secret_touch.jsonl" in html
    capsys.readouterr()


def test_cli_module_entrypoint_subprocess(tmp_path):
    out = tmp_path / "d.html"
    p = subprocess.run([sys.executable, "-m", "tracekeel.cli", "demo", "-o", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    p2 = subprocess.run([sys.executable, "-m", "tracekeel", "inspect", str(CODEX), "--fail-on", "high"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert p2.returncode == 3


def test_cli_discover(tmp_path, capsys):
    proj = tmp_path / ".claude" / "projects" / "-repo"
    proj.mkdir(parents=True)
    shutil.copy(CLAUDE, proj / "abc.jsonl")
    codex_dir = tmp_path / ".codex" / "sessions" / "2026" / "12" / "14"
    codex_dir.mkdir(parents=True)
    shutil.copy(CODEX, codex_dir / "rollout-2026-12-14T14-30-00-x.jsonl")
    assert cli_main(["discover", "--root", str(tmp_path), "--json"]) == 0
    items = json.loads(capsys.readouterr().out)
    assert {i["vendor_hint"] for i in items} == {"claude-code", "codex"}


# --------------------------------------------------------------------------- MCP

def test_mcp_server_roundtrip():
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "session_report", "arguments": {"path": str(CODEX)}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "session_report", "arguments": {"path": "/nope.jsonl"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "nope"},
    ]
    out = io.StringIO()
    serve(io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n"), out)
    resp = [json.loads(x) for x in out.getvalue().splitlines()]
    assert [r["id"] for r in resp] == [1, 2, 3, 4, 5]
    assert resp[0]["result"]["serverInfo"]["name"] == "tracekeel"
    assert "session_report" in {t["name"] for t in resp[1]["result"]["tools"]}
    text = resp[2]["result"]["content"][0]["text"]
    assert "CRITICAL" in text and STRIPE not in text
    assert resp[3]["result"]["isError"] is True
    assert resp[4]["error"]["code"] == -32601
    assert handle({"jsonrpc": "2.0", "method": "notifications/x"}) is None


# --------------------------------------------------------------------------- JS engine parity

NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("path", [CLAUDE, CODEX, CLEAN, None])
def test_js_engine_parity(path, expanded_codex):
    if path is None:
        path = expanded_codex
    script = (
        "const E=require(process.argv[1]);const fs=require('fs');"
        "const rules=JSON.parse(fs.readFileSync(process.argv[2]));const rc=JSON.parse(fs.readFileSync(process.argv[3]));"
        "process.stdout.write(JSON.stringify(E.analyzeText(fs.readFileSync(process.argv[4],'utf8'),process.argv[5],rc,rules)));"
    )
    data = ROOT / "tracekeel" / "data"
    p = subprocess.run([NODE, "-e", script, str(ROOT / "tracekeel" / "static" / "engine.js"), str(data / "rules.json"),
                        str(data / "ratecard.json"), str(path), path.name], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    js = json.loads(p.stdout)
    py = analyze(parse_file(path))

    def same(a, b, where=""):
        if isinstance(a, float) or isinstance(b, float):
            assert a == pytest.approx(b, abs=2e-5), where
        elif isinstance(a, dict):
            assert set(a) == set(b), where
            for k in a:
                same(a[k], b[k], f"{where}/{k}")
        elif isinstance(a, list):
            assert len(a) == len(b), where
            for i, (x, y) in enumerate(zip(a, b)):
                same(x, y, f"{where}[{i}]")
        else:
            assert a == b, (where, a, b)

    same(py, js)


# --------------------------------------------------------------------------- hygiene

def test_repo_hygiene_forbidden_words_and_no_network_code():
    banned = ["fl" + "eet", "tele" + "matics", "ev " + "charging", "veh" + "icle"]
    net = ["import requests", "urllib.request", "http.client", "socket.socket(", "urlopen("]
    for p in list((ROOT / "tracekeel").rglob("*")) + [ROOT / "README.md", ROOT / "SKILL.md"]:
        if p.is_file() and p.suffix in (".py", ".js", ".css", ".md", ".json"):
            text = p.read_text(encoding="utf-8").lower()
            for w in banned:
                assert w not in text, (p, w)
            if p.suffix == ".py":
                for n in net:
                    assert n not in text, (p, n)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_js_engine_prototype_keys_and_tool_model_secret_redaction():
    """Hostile __proto__/constructor/toString keys and secrets in tool/model fields must not crash or leak."""
    hostile = [
        {"type": "tool_call", "call_id": "toString", "tool": "constructor", "model": "toString",
         "input": {"file_path": "constructor"}, "usage": {"input_tokens": 100, "output_tokens": 50}},
        {"type": "tool_result", "call_id": "toString", "output": "ok"},
        {"type": "tool_call", "call_id": "valueOf", "tool": f"write-{STRIPE}", "model": f"model-{STRIPE}",
         "input": {"file_path": "toString"}, "output": "done", "usage": {"input_tokens": 100, "output_tokens": 20}},
    ]
    raw = "\n".join(json.dumps(r) for r in hostile)
    py = analyze(parse_text(raw, "proto.jsonl"))
    py_blob = json.dumps(py)
    assert STRIPE not in py_blob
    assert "[REDACTED:" in py_blob

    script = (
        "const E=require(process.argv[1]);const fs=require('fs');"
        "const rules=JSON.parse(fs.readFileSync(process.argv[2]));const rc=JSON.parse(fs.readFileSync(process.argv[3]));"
        "const raw=fs.readFileSync(0,'utf8');"
        "process.stdout.write(JSON.stringify(E.analyzeText(raw,'proto.jsonl',rc,rules)));"
    )
    data = ROOT / "tracekeel" / "data"
    p = subprocess.run([NODE, "-e", script, str(ROOT / "tracekeel" / "static" / "engine.js"), str(data / "rules.json"),
                        str(data / "ratecard.json")], input=raw, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert STRIPE not in p.stdout
    js = json.loads(p.stdout)
    assert js["kpis"]["events" if "events" in js["kpis"] else "tool_calls"] == py["kpis"]["tool_calls"]
    assert js["session"]["models"] == py["session"]["models"]


def test_ci_gate_redacts_secret_in_filename_and_sanitizes_github_output(tmp_path, monkeypatch):
    from tracekeel import ci_gate
    secret_file = tmp_path / f"trace-{STRIPE}.jsonl"
    secret_file.write_text(CLEAN.read_text(encoding="utf-8"), encoding="utf-8")
    gh_out = tmp_path / "gh_output.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    summary = tmp_path / "sum.md"
    rc = ci_gate.main([str(secret_file), "--summary-file", str(summary)])
    assert rc == 0
    md_text = summary.read_text(encoding="utf-8")
    assert STRIPE not in md_text
    assert "[REDACTED:" in md_text
    ci_gate.write_github_outputs(
        {"verdict": "pass", "breaches": 0, "sessions": [], "total_cost_usd": 0.0},
        "safe.md\nINJECTED=evil",
    )
    assert "\nINJECTED=evil" not in gh_out.read_text(encoding="utf-8")
