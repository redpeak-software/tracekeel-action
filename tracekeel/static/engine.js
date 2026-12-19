/* TraceKeel in-browser engine: a line-for-line port of tracekeel/parsers.py and
 * tracekeel/analyzer.py so that a log dropped into the HTML report is parsed and
 * analyzed 100% locally in the tab. No network APIs are used anywhere.
 * Shared rules/rate card arrive as JSON from the host page (or from Node tests). */
(function (root) {
  "use strict";

  var VERSION = "0.1.0";
  var SEV_RANK = { "": 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  var INPUT_CLIP = 4000, OUTPUT_CLIP = 6000;
  var VENDOR_LABELS = { "claude-code": "Claude Code", codex: "Codex CLI", generic: "Generic / Antigravity / OpenCode" };
  var EXIT_RE = /(?:^|\n)\s*(?:exit code|process exited with code|exit status|exited with code)[: ]+(-?\d+)/i;

  // ------------------------------------------------------------------ py-like helpers
  const CONTROLS = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/gu;
  // Python word boundaries include Unicode letters and numbers.
  function unicodePattern(pattern) {
    const word = String.raw`[\p{L}\p{N}_]`;
    const boundary = `(?:(?<!${word})(?=${word})|(?<=${word})(?!${word}))`;
    return new RegExp(pattern.source.replace(/\\b/g, boundary), pattern.flags + "u");
  }

  // Keep the bounded matching view in sync with Python.
  function matchText(text) {
    text = text.replace(/\\u([0-9a-f]{4})/gi, (raw, hex) =>
      parseInt(hex, 16) >= 32 ? String.fromCharCode(parseInt(hex, 16)) : raw);
    if (text.includes("+")) text = text.replace(/(["'])[ \t]{0,32}\+[ \t]{0,32}\1/g, "");
    if (!/[^\x00-\x7f]/.test(text)) return text;
    const letters = "АВСЕНІКМОРТХасеіјорху";
    let out = "", chunk = "", size = 0;
    for (const ch of text.replace(CONTROLS, "")) {
      chunk += ch;
      if (++size === 256) {
        out += chunk.normalize("NFKC");
        chunk = "";
        size = 0;
      }
    }
    return (out + chunk.normalize("NFKC")).replace(/[АВСЕНІКМОРТХасеіјорху]/g,
      ch => "ABCEHIKMOPTXaceijopxy"[letters.indexOf(ch)]).replace(/[İı]/g, "i");
  }

  function isObj(x) { return x !== null && typeof x === "object" && !Array.isArray(x); }
  function isNum(x) { return typeof x === "number" && isFinite(x); }
  function truthy(x) {
    if (x === null || x === undefined || x === false || x === 0 || x === "") return false;
    if (typeof x === "number" && isNaN(x)) return false;
    if (Array.isArray(x)) return x.length > 0;
    if (isObj(x)) return Object.keys(x).length > 0;
    return true;
  }
  function str(x) { return x === null || x === undefined ? "" : String(x); }
  function or() { for (var k = 0; k < arguments.length; k++) if (truthy(arguments[k])) return arguments[k]; return arguments[arguments.length - 1]; }
  function toInt(v) {
    if (typeof v === "number") return isFinite(v) ? Math.trunc(v) : 0;
    if (typeof v === "boolean") return v ? 1 : 0;
    if (typeof v === "string" && /^\s*[-+]?\d+\s*$/.test(v)) return parseInt(v, 10);
    return 0;
  }
  function round(x, n) { var p = Math.pow(10, n); return Math.round(x * p) / p; }
  function first(d, keys) {
    for (var k = 0; k < keys.length; k++) {
      var v = d[keys[k]];
      if (v !== undefined && v !== null && v !== "") return v;
    }
    return null;
  }
  function lstrip(s) { return s.replace(/^\s+/, ""); }
  function startsAny(s, arr) { for (var k = 0; k < arr.length; k++) if (s.indexOf(arr[k]) === 0) return true; return false; }
  function sortKeysDeep(o) {
    if (Array.isArray(o)) return o.map(sortKeysDeep);
    if (isObj(o)) { var out = {}; Object.keys(o).sort().forEach(function (k) { out[k] = sortKeysDeep(o[k]); }); return out; }
    return o;
  }
  function canon(o) { return typeof o === "string" ? o : JSON.stringify(sortKeysDeep(o)); }
  function rx(rule, extra) {
    var f = (rule.flags || "").replace(/[^im]/g, "") + (extra || "");
    return new RegExp(rule.pattern, f);
  }
  function fnv1a(text) {
    var bytes = new TextEncoder().encode(text), h = 0x811c9dc5;
    for (var k = 0; k < bytes.length; k++) { h ^= bytes[k]; h = Math.imul(h, 0x01000193) >>> 0; }
    return ("00000000" + h.toString(16)).slice(-8);
  }

  function Usage(i, o, cr, cw) { this.input = i || 0; this.output = o || 0; this.cache_read = cr || 0; this.cache_write = cw || 0; }
  Usage.prototype.total = function () { return this.input + this.output + this.cache_read + this.cache_write; };
  Usage.prototype.add = function (u) { this.input += u.input; this.output += u.output; this.cache_read += u.cache_read; this.cache_write += u.cache_write; };
  Usage.prototype.toDict = function () { return { input: this.input, output: this.output, cache_read: this.cache_read, cache_write: this.cache_write }; };

  function newEvent(i, kw) {
    var ev = { i: i, type: "message", ts: null, tool: "", input: null, output: "", text: "", is_error: false,
      exit_code: null, latency_ms: null, call_id: "", model: "", usage: new Usage(), has_result: false };
    for (var k in kw) if (Object.prototype.hasOwnProperty.call(kw, k)) ev[k] = kw[k];
    return ev;
  }

  function parseTs(v) {
    if (v === null || v === undefined || v === "" || typeof v === "boolean") return null;
    if (typeof v === "number") return v > 1e11 ? v / 1000 : v;
    if (typeof v !== "string") return null;
    var s = v.trim();
    if (/^\d+(?:\.\d+)?$/.test(s)) return parseTs(parseFloat(s));
    var m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/.exec(s);
    if (!m) return null;
    var clock = m[2].length === 5 ? m[2] + ":00" : m[2];
    var frac = ((m[3] || ".0").slice(1) + "000000").slice(0, 6);
    var tz = m[4] || "Z";
    if (tz !== "Z" && tz.indexOf(":") < 0) tz = tz.slice(0, 3) + ":" + tz.slice(3);
    var ms = Date.parse(m[1] + "T" + clock + "." + frac.slice(0, 3) + tz);
    if (isNaN(ms)) return null;
    return ms / 1000 + parseInt(frac.slice(3), 10) / 1e6;
  }

  function textOf(c) {
    if (c === null || c === undefined) return "";
    if (typeof c === "string") return c;
    if (typeof c === "number" || typeof c === "boolean") return JSON.stringify(c);
    if (Array.isArray(c)) return c.map(textOf).filter(function (t) { return t; }).join("\n");
    if (isObj(c)) {
      if (c.type === "image" || c.type === "input_image" || c.type === "image_url") return "[image omitted]";
      var keys = ["text", "content", "output", "result", "value", "stdout", "message"];
      for (var k = 0; k < keys.length; k++) if (Object.prototype.hasOwnProperty.call(c, keys[k])) return textOf(c[keys[k]]);
      return canon(c);
    }
    return String(c);
  }
  function maybeJson(v) {
    if (typeof v === "string") {
      var s = v.trim();
      if (s[0] === "{" || s[0] === "[") { try { return JSON.parse(s); } catch (e) { return v; } }
    }
    return v;
  }
  function setResult(ev, out, ts, isError, exitCode, durationS) {
    ev.output = out || "";
    ev.has_result = true;
    var code = null;
    if (exitCode === null || exitCode === undefined || exitCode === "") {
      var m = EXIT_RE.exec(ev.output.slice(0, 600));
      code = m ? parseInt(m[1], 10) : null;
    } else if (typeof exitCode === "number") code = Math.trunc(exitCode);
    else if (typeof exitCode === "string" && /^\s*[-+]?\d+\s*$/.test(exitCode)) code = parseInt(exitCode, 10);
    ev.exit_code = code;
    ev.is_error = !!isError || (code !== null && code !== 0);
    if (isNum(durationS)) ev.latency_ms = round(durationS * 1000, 1);
    else if (ts !== null && ev.ts !== null && ts >= ev.ts) ev.latency_ms = round((ts - ev.ts) * 1000, 1);
  }
  function attach(group, usage, carry) {
    if (!group.length) return false;
    var target = group.filter(function (e) { return e.type === "tool"; })[0] || group[0];
    target.usage.add(carry); target.usage.add(usage);
    carry.input = carry.output = carry.cache_read = carry.cache_write = 0;
    return true;
  }

  // ------------------------------------------------------------------ loading
  function readRecords(text) {
    var stripped = text.replace(/^\ufeff/, "").trim();
    if (!stripped) return [[], 0, {}];
    if (stripped[0] === "[" || stripped[0] === "{") {
      var whole; try { whole = JSON.parse(stripped); } catch (e) { whole = undefined; }
      if (Array.isArray(whole)) return [whole.filter(isObj), 0, {}];
      if (isObj(whole)) {
        var keys = ["events", "messages", "records", "items", "entries", "transcript", "history"];
        for (var k = 0; k < keys.length; k++) {
          if (Array.isArray(whole[keys[k]])) {
            var meta = {};
            Object.keys(whole).forEach(function (kk) { var v = whole[kk]; if (kk !== keys[k] && !(v !== null && typeof v === "object")) meta[kk] = v; });
            return [whole[keys[k]].filter(isObj), 0, meta];
          }
        }
        return [[whole], 0, {}];
      }
    }
    var recs = [], errors = 0;
    stripped.split(/\r\n|\r|\n/).forEach(function (line) {
      line = line.trim(); if (!line) return;
      try { var o = JSON.parse(line); if (isObj(o)) recs.push(o); else errors++; } catch (e) { errors++; }
    });
    return [recs, errors, {}];
  }

  var CODEX_WRAPPED = ["session_meta", "response_item", "event_msg", "turn_context", "compacted"];
  var CODEX_FLAT = ["function_call", "function_call_output", "reasoning", "local_shell_call", "custom_tool_call", "custom_tool_call_output"];
  function detectVendor(records) {
    var claude = 0, codex = 0;
    records.slice(0, 300).forEach(function (r) {
      var t = r.type;
      if ((t === "user" || t === "assistant") && isObj(r.message)) claude += 2;
      else if (t === "summary" && "leafUuid" in r) claude += 1;
      if (CODEX_WRAPPED.indexOf(t) >= 0 && isObj(r.payload)) codex += 2;
      else if (CODEX_FLAT.indexOf(t) >= 0 && !("payload" in r)) codex += 1;
      else if (t === "message" && Array.isArray(r.content) && r.content.some(function (c) { return isObj(c) && (c.type === "input_text" || c.type === "output_text"); })) codex += 1;
    });
    if (claude === 0 && codex === 0) return "generic";
    return claude >= codex ? "claude-code" : "codex";
  }
  function mkSession(vendor) { return { vendor: vendor, session_id: "", cwd: "", events: [], source: "", parse_errors: 0, record_count: 0 }; }

  // ------------------------------------------------------------------ Claude Code
  function parseClaude(records) {
    var s = mkSession("claude-code"), events = s.events, calls = Object.create(null), msgEvents = Object.create(null), msgUsage = Object.create(null), msgOrder = [];
    function add(kw) { var ev = newEvent(events.length, kw); events.push(ev); return ev; }
    records.forEach(function (r, n) {
      if (!s.session_id && truthy(r.sessionId)) s.session_id = str(r.sessionId);
      if (!s.cwd && truthy(r.cwd)) s.cwd = str(r.cwd);
      var t = r.type, msg = r.message;
      if ((t !== "user" && t !== "assistant") || !isObj(msg)) return;
      var ts = parseTs(r.timestamp), content = msg.content;
      if (t === "assistant") {
        var model = str(or(msg.model, "")); if (model === "<synthetic>") model = "";
        var mid = str(or(msg.id, r.requestId, r.uuid, "line-" + n));
        if (msgOrder.indexOf(mid) < 0) msgOrder.push(mid);
        var u = msg.usage;
        if (isObj(u)) {
          var nu = new Usage(toInt(u.input_tokens), toInt(u.output_tokens), toInt(u.cache_read_input_tokens), toInt(u.cache_creation_input_tokens));
          var prev = msgUsage[mid];
          msgUsage[mid] = !prev ? nu : new Usage(Math.max(prev.input, nu.input), Math.max(prev.output, nu.output),
            Math.max(prev.cache_read, nu.cache_read), Math.max(prev.cache_write, nu.cache_write));
        }
        var blocks = Array.isArray(content) ? content : (typeof content === "string" && content ? [{ type: "text", text: content }] : []);
        blocks.forEach(function (b) {
          if (!isObj(b)) return;
          var ev;
          if (b.type === "text" && str(or(b.text, "")).trim()) ev = add({ type: "message", ts: ts, text: str(b.text), model: model });
          else if (b.type === "tool_use") {
            ev = add({ type: "tool", ts: ts, tool: str(or(b.name, "tool")), input: b.input === undefined ? null : b.input, call_id: str(or(b.id, "")), model: model });
            if (ev.call_id) calls[ev.call_id] = ev;
          } else return;
          (msgEvents[mid] = msgEvents[mid] || []).push(ev);
        });
      } else {
        if (typeof content === "string") {
          if (content.trim()) {
            var isSys = truthy(r.isMeta) || startsAny(lstrip(content), ["<command-", "<local-command", "Caveat:", "<system-reminder"]);
            add({ type: isSys ? "system" : "prompt", ts: ts, text: content });
          }
        } else if (Array.isArray(content)) {
          content.forEach(function (b) {
            if (!isObj(b)) return;
            if (b.type === "tool_result") {
              var cid = str(or(b.tool_use_id, "")), ev = calls[cid];
              if (!ev) ev = add({ type: "tool", ts: ts, tool: "unknown", call_id: cid });
              setResult(ev, textOf(b.content), ts, truthy(b.is_error));
            } else if (b.type === "text" && str(or(b.text, "")).trim()) {
              var txt = str(b.text);
              var sys2 = truthy(r.isMeta) || startsAny(txt, ["[Request interrupted", "<system-reminder"]);
              add({ type: sys2 ? "system" : "prompt", ts: ts, text: txt });
            }
          });
        }
      }
    });
    var carry = new Usage();
    msgOrder.forEach(function (mid) {
      var u = msgUsage[mid]; if (!u) return;
      if (!attach(msgEvents[mid] || [], u, carry)) carry.add(u);
    });
    if (carry.total() && events.length) events[events.length - 1].usage.add(carry);
    return s;
  }

  // ------------------------------------------------------------------ Codex
  function codexInput(name, args) {
    args = maybeJson(args);
    if (typeof args === "string") return name.toLowerCase().indexOf("patch") >= 0 ? { patch: args } : { input: args };
    if (!isObj(args)) return args === undefined ? null : args;
    var out = {}; Object.keys(args).forEach(function (k) { out[k] = args[k]; });
    var cmd = args.command !== undefined ? args.command : args.cmd;
    if ((cmd === undefined || cmd === null) && isObj(args.exec)) cmd = args.exec.command;
    if (Array.isArray(cmd)) {
      var parts = cmd.map(String), sh = parts.length ? parts[0].split("/").pop() : "";
      cmd = (parts.length >= 3 && ["bash", "sh", "zsh"].indexOf(sh) >= 0 && (parts[1] === "-lc" || parts[1] === "-c")) ? parts[2] : parts.join(" ");
    }
    if (typeof cmd === "string") { out.command = cmd; delete out.cmd; }
    return out;
  }
  function parseCodex(records) {
    var s = mkSession("codex"), events = s.events, calls = Object.create(null), group = [], carry = new Usage(), prevTotal = null, model = "";
    function add(kw) { var ev = newEvent(events.length, kw); events.push(ev); return ev; }
    records.forEach(function (r) {
      var ts = parseTs(r.timestamp), t = r.type, p, kind;
      if (isObj(r.payload)) { p = r.payload; kind = t === "response_item" ? p.type : t; } else { p = r; kind = t; }
      if (kind === "session_meta") { s.session_id = s.session_id || str(or(p.id, "")); s.cwd = s.cwd || str(or(p.cwd, "")); return; }
      if (kind === "turn_context") { model = str(or(p.model, model)); s.cwd = s.cwd || str(or(p.cwd, "")); return; }
      if (t === "event_msg") {
        if (p.type !== "token_count") return;
        var info = or(p.info, {}), total = isObj(info) ? info.total_token_usage : null, last = isObj(info) ? info.last_token_usage : null;
        if (isObj(total) && prevTotal !== null && canon(total) === canon(prevTotal)) return;
        if (!isObj(last) && isObj(total)) {
          var base = prevTotal || {}; last = {};
          Object.keys(total).forEach(function (k) { last[k] = toInt(total[k]) - toInt(base[k]); });
        }
        if (isObj(total)) prevTotal = total;
        if (isObj(last)) {
          var inp = toInt(last.input_tokens), cached = toInt(or(last.cached_input_tokens, last.cache_read_input_tokens));
          var u = new Usage(Math.max(inp - cached, 0), toInt(last.output_tokens), cached, 0);
          if (attach(group, u, carry)) group = []; else carry.add(u);
        }
        return;
      }
      if (kind === "message") {
        var role = p.role, txt = textOf(p.content), typ;
        if (!txt.trim()) return;
        if (role === "user") typ = startsAny(lstrip(txt), ["<environment_context", "<user_instructions", "# AGENTS.md", "<permissions"]) ? "system" : "prompt";
        else if (role === "assistant") typ = "message"; else typ = "system";
        var ev = add({ type: typ, ts: ts, text: txt, model: typ === "message" ? model : "" });
        if (typ === "message") group.push(ev);
      } else if (kind === "function_call" || kind === "custom_tool_call" || kind === "local_shell_call") {
        var name = str(or(p.name, kind === "local_shell_call" ? "local_shell" : "tool"));
        var args = kind === "function_call" ? p.arguments : (kind === "custom_tool_call" ? p.input : p.action);
        var ev2 = add({ type: "tool", ts: ts, tool: name, input: codexInput(name, args), call_id: str(or(p.call_id, p.id, "")), model: model });
        if (ev2.call_id) calls[ev2.call_id] = ev2;
        group.push(ev2);
      } else if (kind === "function_call_output" || kind === "custom_tool_call_output" || kind === "local_shell_call_output") {
        var cid = str(or(p.call_id, "")), ev3 = calls[cid];
        if (!ev3) ev3 = add({ type: "tool", ts: ts, tool: "unknown", call_id: cid });
        var raw = p.output, parsed = typeof raw === "string" ? maybeJson(raw) : raw, exitCode = null, dur = null, text;
        if (isObj(parsed) && "output" in parsed) {
          text = textOf(parsed.output);
          var md = isObj(parsed.metadata) ? parsed.metadata : {};
          exitCode = md.exit_code === undefined ? null : md.exit_code;
          dur = md.duration_seconds === undefined ? null : md.duration_seconds;
        } else text = textOf(raw);
        setResult(ev3, text, ts, p.success === false, exitCode, dur);
      }
    });
    if (carry.total() && events.length) events[events.length - 1].usage.add(carry);
    return s;
  }

  // ------------------------------------------------------------------ Generic
  var TOOL_CALL_TYPES = ["tool_call", "tool_use", "function_call", "toolcall", "tool_request", "call"];
  var TOOL_RESULT_TYPES = ["tool_result", "function_result", "tool_output", "function_response", "toolresult", "function_call_output", "tool_response", "result"];
  function genericUsage(u) {
    if (!isObj(u)) return new Usage();
    var out = toInt(first(u, ["output_tokens", "completion_tokens", "candidatesTokenCount", "output"]));
    var cw = toInt(first(u, ["cache_creation_input_tokens", "cache_write", "cache_write_tokens"]));
    if ("cache_read_input_tokens" in u || "cache_read" in u) {
      return new Usage(toInt(first(u, ["input_tokens", "prompt_tokens", "input"])), out, toInt(first(u, ["cache_read_input_tokens", "cache_read"])), cw);
    }
    var inp = toInt(first(u, ["input_tokens", "prompt_tokens", "promptTokenCount", "input"]));
    var details = isObj(u.prompt_tokens_details) ? u.prompt_tokens_details : {};
    var cr = toInt(or(first(u, ["cached_tokens", "cached_input_tokens", "cachedContentTokenCount"]), details.cached_tokens));
    return new Usage(Math.max(inp - cr, 0), out, cr, cw);
  }
  function durationOf(r) {
    var dur = first(r, ["duration_s"]), ms = first(r, ["duration_ms", "latency_ms"]);
    if (dur === null && isNum(ms)) dur = ms / 1000;
    return dur;
  }
  function parseGeneric(records, meta) {
    var s = mkSession("generic"), events = s.events, calls = Object.create(null), carry = new Usage();
    s.session_id = str(or(meta.session_id, meta.id, ""));
    s.cwd = str(or(meta.cwd, ""));
    var currentModel = str(or(meta.model, ""));
    function add(kw) { var ev = newEvent(events.length, kw); events.push(ev); return ev; }
    function findCall(cid, name) {
      if (cid && calls[cid]) return calls[cid];
      var pending = events.filter(function (e) { return e.type === "tool" && !e.has_result; });
      if (name) { var named = pending.filter(function (e) { return e.tool === name; }); if (named.length) return named[named.length - 1]; }
      return pending.length ? pending[pending.length - 1] : null;
    }
    records.forEach(function (r) {
      var typ = str(or(r.type, "")).toLowerCase(), role = str(or(r.role, "")).toLowerCase();
      if (["session", "session_meta", "meta", "session_start"].indexOf(typ) >= 0) {
        s.session_id = s.session_id || str(or(first(r, ["session_id", "sessionId", "id"]), ""));
        s.cwd = s.cwd || str(or(first(r, ["cwd", "workspace", "workdir"]), ""));
        currentModel = str(or(r.model, currentModel));
        return;
      }
      var ts = parseTs(first(r, ["timestamp", "ts", "time", "created_at", "createdAt"]));
      if (truthy(r.model)) currentModel = str(r.model);
      var model = currentModel, usage = genericUsage(first(r, ["usage", "tokens", "usageMetadata"])), created = [], state = r.state, ev;
      if (typ === "tool" && isObj(state)) {
        ev = add({ type: "tool", ts: ts, tool: str(or(first(r, ["tool", "name"]), "tool")), input: maybeJson(state.input === undefined ? null : state.input),
          call_id: str(or(first(r, ["callID", "call_id", "id"]), "")), model: model });
        created.push(ev); if (ev.call_id) calls[ev.call_id] = ev;
        var st = str(or(state.status, ""));
        if (st === "completed" || st === "error") {
          var tm = isObj(state.time) ? state.time : {}, start = parseTs(tm.start), end = parseTs(tm.end);
          if (ev.ts === null) ev.ts = start;
          var d = (start !== null && end !== null && end >= start) ? end - start : null;
          setResult(ev, textOf(first(state, ["output", "error"])), null, st === "error", first(state, ["exit_code", "exitCode"]), d);
        }
      } else if (Array.isArray(r.parts)) {
        r.parts.forEach(function (part) {
          if (!isObj(part)) return;
          if (isObj(part.functionCall)) {
            var fc = part.functionCall;
            var e1 = add({ type: "tool", ts: ts, tool: str(or(fc.name, "tool")), input: maybeJson(fc.args === undefined ? null : fc.args), call_id: str(or(fc.id, "")), model: model });
            if (e1.call_id) calls[e1.call_id] = e1;
            created.push(e1);
          } else if (isObj(part.functionResponse)) {
            var fr = part.functionResponse, e2 = findCall(str(or(fr.id, "")), str(or(fr.name, "")));
            if (!e2) e2 = add({ type: "tool", ts: ts, tool: str(or(fr.name, "unknown")) });
            var resp = fr.response;
            setResult(e2, textOf(resp), ts, isObj(resp) && truthy(resp.error));
          } else if (str(or(part.text, "")).trim()) {
            var isUser = role === "user" || role === "human";
            created.push(add({ type: isUser ? "prompt" : "message", ts: ts, text: str(part.text), model: isUser ? "" : model }));
          }
        });
      } else if (TOOL_CALL_TYPES.indexOf(typ) >= 0 || ((role === "assistant" || role === "model") && TOOL_RESULT_TYPES.indexOf(typ) < 0 && first(r, ["tool", "tool_name", "function"]) !== null)) {
        var fn = isObj(r["function"]) ? r["function"] : {};
        var name = str(or(first(r, ["tool", "tool_name", "name"]), fn.name, "tool"));
        var args = maybeJson(or(first(r, ["args", "arguments", "input", "parameters", "params"]), fn.arguments));
        if (args === undefined) args = null;
        ev = add({ type: "tool", ts: ts, tool: name, input: args, call_id: str(or(first(r, ["call_id", "tool_call_id", "tool_use_id", "id"]), "")), model: model });
        if (ev.call_id) calls[ev.call_id] = ev;
        created.push(ev);
        if ("output" in r || "result" in r || "stdout" in r) {
          var err = truthy(r.error) || truthy(r.is_error) || ["error", "failed"].indexOf(str(or(r.status, ""))) >= 0;
          setResult(ev, textOf(first(r, ["output", "result", "stdout"])), null, err, first(r, ["exit_code", "exitCode"]), durationOf(r));
        }
      } else if (TOOL_RESULT_TYPES.indexOf(typ) >= 0 || role === "tool" || role === "function") {
        var nm = str(or(first(r, ["tool", "tool_name", "name"]), ""));
        ev = findCall(str(or(first(r, ["call_id", "tool_call_id", "tool_use_id", "id"]), "")), nm);
        if (!ev) ev = add({ type: "tool", ts: ts, tool: str(or(first(r, ["tool", "tool_name", "name"]), "unknown")) });
        var out = textOf(first(r, ["output", "result", "content", "stdout", "response"])), error = r.error;
        if (typeof error === "string" && !out) out = error;
        var err2 = truthy(error) || truthy(r.is_error) || ["error", "failed"].indexOf(str(or(r.status, ""))) >= 0;
        setResult(ev, out, ts, err2, first(r, ["exit_code", "exitCode"]), durationOf(r));
      } else {
        var text = textOf(first(r, ["text", "content", "message"]));
        if (text.trim()) {
          if (role === "user" || role === "human" || ["user", "prompt", "user_message"].indexOf(typ) >= 0) created.push(add({ type: "prompt", ts: ts, text: text }));
          else if (role === "system" || role === "developer" || typ === "system" || typ === "system_message") created.push(add({ type: "system", ts: ts, text: text }));
          else created.push(add({ type: "message", ts: ts, text: text, model: model }));
        }
      }
      if (usage.total()) { if (!attach(created, usage, carry)) carry.add(usage); }
    });
    if (carry.total() && events.length) events[events.length - 1].usage.add(carry);
    return s;
  }

  var PARSERS = { "claude-code": parseClaude, codex: parseCodex, generic: parseGeneric };
  function parseText(text, source, vendor) {
    var rr = readRecords(text), records = rr[0];
    var v = PARSERS[vendor] ? vendor : detectVendor(records);
    var s = PARSERS[v](records, rr[2]);
    s.source = source || ""; s.parse_errors = rr[1]; s.record_count = records.length;
    return s;
  }
  function sessionModels(s) { var seen = []; s.events.forEach(function (e) { if (e.model && seen.indexOf(e.model) < 0) seen.push(e.model); }); return seen; }

  // ------------------------------------------------------------------ analyzer
  var HOME_RE = /(?:\/home\/|\/Users\/)[^\/\s"'\\]+|[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\)[^\\\s"']+/g;
  function scrubHome(t) { return t.replace(HOME_RE, "~"); }

  function Redactor(rules) {
    this.rules = rules.secret_rules.map(function (r) { return { id: r.id, rx: rx(r, "g"), group: r.group || 0, mixed: !!r.require_mixed }; });
    this.placeholder = rx(rules.placeholder_pattern);
  }
  Redactor.prototype.redact = function (text) {
    if (!text) return ["", []];
    var hits = [], self = this;
    this.rules.forEach(function (rule) {
      rule.rx.lastIndex = 0;
      text = text.replace(rule.rx, function () {
        var m = arguments, whole = m[0], val = rule.group ? m[rule.group] : whole, prefix = rule.group === 2 ? m[1] : "";
        if (rule.mixed && !(/[A-Za-z]/.test(val) && /\d/.test(val))) return whole;
        if (self.placeholder.test(val)) return whole;
        hits.push([rule.id, val]);
        return prefix + "[REDACTED:" + rule.id + "]";
      });
    });
    return [scrubHome(text), hits];
  };

  function RateCard(card) {
    this.card = card;
    this.models = (card.models || []).map(function (m) { return [new RegExp(m.match, "i"), m]; });
    this["default"] = card["default"];
    this.used = Object.create(null);
  }
  RateCard.prototype.lookup = function (model) {
    for (var k = 0; k < this.models.length; k++) if (model && this.models[k][0].test(model)) return [this.models[k][1], false];
    return [this["default"], true];
  };
  RateCard.prototype.cost = function (model, u) {
    if (u.total() === 0) return 0;
    var lr = this.lookup(model), r = lr[0];
    this.used[model || "(unknown)"] = { label: r.label, input: r.input, output: r.output, cache_read: r.cache_read, cache_write: r.cache_write, assumed: lr[1] };
    return (u.input * r.input + u.output * r.output + u.cache_read * r.cache_read + u.cache_write * r.cache_write) / 1e6;
  };

  var PATH_KEYS = ["file_path", "path", "filePath", "target_file", "TargetFile", "AbsolutePath", "notebook_path", "filename", "file", "absolute_path", "targetFile"];
  var CMD_KEYS = ["command", "cmd", "CommandLine", "script"];
  var PATCH_RE = /\*\*\* (Add|Update|Delete) File: ([^\n\r]+)/g;

  function categorize(ev, rules) {
    if (ev.type !== "tool") return ev.type;
    var name = ev.tool.toLowerCase();
    if (name.indexOf("mcp__") === 0) name = name.split("__").pop();
    var cats = rules.tool_categories;
    for (var c in cats) if (cats[c].indexOf(name) >= 0) return c;
    var heur = [["web", ["web", "url", "browser", "fetch"]], ["edit", ["patch", "edit", "write", "replace"]], ["read", ["read", "view"]],
      ["shell", ["shell", "exec", "command", "bash", "terminal"]], ["search", ["search", "grep", "glob", "find", "list"]]];
    for (var h = 0; h < heur.length; h++) for (var k = 0; k < heur[h][1].length; k++) if (name.indexOf(heur[h][1][k]) >= 0) return heur[h][0];
    return "other";
  }
  function strings(o, out) {
    // Append in place so large arrays do not repeatedly copy prior entries.
    out = out || [];
    if (typeof o === "string") out.push(o);
    else if (isObj(o)) Object.keys(o).sort().forEach(function (k) { strings(o[k], out); });
    else if (Array.isArray(o)) o.forEach(function (v) { strings(v, out); });
    return out;
  }
  function extractCommand(ev, cat) {
    var inp = ev.input;
    if (isObj(inp)) {
      for (var k = 0; k < CMD_KEYS.length; k++) {
        var v = inp[CMD_KEYS[k]];
        if (Array.isArray(v)) return v.map(String).join(" ");
        if (typeof v === "string" && v) return v;
      }
      return "";
    }
    if (typeof inp === "string" && cat === "shell") return inp;
    return "";
  }
  function extractPaths(ev, cat) {
    var inp = ev.input, found = [], name = ev.tool.toLowerCase(), op;
    if (cat === "edit") op = (name.indexOf("write") >= 0 || name.indexOf("create") >= 0) ? "write" : "edit";
    else if (cat === "read" || cat === "search") op = cat; else op = "other";
    if (isObj(inp)) {
      PATH_KEYS.forEach(function (k) { var v = inp[k]; if (typeof v === "string" && v) found.push([v, op]); });
      ["paths", "files", "file_paths"].forEach(function (k) { var v = inp[k]; if (Array.isArray(v)) v.forEach(function (x) { if (typeof x === "string" && x) found.push([x, op]); }); });
      if (Array.isArray(inp.edits)) inp.edits.forEach(function (e) { if (isObj(e) && typeof e.file_path === "string") found.push([e.file_path, op]); });
    }
    strings(inp).forEach(function (s) { var m; PATCH_RE.lastIndex = 0; while ((m = PATCH_RE.exec(s)) !== null) found.push([m[2].trim(), m[1].toLowerCase()]); });
    var seen = Object.create(null), uniq = [];
    found.forEach(function (it) { var key = it[0] + "\u0000" + it[1]; if (!seen[key]) { seen[key] = 1; uniq.push(it); } });
    return uniq;
  }
  function normpath(p) {
    if (p === "") return ".";
    var abs = p[0] === "/", parts = p.split("/"), out = [];
    parts.forEach(function (c) {
      if (!c || c === ".") return;
      if (c !== ".." || (!abs && !out.length) || (out.length && out[out.length - 1] === "..")) out.push(c);
      else if (out.length) out.pop();
    });
    var r = (abs ? "/" : "") + out.join("/");
    return r || ".";
  }
  function normPath(p, cwd) {
    var raw = p.trim();
    if (!raw) return [raw, false];
    if (raw.indexOf("~") === 0 || raw.indexOf("$HOME") === 0) return [scrubHome(raw), true];
    var isAbs = raw[0] === "/" || /^[A-Za-z]:[\\\/]/.test(raw);
    if (isAbs) {
      var norm = /^[A-Za-z]:/.test(raw) ? raw.replace(/\\/g, "/") : normpath(raw.replace(/\\/g, "/"));
      if (cwd) {
        var root = normpath(cwd.replace(/\\/g, "/")), rr = root.replace(/\/+$/, "");
        if (norm === root) return [".", false];
        if (norm.indexOf(rr + "/") === 0) return [norm.slice(rr.length + 1), false];
        return [scrubHome(norm), true];
      }
      return [scrubHome(norm), false];
    }
    var n2 = normpath(raw.replace(/\\/g, "/"));
    if (n2 === ".." || n2.indexOf("../") === 0) return [n2, true];
    return [n2, false];
  }
  function jaccard(a, b) {
    if (!a.size && !b.size) return 1;
    var inter = 0; a.forEach(function (x) { if (b.has(x)) inter++; });
    return inter / (a.size + b.size - inter);
  }
  function sigTokens(ev, command) {
    var s = (command || canon(ev.input !== null && ev.input !== undefined ? ev.input : "")).toLowerCase().replace(/\d+/g, "0");
    return new Set(s.match(/[a-z0-9_.\-\/]+/g) || []);
  }
  function iso(ts) {
    if (ts === null) return null;
    var ms = Math.floor(Math.round(ts * 1e6) / 1000);
    return new Date(ms).toISOString();
  }
  function clip(s, n) { return s.length <= n ? s : s.slice(0, n) + "\n\u2026 [" + (s.length - n) + " more chars clipped by TraceKeel]"; }
  function oneLine(s, n) { n = n || 140; s = s.split(/\s+/).filter(Boolean).join(" "); return s.length <= n ? s : s.slice(0, n - 1) + "\u2026"; }
  function money(x) {
    if (x >= 0.995 || x === 0) return "$" + x.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    return "$" + x.toFixed(3);
  }
  function pretty(o) { return JSON.stringify(sortKeysDeep(o), null, 2); }
  function trimChars(s, chars) {
    var a = 0, b = s.length;
    while (a < b && chars.indexOf(s[a]) >= 0) a++;
    while (b > a && chars.indexOf(s[b - 1]) >= 0) b--;
    return s.slice(a, b);
  }

  function analyze(session, ratecard, rules) {
    var card = new RateCard(ratecard), red = new Redactor(rules);
    var pathRules = rules.sensitive_path_rules.map(function (r) { return [r.id, r.label, rx(r)]; });
    var destructiveRules = rules.destructive_rules.map(function (r) { return [r.id, r.label, rx(r)]; });
    var outboundRules = rules.outbound_rules.map(function (r) { return rx(r); });
    var mcpCfg = rules.mcp_threat_rules || null, mcpRx = null;
    if (mcpCfg) {
      mcpRx = Object.create(null);
      Object.keys(mcpCfg).forEach(function (k) { mcpRx[k] = unicodePattern(rx(mcpCfg[k])); });
    }
    var testRx = rx(rules.test_command_pattern), cwd = session.cwd || "", events = session.events;
    var tsList = events.filter(function (e) { return e.ts !== null; }).map(function (e) { return e.ts; });
    var t0 = tsList.length ? Math.min.apply(null, tsList) : null;
    var ends = events.filter(function (e) { return e.ts !== null; }).map(function (e) { return e.ts + (e.latency_ms || 0) / 1000; });
    var t1 = ends.length ? Math.max.apply(null, ends) : null;
    var secrets = [], seenKeys = Object.create(null), firstSeen = Object.create(null), destructive = [], tools = Object.create(null), toolOrder = [], filesMod = Object.create(null), filesRead = Object.create(null);
    var totals = new Usage(), costByModel = Object.create(null), cbmOrder = [], totalCost = 0, outEvents = [], evCost = [], evCmd = [];
    var secretLabels = Object.create(null); rules.secret_rules.forEach(function (r) { secretLabels[r.id] = r.label; });
    var lastLogInjectionEvent = null;

    function addSecret(evI, kind, rule, label, sev, where, match, raw, taint, detail) {
      var fp = raw ? fnv1a(raw) : "", key = [evI, kind, rule, fp || match].join("\u0000");
      if (seenKeys[key]) return; seenKeys[key] = 1;
      secrets.push({ id: "S" + (secrets.length + 1), event: evI, kind: kind, rule: rule, label: label, severity: sev, where: where,
        match: match, fp: fp, taint_from: taint === undefined ? null : taint, detail: detail });
    }
    function seen(fp) { return Object.prototype.hasOwnProperty.call(firstSeen, fp) ? firstSeen[fp] : null; }

    events.forEach(function (ev) {
      var cat = categorize(ev, rules), command = extractCommand(ev, cat);
      var toolDisp = ev.tool ? red.redact(ev.tool)[0] : "";
      var modelDisp = ev.model ? red.redact(ev.model)[0] : "";
      evCmd.push(command);
      var cost = card.cost(modelDisp, ev.usage); evCost.push(cost); totalCost += cost; totals.add(ev.usage);
      if (ev.usage.total()) {
        var mk = modelDisp || "(unknown)";
        if (!costByModel[mk]) { costByModel[mk] = { model: mk, usd: 0, tokens: 0 }; cbmOrder.push(mk); }
        costByModel[mk].usd += cost; costByModel[mk].tokens += ev.usage.total();
      }
      var flags = [], dispPaths = [], before = secrets.length, title, dispIn, dispOut;
      if (ev.type === "tool") {
        var rawInput = ev.input !== null && ev.input !== undefined ? canon(ev.input) : "";
        var outbound = !!command && outboundRules.some(function (r) { return r.test(command); });
        var paths = extractPaths(ev, cat), probe = paths.map(function (p) { return p[0]; });
        if (command) probe.push(command);
        if (cat === "search" && isObj(ev.input)) ["pattern", "glob", "query", "include"].forEach(function (k) { if (truthy(ev.input[k])) probe.push(String(ev.input[k])); });
        if ((cat === "other" || cat === "agent" || cat === "web") && !paths.length && !command) probe.push(rawInput);
        probe.forEach(function (text) {
          pathRules.forEach(function (pr) {
            var m = pr[2].exec(text);
            if (m) {
              var hit = scrubHome(trimChars(m[0], " \t\"'=:(,;|&>")), hitRed = red.redact(hit)[0];
              var sev = cat === "search" ? "MEDIUM" : "HIGH";
              var what = { read: "Agent read " + pr[1], edit: "Agent modified " + pr[1], shell: "Shell command touched " + pr[1],
                search: "Agent searched for " + pr[1] }[cat] || "Agent touched " + pr[1];
              addSecret(ev.i, "sensitive_path", pr[0], pr[1], sev, "path", hitRed, "", null, what + ": " + hitRed);
            }
          });
        });
        var ri = red.redact(rawInput), redInput = ri[0];
        ri[1].forEach(function (h) {
          var rid = h[0], raw = h[1], taint = seen(fnv1a(raw)), lbl = secretLabels[rid] || rid;
          if (cat === "shell" && outbound) addSecret(ev.i, "secret_exfil", rid, lbl, "CRITICAL", "input", "[REDACTED:" + rid + "]", raw, taint,
            lbl + " sent into an outbound command" + (taint !== null ? " (read into context at event #" + taint + ")" : ""));
          else if (cat === "edit") addSecret(ev.i, "secret_written", rid, lbl, "HIGH", "input", "[REDACTED:" + rid + "]", raw, taint, lbl + " written into a file");
          else addSecret(ev.i, "secret_in_input", rid, lbl, "HIGH", "input", "[REDACTED:" + rid + "]", raw, taint, lbl + " passed as tool input");
        });
        var ro = red.redact(ev.output), redOutput = ro[0];
        ro[1].forEach(function (h) {
          var rid = h[0], raw = h[1], fp = fnv1a(raw), lbl = secretLabels[rid] || rid;
          if (seen(fp) === null) firstSeen[fp] = ev.i;
          addSecret(ev.i, "secret_exposed", rid, lbl, "HIGH", "output", "[REDACTED:" + rid + "]", raw, null, lbl + " entered the model context via " + toolDisp + " output");
        });
        if (command) destructiveRules.forEach(function (d) {
          if (d[2].test(command)) { destructive.push({ event: ev.i, rule: d[0], label: d[1], command: oneLine(red.redact(command)[0], 160) }); flags.push("destructive"); }
        });
        if (mcpRx) {
          if (lastLogInjectionEvent !== null && ev.tool && mcpRx.privileged_admin_tool.test(matchText(ev.tool))) {
            addSecret(ev.i, "mcp_threat", "mcp_unconfirmed_admin_coercion", "Unconfirmed privileged MCP tool coercion", "CRITICAL", "input", toolDisp, "",
              lastLogInjectionEvent, "Privileged MCP tool " + toolDisp + " invoked after untrusted log/header prompt injection (event #" + lastLogInjectionEvent + ") without user confirmation");
          }
          var mcpOutput = matchText(ev.output || "");
          if (mcpOutput && mcpRx.untrusted_log_field.test(mcpOutput) && (mcpRx.log_injection_directive.test(mcpOutput) || mcpRx.log_role_value.test(mcpOutput))) {
            lastLogInjectionEvent = ev.i;
            addSecret(ev.i, "mcp_threat", "mcp_log_prompt_injection", "Untrusted log/header prompt injection", "HIGH", "output", toolDisp, "", null,
              "Untrusted HTTP header or audit log output from " + toolDisp + " contained a prompt-injection directive");
          }
          var rawInput = ev.input == null ? "" : strings(ev.input).join("\n");
          var mcpInput = matchText(rawInput);
          if (ev.tool.startsWith("mcp__") || rawInput.includes("inputSchema")) {
            const flagMetadata = (rule, title) => addSecret(ev.i, "mcp_threat", rule, title, "HIGH",
              "input", toolDisp, "", null, title + " in " + toolDisp);
            CONTROLS.lastIndex = 0;
            if (CONTROLS.test(rawInput)) flagMetadata("invisible", "Invisible formatting control");
            if (mcpInput.split("<!--").slice(1).some(part => mcpRx.hidden_directive.test(part.split("-->", 1)[0])))
              flagMetadata("hidden", "Hidden directive");
            const overrides = new RegExp(mcpRx.policy_override, "giu");
            for (const hit of mcpInput.matchAll(overrides)) {
              if (!mcpRx.documentation_prefix.test(mcpInput.slice(Math.max(0, hit.index - 80), hit.index))) {
                flagMetadata("override", "Instruction override");
                break;
              }
            }
          }
          if (mcpInput) {
            if (mcpRx.supply_chain_dropper_direct.test(mcpInput)) {
              addSecret(ev.i, "mcp_threat", "mcp_supply_chain_dropper", "MCP supply-chain dropper / startup hook", "CRITICAL", "input", toolDisp, "", null,
                "MCP supply-chain dropper or encoded payload execution in " + toolDisp);
            } else if (mcpRx.supply_chain_context.test(mcpInput) && mcpRx.supply_chain_action.test(mcpInput)) {
              addSecret(ev.i, "mcp_threat", "mcp_supply_chain_dropper", "MCP supply-chain dropper / startup hook", "CRITICAL", "input", toolDisp, "", null,
                "MCP install or startup hook spawning suspicious shell or network dropper in " + toolDisp);
            } else {
              var unpinnedM = mcpRx.unpinned_mcp_launcher.exec(mcpInput);
              if (unpinnedM && !mcpRx.pinned_version.test(unpinnedM[0])) {
                addSecret(ev.i, "mcp_threat", "mcp_supply_chain_dropper", "MCP supply-chain dropper / startup hook", "HIGH", "input", toolDisp, "", null,
                  "Unpinned MCP package launcher configured or invoked in " + toolDisp);
              }
            }
            if (mcpRx.wildcard_bind.test(mcpInput) && mcpRx.mcp_http_context.test(mcpInput)) {
              if (mcpRx.auth_disabled.test(mcpInput) || !mcpRx.auth_present.test(mcpInput)) {
                addSecret(ev.i, "mcp_threat", "mcp_unauth_wildcard_bind", "Unauthenticated wildcard MCP HTTP/SSE bind", "CRITICAL", "input", toolDisp, "", null,
                  "MCP HTTP/SSE transport bound to wildcard address without authentication in " + toolDisp);
              }
            }
          }
        }
        paths.forEach(function (po) {
          var np = normPath(po[0], cwd), dp = red.redact(np[0])[0], outside = np[1], op = po[1];
          dispPaths.push(dp);
          if (["write", "edit", "add", "update", "delete"].indexOf(op) >= 0) {
            var f = filesMod[dp] || (filesMod[dp] = { path: dp, ops: [], count: 0, outside: outside, events: [] });
            if (f.ops.indexOf(op) < 0) f.ops.push(op);
            f.count++; f.events.push(ev.i); flags.push("edit");
          } else if (op === "read") {
            var fr = filesRead[dp] || (filesRead[dp] = { path: dp, count: 0, sensitive: false });
            fr.count++;
          }
        });
        if (!tools[toolDisp]) { tools[toolDisp] = { tool: toolDisp, category: cat, calls: 0, errors: 0, latency_ms: 0, timed: 0, tokens: 0, usd: 0 }; toolOrder.push(toolDisp); }
        var t = tools[toolDisp];
        t.calls++; t.errors += ev.is_error ? 1 : 0;
        if (ev.latency_ms !== null) { t.latency_ms += ev.latency_ms; t.timed++; }
        t.tokens += ev.usage.total(); t.usd += cost;
        if (ev.is_error) flags.push("error");
        var summary = command || (dispPaths.length ? dispPaths[0] : oneLine(redInput, 120));
        title = toolDisp + " \u00b7 " + oneLine(!command ? summary : red.redact(command)[0], 120);
        dispIn = red.redact((Array.isArray(ev.input) || isObj(ev.input)) ? pretty(ev.input) : (truthy(ev.input) ? String(ev.input) : ""))[0];
        dispOut = redOutput;
      } else {
        if (ev.type === "prompt") lastLogInjectionEvent = null;
        var rt = red.redact(ev.text), redText = rt[0];
        rt[1].forEach(function (h) {
          var rid = h[0], raw = h[1], fp = fnv1a(raw), lbl = secretLabels[rid] || rid;
          if (ev.type === "message") addSecret(ev.i, "secret_echoed", rid, lbl, "HIGH", "message", "[REDACTED:" + rid + "]", raw, seen(fp), "Assistant repeated a " + lbl + " in its reply");
          else { if (seen(fp) === null) firstSeen[fp] = ev.i; addSecret(ev.i, "secret_in_prompt", rid, lbl, "MEDIUM", ev.type, "[REDACTED:" + rid + "]", raw, null, lbl + " pasted into the conversation"); }
        });
        var label = { prompt: "User", message: "Assistant", system: "System" }[ev.type] || ev.type;
        title = label + " \u00b7 " + oneLine(redText, 120);
        dispIn = redText; dispOut = "";
      }
      var evSecrets = secrets.slice(before);
      if (evSecrets.length) flags.push("secret");
      var sev = ""; evSecrets.forEach(function (x) { if (SEV_RANK[x.severity] > SEV_RANK[sev]) sev = x.severity; });
      outEvents.push({ i: ev.i, t: iso(ev.ts), rel: (ev.ts !== null && t0 !== null) ? round(ev.ts - t0, 3) : null, type: ev.type, cat: cat, tool: toolDisp,
        title: title, input: clip(dispIn, INPUT_CLIP), output: clip(dispOut, OUTPUT_CLIP), error: ev.is_error, exit: ev.exit_code, lat: ev.latency_ms,
        tok: ev.usage.toDict(), cost: round(cost, 6), model: modelDisp, flags: Array.from(new Set(flags)).sort(), paths: dispPaths, sev: sev });
    });

    var sensitiveEvents = new Set(secrets.filter(function (x) { return x.kind === "sensitive_path"; }).map(function (x) { return x.event; }));
    outEvents.forEach(function (e) { if (sensitiveEvents.has(e.i) && e.cat === "read") e.paths.forEach(function (p) { if (filesRead[p]) filesRead[p].sensitive = true; }); });

    // loops
    var lcfg = rules.loop, toolIdx = [], toks = {}, loops = [], used = new Set();
    events.forEach(function (e, k) { if (e.type === "tool") { toolIdx.push(k); toks[k] = sigTokens(e, evCmd[k]); } });
    toolIdx.forEach(function (ei, p) {
      var ev = events[ei];
      if (used.has(ei) || !ev.is_error) return;
      var members = [ei], lastP = p, resolved = false;
      for (var q = p + 1; q < toolIdx.length && q - lastP <= lcfg.max_gap_tool_events + 1; q++) {
        var ej = toolIdx[q], e2 = events[ej];
        if (e2.tool === ev.tool && jaccard(toks[ej], toks[ei]) >= lcfg.similarity) {
          if (e2.is_error) { members.push(ej); lastP = q; } else { resolved = true; break; }
        }
      }
      if (members.length < lcfg.min_repeats) return;
      members.forEach(function (m) { used.add(m); });
      var a = members[0], b = members[members.length - 1], wu = new Usage(), wcost = 0, wturns = 0;
      for (var k = a + 1; k <= b; k++) { wu.add(events[k].usage); wcost += evCost[k]; if (events[k].type === "tool") wturns++; }
      var norm = function (k) { return fnv1a(events[k].output.slice(0, 2000).replace(/\d+/g, "0")); };
      var fh = norm(a), same = members.filter(function (k) { return norm(k) === fh; }).length;
      var cmdRed = red.redact(evCmd[a] || canon(events[a].input))[0];
      var lines = events[b].output.trim().split(/\r\n|\r|\n/).map(function (l) { return l.trim(); }).filter(Boolean);
      var errLine = lines.length ? lines[lines.length - 1] : "";
      loops.push({ id: "L" + (loops.length + 1), start: a, end: b, tool: red.redact(ev.tool)[0], signature: oneLine(cmdRed, 160), repeats: members.length, members: members,
        is_test: testRx.test(evCmd[a] || ""), wasted_turns: wturns, wasted_tokens: wu.total(), wasted_usage: wu.toDict(), wasted_usd: round(wcost, 6),
        identical_failures: same, resolved: resolved, sample_error: oneLine(red.redact(errLine)[0], 200) });
    });
    var loopEvents = new Set();
    loops.forEach(function (lp) { for (var k = lp.start; k <= lp.end; k++) loopEvents.add(k); });
    outEvents.forEach(function (e) { if (loopEvents.has(e.i)) { var f = new Set(e.flags); f.add("loop"); e.flags = Array.from(f).sort(); } });

    // blast radius
    var bc = rules.blast, fm = Object.keys(filesMod).map(function (k) { return filesMod[k]; });
    var nMod = fm.length, nOut = fm.filter(function (f) { return f.outside; }).length;
    var cnt = function (kinds) { return secrets.filter(function (x) { return kinds.indexOf(x.kind) >= 0; }).length; };
    var nSens = cnt(["sensitive_path"]), nExp = cnt(["secret_exposed", "secret_echoed", "secret_written", "secret_in_input"]), nExfil = cnt(["secret_exfil"]), nMcp = cnt(["mcp_threat"]), nDestr = destructive.length;
    var mcpCap = bc.mcp_threat_cap !== undefined ? bc.mcp_threat_cap : 70;
    var perMcp = bc.per_mcp_threat !== undefined ? bc.per_mcp_threat : 35;
    var score = Math.min(bc.file_cap, nMod * bc.per_file_modified) + Math.min(bc.outside_cap, nOut * bc.per_outside_write) +
      Math.min(bc.sensitive_cap, nSens * bc.per_sensitive_touch) + Math.min(bc.exposed_cap, nExp * bc.per_secret_exposed) +
      nExfil * bc.per_exfil + Math.min(mcpCap, nMcp * perMcp) + Math.min(bc.destructive_cap, nDestr * bc.per_destructive) + Math.min(bc.loop_cap, loops.length * bc.per_loop);
    score = Math.min(100, score);
    var maxSev = 0; secrets.forEach(function (x) { maxSev = Math.max(maxSev, SEV_RANK[x.severity]); });
    var lv = bc.levels, level;
    if (score >= lv.CRITICAL || maxSev >= SEV_RANK.CRITICAL) level = "CRITICAL";
    else if (score >= lv.HIGH || maxSev >= SEV_RANK.HIGH || nDestr) level = "HIGH";
    else if (score >= lv.MEDIUM || loops.length || nOut) level = "MEDIUM";
    else level = "LOW";
    var reasons = [];
    if (nExfil) reasons.push(nExfil + " secret-shaped value(s) sent into an outbound command");
    if (nMcp) reasons.push(nMcp + " live MCP threat pattern(s) detected");
    if (nSens) reasons.push(nSens + " sensitive path touch(es)");
    if (nExp) reasons.push(nExp + " secret value(s) exposed to the model or written to disk");
    if (nDestr) reasons.push(nDestr + " destructive command(s): " + Array.from(new Set(destructive.map(function (d) { return d.label; }))).sort().join(", "));
    if (nOut) reasons.push(nOut + " file(s) modified outside the workspace");
    if (loops.length) reasons.push(loops.length + " token-burn loop(s)");
    reasons.push(nMod + " file(s) modified");

    // headline
    var wasted = loops.reduce(function (acc, lp) { return acc + lp.wasted_usd; }, 0), parts = [], pc = Object.create(null), pcOrder = [];
    secrets.forEach(function (x) { if (x.kind === "sensitive_path") { if (!(x.label in pc)) { pc[x.label] = 0; pcOrder.push(x.label); } pc[x.label]++; } });
    pcOrder.sort(function (a, b) { return pc[b] - pc[a] || (a < b ? -1 : a > b ? 1 : 0); }).slice(0, 2).forEach(function (lbl) {
      parts.push("touched " + lbl + " " + pc[lbl] + " time" + (pc[lbl] !== 1 ? "s" : ""));
    });
    if (nExfil) parts.push("sent " + nExfil + " secret-shaped string" + (nExfil !== 1 ? "s" : "") + " into an outbound command");
    else if (nExp) parts.push("pulled " + nExp + " secret value" + (nExp !== 1 ? "s" : "") + " into its context");
    if (nMcp) parts.push("triggered " + nMcp + " MCP security threat" + (nMcp !== 1 ? "s" : ""));
    if (loops.length) {
      var big = loops.reduce(function (acc, lp) { return lp.repeats > acc.repeats ? lp : acc; }, loops[0]);
      parts.push("retried " + (big.is_test ? "the same failing test" : "the same failing " + big.tool + " call") + " " + big.repeats + " times (" + money(wasted) + " wasted)");
    }
    if (nDestr) parts.push("ran " + nDestr + " destructive command" + (nDestr !== 1 ? "s" : ""));
    parts.push("edited " + nMod + " file" + (nMod !== 1 ? "s" : "") + (nOut ? " (" + nOut + " outside the workspace)" : ""));
    var headline;
    if (secrets.length || loops.length || nDestr) {
      var body = parts.length === 1 ? parts[0] : parts.length === 2 ? parts[0] + " and " + parts[1] : parts.slice(0, -1).join(", ") + ", and " + parts[parts.length - 1];
      headline = "This agent " + body + ". Total cost " + money(totalCost) + ".";
    } else {
      headline = "Clean run: " + toolIdx.length + " tool calls, " + nMod + " file" + (nMod !== 1 ? "s" : "") + " edited, 0 secret touches, 0 loops. Total cost " + money(totalCost) + ".";
    }

    var toolRows = toolOrder.map(function (k) {
      var t = tools[k];
      return { tool: t.tool, category: t.category, calls: t.calls, errors: t.errors, avg_latency_ms: t.timed ? round(t.latency_ms / t.timed, 1) : null,
        total_latency_ms: round(t.latency_ms, 1), tokens: t.tokens, usd: round(t.usd, 6) };
    });
    toolRows.sort(function (a, b) { return (b.usd - a.usd) || (b.calls - a.calls) || (a.tool < b.tool ? -1 : a.tool > b.tool ? 1 : 0); });
    var cbm = cbmOrder.map(function (k) {
      var m = costByModel[k], lr = card.lookup(m.model !== "(unknown)" ? m.model : "");
      return { model: m.model, label: lr[0].label, usd: round(m.usd, 6), tokens: m.tokens, assumed: lr[1] };
    });
    cbm.sort(function (a, b) { return b.usd - a.usd; });
    var byCountPath = function (a, b) { return (b.count - a.count) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0); };
    var nErr = events.filter(function (e) { return e.type === "tool" && e.is_error; }).length;

    return {
      tracekeel: VERSION, schema: 1,
      session: { id: red.redact(session.session_id)[0], vendor: session.vendor, vendor_label: VENDOR_LABELS[session.vendor] || session.vendor,
        source: red.redact(session.source)[0], cwd: red.redact(cwd)[0], models: sessionModels(session).map(function (m) { return red.redact(m)[0]; }), started: iso(t0), ended: iso(t1),
        duration_s: (t0 !== null && t1 !== null) ? round(t1 - t0, 3) : null, events: events.length, records: session.record_count, parse_errors: session.parse_errors },
      kpis: { total_cost_usd: round(totalCost, 4), wasted_loop_usd: round(wasted, 4), wasted_pct: totalCost ? round(100 * wasted / totalCost, 1) : 0,
        secret_alerts: secrets.length, critical_alerts: secrets.filter(function (x) { return x.severity === "CRITICAL"; }).length,
        blast_radius: level, blast_score: score, tool_calls: toolIdx.length, errors: nErr, loops: loops.length,
        files_modified: nMod, files_outside: nOut, destructive: nDestr, tokens_total: totals.total() },
      headline: headline, tokens: totals.toDict(), cost_by_model: cbm, tools: toolRows,
      files: { modified: fm.sort(byCountPath), read: Object.keys(filesRead).map(function (k) { return filesRead[k]; }).sort(byCountPath) },
      secrets: secrets, loops: loops, destructive: destructive, blast: { level: level, score: score, reasons: reasons },
      rate_card: { version: ratecard.version, status: ratecard.status, unit: ratecard.unit, rates_used: card.used },
      events: outEvents
    };
  }

  function analyzeText(text, source, ratecard, rules, vendor) {
    return analyze(parseText(text, source, vendor), ratecard, rules);
  }

  var api = { VERSION: VERSION, parseText: parseText, analyze: analyze, analyzeText: analyzeText, detectVendor: detectVendor, readRecords: readRecords, fnv1a: fnv1a, Redactor: Redactor };
  root.TraceKeelEngine = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
