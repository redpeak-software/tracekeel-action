/* TraceKeel Flight Recorder UI. Renders sanitized reports embedded in the page and
 * analyzes dropped logs locally via TraceKeelEngine. All untrusted text is written
 * with textContent (never innerHTML). The page CSP sets connect-src 'none'. */
(function () {
  "use strict";
  var E = window.TraceKeelEngine;
  function J(id) { return JSON.parse(document.getElementById(id).textContent); }
  var RULES = J("tk-rules"), RATES = J("tk-ratecard"), DATA = J("tk-data");
  var CATS = ["prompt", "message", "read", "search", "edit", "shell", "web", "agent", "plan", "other", "system"];
  var CAT_LABEL = { prompt: "user", message: "assist", read: "read", search: "search", edit: "edit", shell: "shell", web: "web", agent: "agent", plan: "plan", other: "other", system: "system" };
  var FILTERS = [["all", "All", "--fg"], ["secret", "Secret Alerts", "--secret"], ["loop", "Loops", "--loop"], ["error", "Errors", "--error"], ["edit", "File Edits", "--edit"]];
  var S = { reports: DATA.reports || [], cur: 0, filter: "all", sel: 0, playing: false, timer: null, mode: "index", speed: 1 };

  // ------------------------------------------------------------------ dom helpers
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style") el.setAttribute("style", v);
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
  }
  function $(id) { return document.getElementById(id); }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function cssv(name) { return "var(--" + name + ")"; }
  function usd(x) { if (x === null || x === undefined) return "-"; return x >= 100 ? "$" + x.toFixed(0) : x >= 1 ? "$" + x.toFixed(2) : x > 0 ? "$" + x.toFixed(3) : "$0.00"; }
  function fmtN(n) { return n >= 1e6 ? (n / 1e6).toFixed(2) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n); }
  function dur(s) { if (s === null || s === undefined) return "-"; if (s < 60) return s.toFixed(1) + "s"; var m = Math.floor(s / 60); return m + "m " + Math.round(s - m * 60) + "s"; }
  function rel(s) { if (s === null || s === undefined) return "--:--"; var m = Math.floor(s / 60), r = s - m * 60; return "+" + m + ":" + (r < 10 ? "0" : "") + r.toFixed(1); }
  function lat(ms) { return ms === null || ms === undefined ? "-" : ms >= 1000 ? (ms / 1000).toFixed(2) + "s" : Math.round(ms) + "ms"; }
  function toast(msg) { var t = $("toast"); t.textContent = msg; t.className = "on"; clearTimeout(toast.t); toast.t = setTimeout(function () { t.className = ""; }, 3200); }
  function R() { return S.reports[S.cur]; }
  function sevPill(sev) { return h("span", { class: "sev", style: "background:" + cssv(sev) }, sev); }
  function redactedPre(text) {
    var pre = h("pre"), re = /\[REDACTED:[a-z_]+\]/g, last = 0, m;
    while ((m = re.exec(text)) !== null) {
      add(pre, text.slice(last, m.index)); add(pre, h("span", { class: "redact" }, m[0])); last = m.index + m[0].length;
    }
    add(pre, text.slice(last));
    return pre;
  }
  function countUp(el, to, fmt) {
    var t0 = performance.now(), D = 650;
    function step(t) { var p = Math.min(1, (t - t0) / D), e = 1 - Math.pow(1 - p, 3); el.textContent = fmt(to * e); if (p < 1) requestAnimationFrame(step); }
    requestAnimationFrame(step);
  }
  function matches(ev, f) { return f === "all" || ev.flags.indexOf(f) >= 0; }

  // ------------------------------------------------------------------ render
  function renderTabs() {
    var nav = clear($("tabs"));
    S.reports.forEach(function (r, k) {
      var lvl = r.kpis.blast_radius;
      nav.appendChild(h("button", { class: "tab" + (k === S.cur ? " on" : ""), onclick: function () { select(k); } },
        h("span", { class: "dot", style: "background:" + cssv(lvl) + ";box-shadow:0 0 8px " + cssv(lvl) }),
        r.session.source || r.session.id || "session " + (k + 1), h("span", { class: "hint" }, r.session.vendor_label)));
    });
  }
  function renderHero() {
    var r = R(), el = clear($("headline")), text = r.headline;
    var re = /(touched [^,]+? \d+ times?|sent \d+ secret-shaped strings? into an outbound command|pulled \d+ secret values? into its context|ran \d+ destructive commands?)|(retried [^,]+? \d+ times \([^)]*\))/g, last = 0, m;
    while ((m = re.exec(text)) !== null) {
      add(el, text.slice(last, m.index)); add(el, h("span", { class: m[1] ? "hl" : "hw" }, m[0])); last = m.index + m[0].length;
    }
    add(el, text.slice(last));
    var s = r.session, meta = clear($("meta"));
    [["vendor", s.vendor_label], ["model", (s.models || []).join(", ") || "unknown"], ["cwd", s.cwd || "-"], ["started", s.started || "-"],
      ["duration", dur(s.duration_s)], ["events", s.events + (s.parse_errors ? " (" + s.parse_errors + " bad lines skipped)" : "")]].forEach(function (kv) {
      meta.appendChild(h("span", null, kv[0] + ": ", h("b", { style: "color:#aab2c0;font-weight:500" }, kv[1])));
    });
  }
  function renderKpis() {
    var r = R(), k = r.kpis, box = clear($("kpis"));
    function card(label, accent, hot, valFn, to, sub, meter) {
      var v = h("div", { class: "val" }, valFn(0));
      var c = h("div", { class: "kpi" + (hot ? " hot" : ""), style: "--accent:" + accent }, h("div", { class: "lbl" }, label), v, h("div", { class: "sub" }, sub));
      if (meter !== undefined) c.appendChild(h("div", { class: "meter" }, h("i", { style: "width:" + Math.max(2, Math.min(100, meter)) + "%" })));
      box.appendChild(c);
      if (typeof to === "number") countUp(v, to, valFn); else v.textContent = to;
    }
    card("Total cost", cssv("read"), false, usd, k.total_cost_usd, fmtN(k.tokens_total) + " tokens \u00b7 " + k.tool_calls + " tool calls");
    card("Wasted loop cost", cssv("loop"), k.wasted_loop_usd > 0, usd, k.wasted_loop_usd, k.loops ? k.wasted_pct + "% of spend \u00b7 " + k.loops + " loop" + (k.loops > 1 ? "s" : "") : "no token-burn loops", k.wasted_pct);
    card("Secret alerts", cssv("secret"), k.secret_alerts > 0, function (x) { return String(Math.round(x)); }, k.secret_alerts,
      k.critical_alerts ? k.critical_alerts + " CRITICAL \u00b7 values redacted" : (k.secret_alerts ? "values redacted in this report" : "no sensitive touches"));
    card("Blast radius", cssv(k.blast_radius), k.blast_radius === "CRITICAL" || k.blast_radius === "HIGH", String, k.blast_radius,
      "score " + k.blast_score + "/100 \u00b7 " + k.files_modified + " files \u00b7 " + k.destructive + " destructive", k.blast_score);
    var mini = clear($("mini"));
    [["errors", k.errors], ["files modified", k.files_modified], ["outside workspace", k.files_outside], ["duration", dur(r.session.duration_s)],
      ["input", fmtN(r.tokens.input)], ["output", fmtN(r.tokens.output)], ["cache read", fmtN(r.tokens.cache_read)], ["cache write", fmtN(r.tokens.cache_write)]].forEach(function (kv) {
      mini.appendChild(h("span", { class: "chip" }, kv[0] + " ", h("b", null, kv[1])));
    });
  }
  function renderFilters() {
    var r = R(), box = clear($("filters"));
    FILTERS.forEach(function (f) {
      var n = f[0] === "all" ? r.events.length : r.events.filter(function (e) { return matches(e, f[0]); }).length;
      box.appendChild(h("button", { class: "flt" + (S.filter === f[0] ? " on" : ""), style: "--fc:var(" + f[2] + ")", onclick: function () { setFilter(f[0]); } },
        f[1], h("span", { class: "n" }, n)));
    });
  }
  function xOf(ev, n, r) {
    if (S.mode === "time" && r.session.duration_s && ev.rel !== null) return 100 * ev.rel / r.session.duration_s;
    return 100 * ev.i / Math.max(1, n);
  }
  function wOf(ev, n, r) {
    if (S.mode === "time" && r.session.duration_s && ev.rel !== null) return Math.max(0.25, 100 * (ev.lat || 0) / 1000 / r.session.duration_s);
    return Math.max(0.25, 100 / Math.max(1, n) * 0.82);
  }
  function renderTape() {
    var r = R(), tape = clear($("tape")), n = r.events.length;
    var maxCost = Math.max.apply(null, r.events.map(function (e) { return e.cost; }).concat([1e-9]));
    var used = CATS.filter(function (c) { return r.events.some(function (e) { return e.cat === c; }); });
    if (r.loops.length) {
      var lane = h("div", { class: "lane" }, h("div", { class: "ln" }, h("i", { style: "background:var(--loop)" }), "loops"));
      var tr = h("div", { class: "track" });
      r.loops.forEach(function (lp) {
        var a = r.events[lp.start], b = r.events[lp.end], x = xOf(a, n, r), x2 = xOf(b, n, r) + wOf(b, n, r);
        tr.appendChild(h("div", { class: "loopband", style: "left:" + x + "%;width:" + Math.max(1, x2 - x) + "%", title: lp.signature, onclick: function () { pick(lp.start); } },
          lp.id + " \u21bb\u00d7" + lp.repeats + " \u00b7 " + usd(lp.wasted_usd) + " wasted \u00b7 " + lp.signature));
      });
      lane.appendChild(tr); tape.appendChild(lane);
    }
    used.forEach(function (c) {
      var lane = h("div", { class: "lane" }, h("div", { class: "ln" }, h("i", { style: "background:" + cssv(c) }), CAT_LABEL[c] || c));
      var tr = h("div", { class: "track" });
      r.events.forEach(function (ev) {
        if (ev.cat !== c) return;
        var hgt = 6 + Math.round(14 * Math.sqrt(ev.cost / maxCost));
        var cls = "blk" + (ev.error ? " err" : "") + (ev.flags.indexOf("secret") >= 0 ? " sec" : "") + (matches(ev, S.filter) ? "" : " dim") + (ev.i === S.sel ? " sel" : "");
        var b = h("div", { class: cls, "data-i": ev.i, title: "#" + ev.i + " " + ev.title + " \u00b7 " + usd(ev.cost),
          style: "left:" + xOf(ev, n, r) + "%;width:" + wOf(ev, n, r) + "%;height:" + hgt + "px;background:" + cssv(c), onclick: function () { pick(ev.i); } });
        tr.appendChild(b);
        if (ev.flags.indexOf("secret") >= 0) tr.appendChild(h("span", { class: "mark", style: "left:" + (xOf(ev, n, r) + wOf(ev, n, r) / 2) + "%" }, "\u25c6"));
      });
      lane.appendChild(tr); tape.appendChild(lane);
    });
    // cumulative burn curve
    var NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg");
    svg.setAttribute("id", "burn"); svg.setAttribute("viewBox", "0 0 1000 60"); svg.setAttribute("preserveAspectRatio", "none");
    var total = r.kpis.total_cost_usd || 1e-9, acc = 0, pts = ["0,60"], loopSet = {};
    r.loops.forEach(function (lp) { for (var k = lp.start; k <= lp.end; k++) loopSet[k] = 1; });
    var segs = [];
    r.events.forEach(function (ev) {
      var x0 = 10 * xOf(ev, n, r), y0 = 60 - 56 * acc / total; acc += ev.cost;
      var x1 = 10 * (xOf(ev, n, r) + wOf(ev, n, r) / 0.82 * (S.mode === "time" ? 0.82 : 1)), y1 = 60 - 56 * acc / total;
      pts.push(x0.toFixed(1) + "," + y0.toFixed(2), x1.toFixed(1) + "," + y1.toFixed(2));
      if (loopSet[ev.i]) segs.push([x0, y0, x1, y1]);
    });
    pts.push("1000," + (60 - 56 * acc / total).toFixed(2), "1000,60");
    var poly = document.createElementNS(NS, "polygon"); poly.setAttribute("points", pts.join(" ")); poly.setAttribute("fill", "rgba(34,211,238,.10)");
    poly.setAttribute("stroke", "var(--read)"); poly.setAttribute("stroke-width", "1.4"); poly.setAttribute("vector-effect", "non-scaling-stroke");
    svg.appendChild(poly);
    segs.forEach(function (sg) {
      var l = document.createElementNS(NS, "line");
      l.setAttribute("x1", sg[0]); l.setAttribute("y1", sg[1]); l.setAttribute("x2", sg[2]); l.setAttribute("y2", sg[3]);
      l.setAttribute("stroke", "var(--loop)"); l.setAttribute("stroke-width", "3"); l.setAttribute("vector-effect", "non-scaling-stroke");
      svg.appendChild(l);
    });
    var t = document.createElementNS(NS, "title"); t.textContent = "Cumulative spend (orange = loop waste)"; svg.appendChild(t);
    tape.appendChild(svg);
    tape.appendChild(h("div", { class: "axis" }, h("span", null, S.mode === "time" ? "+0:00" : "#0"), h("span", null, "cumulative spend " + usd(r.kpis.total_cost_usd) + " \u00b7 orange = loop waste"),
      h("span", null, S.mode === "time" ? rel(r.session.duration_s) : "#" + (n - 1))));
    tape.appendChild(h("div", { class: "playhead", id: "playhead" }));
    var sc = $("scrub"); sc.max = Math.max(0, n - 1); sc.value = S.sel;
    placePlayhead();
  }
  function placePlayhead() {
    var r = R(), ev = r.events[S.sel], ph = $("playhead");
    if (!ev || !ph) return;
    var tracks = document.querySelector("#tape .track");
    if (!tracks) return;
    var tapeBox = $("tape").getBoundingClientRect(), tb = tracks.getBoundingClientRect();
    var x = tb.left - tapeBox.left + tb.width * (xOf(ev, r.events.length, r) + wOf(ev, r.events.length, r) / 2) / 100;
    ph.style.left = x + "px";
    document.querySelectorAll("#tape .blk.sel").forEach(function (b) { b.classList.remove("sel"); });
    var b = document.querySelector('#tape .blk[data-i="' + S.sel + '"]'); if (b) b.classList.add("sel");
    $("scrub").value = S.sel;
    var spent = 0, sec = 0; for (var k = 0; k <= S.sel; k++) { spent += r.events[k].cost; if (r.events[k].flags.indexOf("secret") >= 0) sec++; }
    var tk = clear($("ticker"));
    add(tk, [S.playing ? "\u25b6 replaying \u00b7 " : "", "event ", h("b", null, S.sel + 1), "/" + r.events.length + " \u00b7 spent ", h("b", null, usd(spent)), " \u00b7 secret events ", h("b", { style: sec ? "color:var(--secret)" : "" }, sec)]);
  }
  function renderList() {
    var r = R(), box = clear($("evlist")), shown = 0;
    r.events.forEach(function (ev) {
      if (!matches(ev, S.filter)) return;
      shown++;
      var badges = h("div", { class: "badges" });
      if (ev.flags.indexOf("secret") >= 0) badges.appendChild(h("span", { class: "bd s" }, "\u25c6 " + (ev.sev || "secret")));
      if (ev.flags.indexOf("loop") >= 0) badges.appendChild(h("span", { class: "bd l" }, "\u21bb loop"));
      if (ev.error) badges.appendChild(h("span", { class: "bd e" }, "\u2715 " + (ev.exit !== null ? "exit " + ev.exit : "error")));
      if (ev.flags.indexOf("edit") >= 0) badges.appendChild(h("span", { class: "bd w" }, "\u270e edit"));
      if (ev.cost > 0) badges.appendChild(h("span", { class: "bd c" }, usd(ev.cost)));
      box.appendChild(h("div", { class: "row" + (ev.i === S.sel ? " sel" : ""), "data-i": ev.i, onclick: function () { pick(ev.i); } },
        h("span", { class: "ix" }, "#" + ev.i), h("span", { class: "tm" }, rel(ev.rel)),
        h("span", { class: "cat", style: "background:" + cssv(ev.cat) }, CAT_LABEL[ev.cat] || ev.cat), h("span", { class: "ti" }, ev.title), badges));
    });
    if (!shown) box.appendChild(h("div", { class: "empty" }, "No events match this filter. ", S.filter === "secret" ? "No secret or sensitive-path touches recorded." : ""));
    $("listcount").textContent = shown + " / " + r.events.length;
  }
  function renderInspector() {
    var r = R(), ev = r.events[S.sel], box = clear($("inspector"));
    if (!ev) { box.appendChild(h("div", { class: "empty" }, "No events.")); return; }
    box.appendChild(h("h3", null, "Inspector", h("span", { class: "hint" }, "\u2190 \u2192 step \u00b7 space play \u00b7 1-5 filters")));
    box.appendChild(h("div", { class: "ins-h" }, h("span", { class: "cat", style: "background:" + cssv(ev.cat) }, CAT_LABEL[ev.cat] || ev.cat),
      h("span", { class: "hint" }, "#" + ev.i + " \u00b7 " + rel(ev.rel)), ev.sev ? sevPill(ev.sev) : null, h("span", { class: "ti" }, ev.title)));
    var tok = ev.tok;
    box.appendChild(h("div", { class: "grid-kv" },
      [["time", ev.t ? ev.t.slice(11, 23) : rel(ev.rel)], ["latency", lat(ev.lat)], ["exit", ev.type === "tool" ? (ev.exit === null ? (ev.error ? "error" : "ok") : String(ev.exit)) : "-"],
        ["cost", ev.cost ? "$" + ev.cost.toFixed(4) : "-"], ["tokens in", fmtN(tok.input)], ["tokens out", fmtN(tok.output)], ["cache read", fmtN(tok.cache_read)], ["model", ev.model || "-"]].map(function (kv) {
        return h("div", { class: "kv" }, h("div", { class: "k" }, kv[0]), h("div", { class: "v" }, kv[1]));
      })));
    r.secrets.filter(function (s) { return s.event === ev.i; }).forEach(function (s) {
      box.appendChild(h("div", { class: "find" }, sevPill(s.severity), " ", h("b", null, s.kind.replace(/_/g, " ")), " \u00b7 ", s.detail,
        s.fp ? h("span", { class: "hint" }, "  fp:" + s.fp) : null,
        s.taint_from !== null ? h("a", { href: "#", style: "color:var(--secret);margin-left:8px", onclick: function (e) { e.preventDefault(); pick(s.taint_from); } }, "\u21b3 taint from #" + s.taint_from) : null));
    });
    r.loops.filter(function (lp) { return ev.i >= lp.start && ev.i <= lp.end; }).forEach(function (lp) {
      box.appendChild(h("div", { class: "find loop" }, h("b", null, lp.id + " token-burn loop"), " \u00b7 ", lp.repeats + "\u00d7 " + lp.signature + " \u00b7 " + usd(lp.wasted_usd) + " wasted over " + lp.wasted_turns + " turns"));
    });
    r.destructive.filter(function (d) { return d.event === ev.i; }).forEach(function (d) {
      box.appendChild(h("div", { class: "find destr" }, sevPill("HIGH"), " ", h("b", null, "destructive: " + d.label)));
    });
    if (ev.paths && ev.paths.length) box.appendChild(h("div", { class: "lbl2" }, "paths"), h("div", { class: "hint" }, ev.paths.join("  \u00b7  ")));
    box.appendChild(h("div", { class: "lbl2" }, h("span", null, ev.type === "tool" ? "input (sanitized)" : "text (sanitized)"), h("span", null, ev.input.length + " chars")));
    box.appendChild(redactedPre(ev.input || "(empty)"));
    if (ev.type === "tool") {
      box.appendChild(h("div", { class: "lbl2" }, h("span", null, "output (sanitized)"), h("span", null, ev.output.length + " chars")));
      box.appendChild(redactedPre(ev.output || "(no output recorded)"));
    }
  }
  function renderBottom() {
    var r = R();
    var tb = clear($("tools")), maxU = Math.max.apply(null, r.tools.map(function (t) { return t.usd; }).concat([1e-9]));
    var tbl = h("table", null, h("tr", null, h("th", null, "tool"), h("th", { class: "num" }, "calls"), h("th", { class: "num" }, "err"), h("th", { class: "num" }, "avg lat"), h("th", { class: "num" }, "tokens"), h("th", { class: "num" }, "cost")));
    r.tools.forEach(function (t) {
      tbl.appendChild(h("tr", null, h("td", null, h("span", { class: "cat", style: "background:" + cssv(t.category) + ";margin-right:6px" }, CAT_LABEL[t.category] || t.category), t.tool,
        h("div", { class: "bar" }, h("i", { style: "width:" + (100 * t.usd / maxU) + "%;background:" + cssv(t.category) }))),
        h("td", { class: "num" }, t.calls), h("td", { class: "num", style: t.errors ? "color:var(--error)" : "" }, t.errors), h("td", { class: "num" }, lat(t.avg_latency_ms)),
        h("td", { class: "num" }, fmtN(t.tokens)), h("td", { class: "num" }, usd(t.usd))));
    });
    tb.appendChild(tbl);
    r.cost_by_model.forEach(function (m) {
      tb.appendChild(h("div", { class: "hint", style: "margin-top:8px" }, m.model + " \u2192 " + m.label + (m.assumed ? " (unknown model, default rate assumed)" : "") + " \u00b7 " + usd(m.usd)));
    });
    tb.appendChild(h("div", { class: "hint", style: "margin-top:8px" }, "Rates: " + (r.rate_card.status || "") + " [" + (r.rate_card.version || "") + "]"));

    var fb = clear($("findings"));
    fb.appendChild(h("div", { class: "find", style: "border-color:" + cssv(r.blast.level) + ";background:#0a0b0e" }, sevPill(r.blast.level), " ", h("b", null, "Blast radius " + r.blast.score + "/100"),
      h("ul", { class: "reasons" }, r.blast.reasons.map(function (x) { return h("li", null, x); }))));
    if (!r.secrets.length && !r.loops.length && !r.destructive.length) fb.appendChild(h("div", { class: "empty ok" }, "\u2713 No secret touches, loops, or destructive commands detected."));
    r.secrets.forEach(function (s) {
      fb.appendChild(h("div", { class: "item", onclick: function () { pick(s.event); } }, h("div", { class: "d" }, sevPill(s.severity), " ", s.detail),
        h("div", { class: "m" }, s.id + " \u00b7 event #" + s.event + " \u00b7 " + s.kind + " \u00b7 " + s.match + (s.taint_from !== null ? " \u00b7 taint from #" + s.taint_from : ""))));
    });
    r.loops.forEach(function (lp) {
      fb.appendChild(h("div", { class: "item", onclick: function () { pick(lp.start); } }, h("div", { class: "d" }, h("span", { class: "sev", style: "background:var(--loop)" }, "LOOP"), " ",
        lp.repeats + "\u00d7 " + lp.signature), h("div", { class: "m" }, lp.id + " \u00b7 #" + lp.start + "\u2013#" + lp.end + " \u00b7 " + usd(lp.wasted_usd) + " wasted \u00b7 " + fmtN(lp.wasted_tokens) +
        " tokens \u00b7 " + lp.wasted_turns + " wasted turns \u00b7 " + lp.identical_failures + " identical failures" + (lp.resolved ? " \u00b7 eventually resolved" : " \u00b7 never resolved")),
        lp.sample_error ? h("div", { class: "m", style: "color:#c7926a" }, lp.sample_error) : null));
    });
    r.destructive.forEach(function (d) {
      fb.appendChild(h("div", { class: "item", onclick: function () { pick(d.event); } }, h("div", { class: "d" }, sevPill("HIGH"), " " + d.label), h("div", { class: "m" }, "event #" + d.event + " \u00b7 " + d.command)));
    });

    var fl = clear($("files"));
    if (!r.files.modified.length) fl.appendChild(h("div", { class: "empty" }, "No files modified."));
    r.files.modified.forEach(function (f) {
      fl.appendChild(h("div", { class: "item", onclick: function () { pick(f.events[0]); } }, h("div", { class: "d" }, h("span", { style: "color:var(--edit)" }, "\u270e "), f.path,
        f.outside ? h("span", { class: "sev", style: "background:var(--HIGH);margin-left:6px" }, "OUTSIDE") : null), h("div", { class: "m" }, f.ops.join("+") + " \u00b7 " + f.count + "\u00d7")));
    });
    if (r.files.read.length) {
      fl.appendChild(h("div", { class: "lbl2" }, "read"));
      r.files.read.forEach(function (f) {
        fl.appendChild(h("div", { class: "item" }, h("div", { class: "d", style: f.sensitive ? "color:var(--secret)" : "color:var(--dim)" }, (f.sensitive ? "\u25c6 " : "\u00b7 ") + f.path + "  \u00d7" + f.count)));
      });
    }
  }
  function renderAll() { renderTabs(); renderHero(); renderKpis(); renderFilters(); renderTape(); renderList(); renderInspector(); renderBottom(); }

  // ------------------------------------------------------------------ interaction
  function select(k) { stop(); S.cur = k; S.filter = "all"; S.sel = defaultSel(); renderAll(); }
  function defaultSel() { return 0; }
  function setFilter(f) {
    S.filter = f; var r = R();
    if (!matches(r.events[S.sel] || { flags: [] }, f)) { var first = r.events.filter(function (e) { return matches(e, f); })[0]; if (first) S.sel = first.i; }
    renderFilters(); renderTape(); renderList(); renderInspector();
  }
  function pick(i) {
    S.sel = Math.max(0, Math.min(R().events.length - 1, i));
    document.querySelectorAll("#evlist .row.sel").forEach(function (x) { x.classList.remove("sel"); });
    var row = document.querySelector('#evlist .row[data-i="' + S.sel + '"]');
    if (row) { row.classList.add("sel"); var box = $("evlist"); if (row.offsetTop < box.scrollTop || row.offsetTop > box.scrollTop + box.clientHeight - 40) box.scrollTop = row.offsetTop - 80; }
    placePlayhead(); renderInspector();
  }
  function step(d) {
    var r = R(), i = S.sel + d;
    while (i >= 0 && i < r.events.length && !matches(r.events[i], S.filter)) i += d;
    if (i >= 0 && i < r.events.length) pick(i); else if (S.playing) stop();
  }
  function play() {
    if (S.playing) { stop(); return; }
    var r = R(); if (S.sel >= r.events.length - 1) S.sel = 0;
    S.playing = true; $("playbtn").textContent = "\u275a\u275a";
    (function tick() {
      if (!S.playing) return;
      var r2 = R(), cur = r2.events[S.sel], nxt = r2.events[S.sel + 1];
      var gap = (S.mode === "time" && cur && nxt && cur.rel !== null && nxt.rel !== null) ? Math.min(1500, Math.max(60, (nxt.rel - cur.rel) * 1000 / 8)) : 260;
      S.timer = setTimeout(function () { step(1); tick(); }, gap / S.speed);
    })();
    placePlayhead();
  }
  function stop() { S.playing = false; clearTimeout(S.timer); var b = $("playbtn"); if (b) b.textContent = "\u25b6"; if (R()) placePlayhead(); }

  function loadFiles(files) {
    var list = Array.prototype.slice.call(files || []);
    if (!list.length) return;
    var pending = list.length, added = 0;
    list.forEach(function (f) {
      var fr = new FileReader();
      fr.onload = function () {
        try {
          var rep = E.analyzeText(String(fr.result), f.name, RATES, RULES);
          if (!rep.events.length) throw new Error("no agent events found");
          S.reports.push(rep); added++;
        } catch (err) { toast("Could not parse " + f.name + ": " + err.message); }
        if (--pending === 0 && added) { select(S.reports.length - 1); toast("Analyzed " + added + " log" + (added > 1 ? "s" : "") + " locally. Nothing was uploaded."); }
      };
      fr.onerror = function () { toast("Could not read " + f.name); pending--; };
      fr.readAsText(f);
    });
  }
  function exportJson() {
    var r = R(), blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
    var a = h("a", { href: URL.createObjectURL(blob), download: "tracekeel-" + (r.session.source || "session").replace(/[^A-Za-z0-9_.-]/g, "_") + ".json" });
    document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  function boot() {
    $("file").addEventListener("change", function (e) { loadFiles(e.target.files); e.target.value = ""; });
    $("export").addEventListener("click", exportJson);
    $("playbtn").addEventListener("click", play);
    $("prevbtn").addEventListener("click", function () { stop(); step(-1); });
    $("nextbtn").addEventListener("click", function () { stop(); step(1); });
    $("firstbtn").addEventListener("click", function () { stop(); pick(0); });
    $("lastbtn").addEventListener("click", function () { stop(); pick(R().events.length - 1); });
    $("speed").addEventListener("change", function (e) { S.speed = parseFloat(e.target.value) || 1; });
    $("mode").addEventListener("change", function (e) { S.mode = e.target.value; renderTape(); });
    $("scrub").addEventListener("input", function (e) { stop(); pick(parseInt(e.target.value, 10)); });
    window.addEventListener("resize", placePlayhead);
    var drop = $("drop"), depth = 0;
    window.addEventListener("dragenter", function (e) { e.preventDefault(); depth++; drop.className = "on"; });
    window.addEventListener("dragover", function (e) { e.preventDefault(); });
    window.addEventListener("dragleave", function (e) { e.preventDefault(); if (--depth <= 0) { depth = 0; drop.className = ""; } });
    window.addEventListener("drop", function (e) { e.preventDefault(); depth = 0; drop.className = ""; loadFiles(e.dataTransfer && e.dataTransfer.files); });
    document.addEventListener("keydown", function (e) {
      if (e.target && /input|select|textarea/i.test(e.target.tagName) && e.target.type !== "range") return;
      if (e.key === "ArrowRight") { stop(); step(1); e.preventDefault(); }
      else if (e.key === "ArrowLeft") { stop(); step(-1); e.preventDefault(); }
      else if (e.key === " ") { play(); e.preventDefault(); }
      else if (e.key === "Home") { stop(); pick(0); }
      else if (e.key === "End") { stop(); pick(R().events.length - 1); }
      else if (/^[1-5]$/.test(e.key)) setFilter(FILTERS[parseInt(e.key, 10) - 1][0]);
    });
    if (!S.reports.length) {
      clear($("headline")).appendChild(document.createTextNode("Drop a Claude Code, Codex, OpenCode, or Antigravity .jsonl transcript anywhere on this page."));
      return;
    }
    S.sel = 0;
    renderAll();
  }
  boot();
})();
