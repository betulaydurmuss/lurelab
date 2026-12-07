// The field journal: chapters, the transcript reader and live arrivals.
"use strict";

(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const SEV = Viz.SEV;
  const ORDER = ["critical", "high", "medium", "low", "info"];
  const ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX"];

  const token = (() => {
    const q = new URLSearchParams(location.search).get("token");
    try {
      if (q) sessionStorage.setItem("lurelab.token", q);
      return q || sessionStorage.getItem("lurelab.token") || "";
    } catch {
      return q || "";
    }
  })();

  const state = { meta: null, summary: null, rules: null, recent: [] };

  async function api(path) {
    const u = new URL(path, location.origin);
    if (token) u.searchParams.set("token", token);
    const r = await fetch(u, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  }

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const n = v => Number(v || 0).toLocaleString("en-GB");
  const time = t => new Date(t).toLocaleTimeString("en-GB");
  const when = t => {
    const d = new Date(t), today = new Date();
    const day = d.toDateString() === today.toDateString() ? "today" : d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short" });
    return `${day}, ${d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;
  };
  const stamp = (sev, big) => `<span class="stamp ${big ? "big" : ""}" data-c="${SEV[sev] || SEV.info}">${esc(sev)}</span>`;
  const tags = ts => (ts || []).map(t => `<span class="tag">${esc(t)}</span>`).join("");
  const hatch = (v, max, color) => `<span class="hatch" data-c="${color || "#1d2733"}" data-w="${Math.max(4, (v / Math.max(1, max)) * 120)}px"></span>`;
  const clip = (s, k) => (s && s.length > k ? s.slice(0, k - 1) + "…" : s || "");

  function hydrate(root) {
    $$("[data-c]", root).forEach(el => el.style.setProperty("--c", el.dataset.c));
    $$("[data-w]", root).forEach(el => { el.style.width = el.dataset.w; });
    return root;
  }

  const empty = text => `<div class="empty">${Viz.sketch()}${esc(text)}</div>`;

  const tip = {
    el: $("#tip"),
    show(ev, html) {
      this.el.innerHTML = html;
      this.el.classList.add("on");
      const r = this.el.getBoundingClientRect();
      let x = ev.clientX + 16, y = ev.clientY + 16;
      if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 16;
      if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 16;
      this.el.style.left = x + "px";
      this.el.style.top = y + "px";
    },
    hide() { this.el.classList.remove("on"); },
  };

  function slip(l) {
    const box = $("#slips");
    const a = document.createElement("a");
    a.className = "slip";
    a.href = `#/session/${l.id}`;
    a.innerHTML = `${stamp(l.verdict.severity)}<b>${esc(l.source)} at the ${esc(l.service)} trap</b><p>${esc(clip(l.first || l.verdict.tags.join(", "), 90))}</p>`;
    hydrate(a);
    box.prepend(a);
    while (box.children.length > 3) box.lastChild.remove();
    setTimeout(() => { a.classList.add("out"); setTimeout(() => a.remove(), 400); }, 7000);
  }

  function rowLine(l, fresh) {
    return `<tr class="go ${fresh ? "fresh" : ""}" data-href="#/session/${l.id}">
      <td class="when">${when(l.start)}</td><td class="tt">${esc(l.source)}</td><td class="svc">${esc(l.service)}</td>
      <td class="tt">${esc(clip(l.first, 70)) || `<span class="dim">${l.logins ? `${l.logins} login${l.logins > 1 ? "s" : ""}` : "said nothing"}</span>`}</td>
      <td>${stamp(l.verdict.severity)}</td><td>${tags(l.verdict.tags)}</td></tr>`;
  }

  function wireRows(root) {
    $$("tr.go", root).forEach(tr => tr.addEventListener("click", () => { location.hash = tr.dataset.href; }));
  }

  const ledgerHead = `<thead><tr><th>When</th><th>Visitor</th><th>Trap</th><th>First move</th><th>Verdict</th><th>Tags</th></tr></thead>`;

  function list(items, color, render = c => esc(c.value)) {
    if (!items?.length) return empty("Nothing written here yet.");
    const max = Math.max(...items.map(c => c.count));
    return `<ol class="list">${items.map(c => `<li><span class="v">${render(c)}</span><span class="n">${hatch(c.count, max, color)}${n(c.count)}</span></li>`).join("")}</ol>`;
  }

  // ---------- chapters ----------
  const pages = {};
  let current = null;

  pages.catch = {
    title: "Today's catch",
    sub: "Everything that wandered into the traps, how often, and what it wanted.",
    render(view) {
      const s = state.summary, by = s.by_severity || {};
      const worst = state.recent.filter(l => ORDER.indexOf(l.verdict.severity) <= 1).slice(0, 6);
      view.innerHTML = `
        <div class="tally">
          <div><span>Visits</span><b>${n(s.sessions)}</b><em>${s.live ? `${s.live} still connected` : "none connected now"}</em></div>
          <div><span>Visitors</span><b>${n(s.sources)}</b><em>distinct addresses</em></div>
          <div><span>Keys tried</span><b>${n(s.logins)}</b><em>${s.passwords.length ? `favourite: <code>${esc(clip(s.passwords[0].value, 14))}</code>` : "-"}</em></div>
          <div><span>Commands</span><b>${n(s.commands)}</b><em>typed into the fake shells</em></div>
          <div><span>Requests</span><b>${n(s.requests)}</b><em>sent to the web trap</em></div>
          <div class="hot"><span>Grave</span><b>${n((by.critical || 0) + (by.high || 0))}</b><em>${by.critical || 0} critical, ${by.high || 0} high</em></div>
        </div>
        <div class="sec cols wide">
          <figure><svg class="chart" id="hours"></svg>
            <figcaption><b>Fig. 1.</b> Visits by hour of the day across the whole journal. The shaded band is midnight to six, when nobody but scripts is awake.</figcaption></figure>
          <div><h3 class="minor">The gravest visits</h3>${worst.length ? `<table class="ledger"><tbody>${worst.map(l => `
            <tr class="go" data-href="#/session/${l.id}"><td>${stamp(l.verdict.severity)}</td><td class="addr">${esc(l.source)}<div class="svc">${esc(l.service)}, ${when(l.start)}</div></td><td>${tags(l.verdict.tags)}</td></tr>`).join("")}</tbody></table>` : empty("No grave visits yet.")}</div>
        </div>
        <div class="sec cols two">
          <div><h2>What they wanted <small>tags on sessions</small></h2>${list(s.by_tag.slice(0, 10), "#a4402a")}</div>
          <div><h2>Which door they tried <small>sessions per trap</small></h2>${list(s.by_service, "#2f4b7c")}</div>
        </div>
        <div class="sec"><h2>Latest arrivals <small>written in as they happen</small></h2>
          <table class="ledger" id="arrivals">${ledgerHead}<tbody>${state.recent.slice(0, 10).map(l => rowLine(l)).join("")}</tbody></table></div>`;
      hydrate(view);
      wireRows(view);
      Viz.hours($("#hours"), s.hours, tip);
    },
    live(l) {
      const body = $("#arrivals tbody");
      if (!body) return;
      body.insertAdjacentHTML("afterbegin", rowLine(l, true));
      while (body.children.length > 10) body.lastElementChild.remove();
      hydrate(body);
      wireRows(body);
    },
  };

  pages.web = {
    title: "The web",
    sub: "Each trap holds a sector of the web. Visitors hang where they were caught, the freshest nearest the middle.",
    render(view) {
      const svcs = state.meta.traps.map(t => t.service);
      const fresh = state.recent.slice(0, 12);
      view.innerHTML = `
        <div class="cols narrow">
          <figure class="webwrap"><svg id="web"></svg>
            <figcaption><b>Fig. 2.</b> The last ${state.summary.catches.length} visitors. A cocoon's colour is the gravest thing its visitor tried; when someone new arrives the spider goes out to fetch them.</figcaption>
            <div class="web-legend">${ORDER.map(k => `<span><i data-c="${SEV[k]}"></i>${k}</span>`).join("")}</div>
          </figure>
          <div><h3 class="minor">Freshly caught</h3><table class="ledger" id="fresh"><tbody>${fresh.map(freshRow).join("")}</tbody></table></div>
        </div>`;
      hydrate(view);
      wireRows(view);
      this.web = new Viz.Web($("#web"), [...new Set(svcs)], { tip, onSelect: c => { location.hash = `#/session/${c.id}`; } });
      this.web.set(state.summary.catches);
    },
    live(l) {
      this.web?.catch({ id: l.id, source: l.source, service: l.service, severity: l.verdict.severity, tags: l.verdict.tags, at: l.start });
      const body = $("#fresh tbody");
      if (body) {
        body.insertAdjacentHTML("afterbegin", freshRow(l));
        while (body.children.length > 12) body.lastElementChild.remove();
        hydrate(body);
        wireRows(body);
      }
    },
  };

  function freshRow(l) {
    return `<tr class="go" data-href="#/session/${l.id}"><td>${stamp(l.verdict.severity)}</td><td class="addr">${esc(l.source)}<div class="svc">${esc(l.service)}, ${time(l.start)}</div></td></tr>`;
  }

  pages.book = {
    title: "Visitors' book",
    sub: "Every session, newest first. Open one to read its transcript.",
    service: "", severity: "", q: "",
    async render(view, arg) {
      if (arg) this.q = decodeURIComponent(arg);
      const svcs = [...new Set(state.meta.traps.map(t => t.service))];
      view.innerHTML = `
        <div class="filters">trap:
          ${["", ...svcs].map(s => `<button data-k="service" data-v="${s}" class="${s === this.service ? "on" : ""}">${s || "any"}</button>`).join("")}
          &nbsp; verdict: ${["", ...ORDER].map(s => `<button data-k="severity" data-v="${s}" class="${s === this.severity ? "on" : ""}">${s || "any"}</button>`).join("")}
          &nbsp; <input id="q" placeholder="address, command, tag" value="${esc(this.q)}">
        </div>
        <table class="ledger" id="book">${ledgerHead}<tbody></tbody></table>`;
      $$(".filters button", view).forEach(b => b.addEventListener("click", () => {
        this[b.dataset.k] = b.dataset.v;
        $$(`.filters button[data-k="${b.dataset.k}"]`, view).forEach(x => x.classList.toggle("on", x === b));
        this.load();
      }));
      $("#q").addEventListener("input", e => { this.q = e.target.value.trim(); clearTimeout(this.t); this.t = setTimeout(() => this.load(), 250); });
      await this.load();
    },
    async load() {
      const q = new URLSearchParams({ limit: 300 });
      if (this.service) q.set("service", this.service);
      if (this.severity) q.set("severity", this.severity);
      if (this.q) q.set("q", this.q);
      const rows = await api(`/api/sessions?${q}`);
      const body = $("#book tbody");
      if (!body) return;
      body.innerHTML = rows.length ? rows.map(l => rowLine(l)).join("") : `<tr><td colspan="6">${empty("No visitor matches.")}</td></tr>`;
      hydrate(body);
      wireRows(body);
    },
    live(l) {
      if ((this.service && l.service !== this.service) || (this.severity && l.verdict.severity !== this.severity) || this.q) return;
      const body = $("#book tbody");
      if (!body) return;
      body.insertAdjacentHTML("afterbegin", rowLine(l, true));
      hydrate(body);
      wireRows(body);
    },
  };

  pages.session = {
    title: "Transcript",
    sub: "What one visitor did, line by line, with the journal's notes in the margin.",
    nav: "book",
    async render(view, id) {
      let r;
      try {
        r = await api(`/api/sessions/${encodeURIComponent(id)}`);
      } catch {
        view.innerHTML = `<a class="back" href="#/book">&larr; back to the visitors' book</a>${empty("That page has been torn out.")}`;
        return;
      }
      const notes = r.verdict.notes || [];
      const margin = e => {
        const texts = [e.text, e.path, e.agent].filter(Boolean).map(t => clip(t.trim(), 80));
        return notes.filter(nt => texts.some(t => nt.endsWith(": " + t))).map(nt => nt.split(": ")[0]).join("; ");
      };
      const line = e => {
        switch (e.kind) {
          case "connect": return [`sys`, `connected to the ${r.service} trap from ${r.source}:${r.port}`];
          case "disconnect": return [`sys`, `hung up`];
          case "login": return [`login`, `login  ${e.user || "(blank)"} / ${e.pass || "(blank)"}  ${e.ok ? "→ let in" : "→ refused"}`];
          case "command": return [`cmd`, e.text];
          case "request": return [`req`, `${e.method} ${e.path}${e.agent ? `   ·   ${e.agent}` : ""}${e.text ? `\n${e.text}` : ""}`];
          case "client": return [`login`, `client says ${e.text}`];
          case "upload": return [`cmd`, e.text];
        }
        return [`sys`, e.kind];
      };
      const dur = r.end && !r.end.startsWith("0001") ? `${((new Date(r.end) - new Date(r.start)) / 1000).toFixed(1)}s` : "still connected";
      view.innerHTML = `
        <a class="back" href="#/book">&larr; back to the visitors' book</a>
        <div class="dossier">
          <dl><dt>Visitor</dt><dt>Trap</dt><dt>Arrived</dt><dt>Stayed</dt>
            <dd>${esc(r.source)}:${r.port}</dd><dd>${esc(r.trap)} <span class="svc">(${esc(r.service)})</span></dd><dd>${when(r.start)}</dd><dd>${dur}, ${n(r.bytes)} bytes</dd></dl>
          ${stamp(r.verdict.severity, true)}
        </div>
        <div class="sec"><div class="sheet">${r.events.map((e, i) => {
          const [cls, text] = line(e);
          return `<div class="row"><span class="t">${time(e.at)}</span><span class="l ${cls}${i > r.events.length - 4 ? " typing" : ""}">${esc(text)}</span><span class="m">${esc(margin(e))}</span></div>`;
        }).join("")}</div></div>
        <div class="sec cols two">
          <div><h2>Verdict</h2>${tags(r.verdict.tags) || `<p class="svc">nothing notable</p>`}
            <ul class="list">${notes.map(nt => `<li><span class="v">${esc(nt)}</span><span></span></li>`).join("")}</ul></div>
          <div><h2>Techniques</h2>${r.techniques.length ? `<ul class="list">${r.techniques.map(t => `<li><span class="v"><a href="${esc(t.url || `https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`)}" target="_blank" rel="noopener noreferrer">${esc(t.id)}</a> ${esc(t.name)}</span><span class="svc">${esc(t.tactic)}</span></li>`).join("")}</ul>` : empty("No technique to name.")}</div>
        </div>`;
      hydrate(view);
    },
  };

  pages.credentials = {
    title: "Keys tried at the door",
    sub: "Usernames and passwords offered to the telnet and FTP traps. None of them opens anything real.",
    render(view) {
      const s = state.summary;
      view.innerHTML = `
        <div class="cols two">
          <div><h2>Usernames <small>${n(s.logins)} attempts</small></h2>${list(s.users, "#2f4b7c")}</div>
          <div><h2>Passwords</h2>${list(s.passwords, "#a4402a")}</div>
        </div>
        <div class="sec cols two">
          <div><h2>Pairs, as offered</h2>${list(s.pairs, "#1d2733")}</div>
          <div><h2>SSH clients <small>the version string they sent</small></h2>${list(s.clients, "#4f6b3a")}</div>
        </div>`;
      hydrate(view);
    },
  };

  pages.specimens = {
    title: "Specimens",
    sub: "Payloads visitors tried to fetch or upload, pinned and labelled. Nothing was ever downloaded.",
    render(view) {
      const s = state.summary;
      view.innerHTML = `
        <table class="ledger"><thead><tr><th>When</th><th>Kind</th><th>Specimen</th><th>Visitor</th></tr></thead><tbody>
          ${s.specimens.length ? s.specimens.map(sp => `<tr class="go" data-href="#/session/${sp.session}"><td class="when">${when(sp.at)}</td><td>${stamp(sp.kind === "upload" ? "upload" : "fetch").replace(/data-c="[^"]*"/, `data-c="${sp.kind === "upload" ? "#b7791f" : "#a4402a"}"`)}</td>
            <td class="tt">${esc(sp.what)}</td><td class="tt">${esc(sp.source)}</td></tr>`).join("") : `<tr><td colspan="4">${empty("No specimens collected yet.")}</td></tr>`}
        </tbody></table>
        <div class="sec cols two">
          <div><h2>Commands most typed</h2>${list(s.cmds.slice(0, 14), "#1d2733", c => esc(clip(c.value, 90)))}</div>
          <div><h2>Requests most made</h2>${list(s.paths.slice(0, 14), "#2f4b7c", c => esc(clip(c.value, 90)))}</div>
        </div>`;
      hydrate(view);
      wireRows(view);
    },
  };

  pages.visitors = {
    title: "Who came",
    sub: "Addresses ranked by the gravest thing they tried, then by how often they came back.",
    render(view) {
      const srcs = state.summary.top_sources;
      view.innerHTML = `<table class="ledger"><thead><tr><th>Address</th><th>Verdict</th><th class="num">Visits</th><th>Traps</th><th>Tags</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>
        ${srcs.map(v => `<tr class="go" data-href="#/book/${encodeURIComponent(v.addr)}"><td class="tt">${esc(v.addr)}</td><td>${stamp(v.worst)}</td><td class="num">${v.sessions}</td>
          <td class="svc">${esc(v.services.join(", "))}</td><td>${tags(v.tags.slice(0, 5))}</td><td class="when">${when(v.first)}</td><td class="when">${when(v.last)}</td></tr>`).join("")}</tbody></table>`;
      hydrate(view);
      wireRows(view);
    },
  };

  pages.techniques = {
    title: "Techniques observed",
    sub: "ATT&CK techniques the visitors used against the traps, by tactic.",
    render(view) {
      const hits = new Map(state.summary.techniques.map(t => [t.id, t.count]));
      view.innerHTML = `<div class="matrix">${state.rules.tactics.map(tac => {
        const ts = state.rules.techniques.filter(t => t.tactic === tac);
        return `<div class="tactic"><h3>${esc(tac)}</h3>${ts.map(t => {
          const c = hits.get(t.id) || 0;
          return `<div class="tech ${c ? "hit" : ""}"><span class="id">${esc(t.id)}</span><span class="nm">${esc(t.name.replace(/^[^:]+: /, ""))}</span><span class="ct">${c ? `seen in ${c} session${c > 1 ? "s" : ""}` : "not seen"}</span></div>`;
        }).join("")}</div>`;
      }).join("")}</div>`;
    },
  };

  const trapNotes = {
    telnet: "Asks for a login, refuses twice, lets the third attempt (or a well-known default pair) into a fake shell that answers a few commands and runs none.",
    ssh: "Sends an OpenSSH banner and records the client's version string; the encrypted handshake that follows is read and dropped.",
    http: "An Apache-flavoured server with a login form and a WordPress-looking page; every request is written down, headers and body included.",
    redis: "Speaks enough RESP to answer PING, INFO and CONFIG, so the classic write-a-cron-job attack plays out in full without touching a disk.",
    ftp: "vsFTPd's greeting, anonymous login, and a STOR that is recorded but never receives data.",
  };

  pages.traps = {
    title: "The traps",
    sub: "What is listening, and how each trap keeps a visitor talking.",
    async render(view) {
      const all = await api("/api/sessions?limit=2000");
      const count = {}, last = {};
      for (const l of all) { count[l.trap] = (count[l.trap] || 0) + 1; if (!last[l.trap]) last[l.trap] = l.start; }
      view.innerHTML = `<table class="ledger"><thead><tr><th>Trap</th><th>Speaks</th><th>Listening on</th><th class="num">Sessions</th><th>Last visit</th></tr></thead><tbody>
        ${state.meta.traps.map(t => `<tr><td>${esc(t.name)}</td><td class="svc">${esc(t.service)}</td><td class="tt">${esc(t.addr)}</td><td class="num">${count[t.name] || 0}</td><td class="when">${last[t.name] ? when(last[t.name]) : "-"}</td></tr>`).join("")}
        </tbody></table>
        <div class="sec prose">${[...new Set(state.meta.traps.map(t => t.service))].map(s => `<p><b>${esc(s)}.</b> ${esc(trapNotes[s] || "")}</p>`).join("")}
          <p><b>Limits.</b> A session ends after three minutes, thirty seconds of silence or 64 KB of input, whichever comes first.${state.meta.proxy_protocol ? " PROXY v1 headers are honoured, so the visitor's address is the one the balancer saw." : ""}</p></div>`;
    },
  };

  pages.notes = {
    title: "Notes on method",
    sub: "How the journal is kept, and the rules it keeps itself to.",
    render(view) {
      const m = state.meta;
      view.innerHTML = `
        <div class="cols wide">
          <div class="prose">
            <p>Each trap speaks just enough of its protocol to keep a visitor talking and writes down everything they send. When the visitor leaves, the session is read against a short list of patterns: a download followed by <code>chmod +x</code>, a Redis dump file pointed at a cron directory, a request for <code>/.env</code>, a <code>\${jndi:</code> string. Each pattern names a tag, a severity and an ATT&amp;CK technique; the gravest match becomes the verdict.</p>
            <p><b>Nothing a visitor types is executed, and nothing they ask for is fetched.</b> The shells are tables of canned answers; <code>wget</code> always fails to resolve; Redis never writes a file; FTP never opens a data channel.</p>
            <p>The traps listen on loopback unless started with <code>-allow-remote</code>. Real exposure belongs on an isolated, disposable host you control.${m.mode === "demo" ? " This journal is in demo mode: the visitors are scripts in this same process announcing documentation addresses (RFC 5737) through PROXY headers." : ""}</p>
          </div>
          <div><h3 class="minor">This journal</h3><table class="ledger"><tbody>
            <tr><td class="dim">version</td><td class="tt">${esc(m.version)}</td></tr><tr><td class="dim">mode</td><td class="tt">${esc(m.mode)}</td></tr>
            <tr><td class="dim">opened</td><td class="tt">${when(m.started)}</td></tr><tr><td class="dim">log</td><td class="tt">${esc(m.log || "memory only")}</td></tr>
            <tr><td class="dim">PROXY headers</td><td class="tt">${m.proxy_protocol ? "honoured" : "ignored"}</td></tr></tbody></table></div>
        </div>
        <div class="sec"><h2>The patterns</h2><table class="ledger"><thead><tr><th>Tag</th><th>Verdict</th><th>Technique</th><th>What it means</th></tr></thead><tbody>
          ${state.rules.rules.map(r => `<tr><td class="tt">${esc(r.tag)}</td><td>${stamp(r.severity)}</td><td class="tt">${esc(r.technique || "-")}</td><td>${esc(r.describe)}</td></tr>`).join("")}
          <tr><td class="tt">brute-force</td><td>${stamp("medium")}</td><td class="tt">T1110.001</td><td>Three or more logins in one session.</td></tr>
          <tr><td class="tt">foothold</td><td>${stamp("medium")}</td><td class="tt">T1078</td><td>A login the trap accepted, opening its fake shell.</td></tr>
        </tbody></table></div>`;
      hydrate(view);
    },
  };

  // ---------- routing ----------
  async function render() {
    const [, name = "catch", ...rest] = location.hash.replace(/^#/, "").split("/");
    const page = pages[name] || pages.catch;
    tip.hide();
    current = page;
    const nav = page.nav || (pages[name] ? name : "catch");
    $$(".toc a").forEach(a => a.classList.toggle("active", a.dataset.page === nav));
    const idx = $$(".toc a").findIndex(a => a.dataset.page === nav);
    $("#page-title").textContent = page.title;
    $("#page-sub").textContent = page.sub;
    $("#folio-page").textContent = `chapter ${ROMAN[idx] || "-"}`;
    document.title = `${page.title} · lurelab`;
    const view = $("#view");
    view.style.animation = "none";
    view.offsetHeight;
    view.style.animation = "";
    await page.render(view, rest.join("/"));
  }

  let refreshing = 0;
  function refresh() {
    if (refreshing) return;
    refreshing = setTimeout(async () => {
      refreshing = 0;
      try { state.summary = await api("/api/summary"); } catch { /* next arrival retries */ }
      chrome();
    }, 1500);
  }

  function chrome() {
    const s = state.summary;
    $("#toc-live").textContent = s.live ? `${s.live} at the door` : "";
    $("#colophon").textContent = `${state.meta.mode} · ${state.meta.traps.length} traps · ${n(s.sessions)} sessions`;
  }

  function connect() {
    const st = $("#status");
    const url = new URL("/api/stream", location.origin);
    if (token) url.searchParams.set("token", token);
    const es = new EventSource(url);
    es.addEventListener("hello", () => { st.className = "on"; st.lastElementChild.textContent = "listening"; });
    es.addEventListener("visit-start", () => { refresh(); });
    es.addEventListener("visit-end", ev => {
      const l = JSON.parse(ev.data);
      state.recent.unshift(l);
      state.recent.length = Math.min(state.recent.length, 200);
      if (l.verdict.severity === "critical" || l.verdict.severity === "high") slip(l);
      current?.live?.(l);
      refresh();
    });
    es.onerror = () => { st.className = "off"; st.lastElementChild.textContent = "lost the thread"; };
  }

  async function boot() {
    $("#folio-date").textContent = new Date().toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric" });
    try {
      [state.meta, state.summary, state.rules, state.recent] = await Promise.all([
        api("/api/meta"), api("/api/summary"), api("/api/rules"), api("/api/sessions?limit=200"),
      ]);
    } catch (err) {
      $("#view").innerHTML = empty(String(err.message).includes("401") ? "This journal is locked: open the URL printed by lurelab serve." : String(err.message));
      return;
    }
    chrome();
    window.addEventListener("hashchange", render);
    await render();
    connect();
  }

  boot();
})();
