// Drawings for the field journal: the web, the hour chart, the empty-page
// sketch. Everything is ink on paper: strokes and hatching, no gradients.
"use strict";

window.Viz = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const TAU = Math.PI * 2;
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const INK = "#1d2733";
  const SEV = { critical: "#a4402a", high: "#b7791f", medium: "#2f4b7c", low: "#4f6b3a", info: "#8a8f96" };
  const SIZE = { critical: 9, high: 7.5, medium: 6.5, low: 5.5, info: 4.5 };
  let gid = 0;

  function svg(tag, attrs = {}, parent) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (parent) parent.appendChild(el);
    return el;
  }

  function hatchPattern(defs, color, angle = 45, gap = 4) {
    const id = "h" + (++gid);
    const p = svg("pattern", { id, width: gap, height: gap, patternUnits: "userSpaceOnUse", patternTransform: `rotate(${angle})` }, defs);
    svg("line", { x1: 0, y1: 0, x2: 0, y2: gap, stroke: color, "stroke-width": 1.4 }, p);
    return `url(#${id})`;
  }

  function hash(s) {
    let h = 2166136261;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return (h >>> 0) / 4294967295;
  }

  // ---------- hours ----------
  // 24 hatched bars; the small hours are washed to show when bots work.
  function hours(el, counts, tip) {
    el.replaceChildren();
    const w = el.clientWidth || 700, h = el.clientHeight || 220;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const pad = { l: 30, r: 8, t: 14, b: 26 };
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b, bw = iw / 24;
    const max = Math.max(1, ...counts);
    const defs = svg("defs", {}, el);
    const fill = hatchPattern(defs, INK);
    const night = hatchPattern(defs, "rgba(47,75,124,.18)", -45, 6);
    svg("rect", { x: pad.l, y: pad.t, width: bw * 6, height: ih, fill: night }, el);
    svg("text", { x: pad.l + 6, y: pad.t + 14 }, el).textContent = "small hours";
    svg("line", { x1: pad.l, x2: w - pad.r, y1: pad.t + ih, y2: pad.t + ih, stroke: INK, "stroke-width": 1.5 }, el);
    counts.forEach((v, i) => {
      const bh = (v / max) * (ih - 18);
      const x = pad.l + i * bw + bw * 0.16;
      const r = svg("rect", { x, y: pad.t + ih - bh, width: bw * 0.68, height: bh, fill, stroke: INK, "stroke-width": 1 }, el);
      r.addEventListener("mousemove", ev => tip?.show(ev, `${String(i).padStart(2, "0")}:00 <i>to</i> ${String(i + 1).padStart(2, "0")}:00<br>${v} visit${v === 1 ? "" : "s"}`));
      r.addEventListener("mouseleave", () => tip?.hide());
      if (i % 3 === 0) svg("text", { x: pad.l + i * bw + bw / 2, y: h - 6, "text-anchor": "middle", class: "lab" }, el).textContent = String(i).padStart(2, "0");
    });
    for (const k of [0.5, 1]) {
      const y = pad.t + ih - k * (ih - 18);
      svg("line", { x1: pad.l - 4, x2: pad.l, y1: y, y2: y, stroke: INK }, el);
      svg("text", { x: pad.l - 7, y: y + 4, "text-anchor": "end", class: "lab" }, el).textContent = Math.round(max * k);
    }
  }

  // ---------- the web ----------
  // Each trap owns a sector. Catches hang on its threads; the newest sit
  // closest to the hub. A spider walks out to each new catch.
  class Web {
    constructor(el, services, { tip, onSelect } = {}) {
      this.el = el;
      this.services = services;
      this.tip = tip;
      this.onSelect = onSelect;
      this.catches = [];
      this.nodes = new Map();
      this.size = 760;
      this.build();
    }

    build() {
      const el = this.el, s = this.size, c = s / 2, R = s / 2 - 70;
      this.c = c; this.R = R;
      el.replaceChildren();
      el.setAttribute("viewBox", `0 0 ${s} ${s}`);
      const n = this.services.length * 3;
      this.radials = [];
      const g = svg("g", { fill: "none", stroke: INK, "stroke-linecap": "round" }, el);
      for (let i = 0; i < n; i++) {
        const a = (i / n) * TAU - Math.PI / 2;
        const len = R * (1.03 + 0.06 * hash("r" + i));
        const p = svg("path", { d: `M${c} ${c}L${c + len * Math.cos(a)} ${c + len * Math.sin(a)}`, "stroke-width": 0.9, opacity: 0.75 }, g);
        this.radials.push({ a, len, p });
      }
      // the spiral: sagging segments between neighbouring radials
      let d = "";
      const turns = 15;
      for (let k = 0; k <= turns * n; k++) {
        const i = k % n, a = this.radials[i].a;
        const r = R * (0.1 + 0.9 * (k / (turns * n)));
        const x = c + r * Math.cos(a), y = c + r * Math.sin(a);
        if (k === 0) { d += `M${x} ${y}`; continue; }
        const am = a - Math.PI / n, rm = r * 0.965;
        d += `Q${c + rm * Math.cos(am)} ${c + rm * Math.sin(am)} ${x} ${y}`;
      }
      svg("path", { d, "stroke-width": 0.7, opacity: 0.55 }, g);
      svg("circle", { cx: c, cy: c, r: R * 0.085, fill: "#f3ede1", stroke: INK, "stroke-width": 1 }, el);
      // sector labels, written round the rim
      this.services.forEach((name, si) => {
        const a = ((si * 3 + 1) / n) * TAU - Math.PI / 2;
        const r = R + 44;
        const t = svg("text", { x: c + r * Math.cos(a), y: c + r * Math.sin(a) + 5, "text-anchor": "middle", "font-family": "Palatino Linotype, Georgia, serif", "font-style": "italic", "font-size": 19, fill: INK }, el);
        t.textContent = name;
      });
      this.layer = svg("g", {}, el);
      this.spider = this.drawSpider(el);
    }

    drawSpider(parent) {
      const g = svg("g", { class: "spider" }, parent);
      const body = svg("g", { stroke: INK, "stroke-width": 1.3, fill: "none", "stroke-linecap": "round" }, g);
      for (const s of [-1, 1]) {
        for (let k = 0; k < 4; k++) {
          const a = (-0.9 + k * 0.6) * s;
          svg("path", { d: `M0 0Q${s * 9} ${-6 + k * 4} ${s * 14} ${-9 + k * 7}`, transform: `rotate(${a * 10})` }, body);
        }
      }
      svg("ellipse", { cx: 0, cy: 2, rx: 4.6, ry: 6.4, fill: INK }, g);
      svg("circle", { cx: 0, cy: -5.5, r: 3, fill: INK }, g);
      svg("line", { x1: 0, y1: 8, x2: 0, y2: 8, stroke: INK }, g);
      g.style.transform = `translate(${this.c}px, ${this.c}px)`;
      if (!reduced()) g.style.transition = "transform 1.1s cubic-bezier(.4,.1,.3,1)";
      return g;
    }

    place(catches) {
      const n = this.services.length * 3;
      const bySvc = new Map(this.services.map((s, i) => [s, i]));
      const total = Math.max(catches.length, 1);
      return catches.map((ct, i) => {
        const si = bySvc.get(ct.service) ?? 0;
        const ri = si * 3 + Math.floor(hash(ct.id) * 3);
        const rad = this.radials[ri];
        const r = this.R * (0.16 + 0.8 * Math.sqrt(i / total));
        return { ...ct, ri, x: this.c + r * Math.cos(rad.a), y: this.c + r * Math.sin(rad.a), rot: (rad.a * 180) / Math.PI + 90 };
      });
    }

    set(catches) {
      this.catches = catches;
      const placed = this.place(catches);
      const keep = new Set(placed.map(p => p.id));
      for (const [id, g] of this.nodes) if (!keep.has(id)) { g.remove(); this.nodes.delete(id); }
      for (const p of placed) {
        let g = this.nodes.get(p.id);
        if (!g) {
          g = this.cocoon(p);
          this.nodes.set(p.id, g);
        }
        g.style.transform = `translate(${p.x}px, ${p.y}px) rotate(${p.rot}deg)`;
      }
    }

    cocoon(p) {
      const g = svg("g", { class: "cocoon" }, this.layer);
      if (!reduced()) g.style.transition = "transform .9s cubic-bezier(.3,.1,.3,1)";
      const sz = SIZE[p.severity] || 5;
      svg("ellipse", { cx: 0, cy: 0, rx: sz * 0.7, ry: sz, fill: SEV[p.severity] || SEV.info, stroke: INK, "stroke-width": 1 }, g);
      for (const k of [-0.4, 0.1, 0.55]) {
        svg("path", { d: `M${-sz * 0.72} ${k * sz}Q0 ${k * sz + sz * 0.35} ${sz * 0.72} ${k * sz}`, fill: "none", stroke: "#f3ede1", "stroke-width": 0.9, opacity: 0.85 }, g);
      }
      const hit = svg("circle", { r: sz + 6, fill: "transparent" }, g);
      hit.style.cursor = "pointer";
      hit.addEventListener("mousemove", ev => this.tip?.show(ev, `${p.source} <i>at the</i> ${p.service} <i>trap</i><br>${p.severity}${p.tags?.length ? ` <i>·</i> ${p.tags.join(", ")}` : ""}`));
      hit.addEventListener("mouseleave", () => this.tip?.hide());
      hit.addEventListener("click", () => this.onSelect?.(p));
      return g;
    }

    // catch adds a new arrival at the hub, shakes its thread and sends the
    // spider out to it.
    catch(ct) {
      if (this.nodes.has(ct.id)) return;
      this.set([ct, ...this.catches].slice(0, 72));
      const p = this.place([ct, ...this.catches])[0];
      if (reduced()) return;
      this.shake(p.ri);
      this.spider.style.transform = `translate(${p.x}px, ${p.y}px) rotate(${p.rot}deg)`;
      clearTimeout(this.home);
      this.home = setTimeout(() => { this.spider.style.transform = `translate(${this.c}px, ${this.c}px)`; }, 1800);
    }

    shake(ri) {
      const rad = this.radials[ri], c = this.c, t0 = performance.now();
      const ex = c + rad.len * Math.cos(rad.a), ey = c + rad.len * Math.sin(rad.a);
      const nx = -Math.sin(rad.a), ny = Math.cos(rad.a);
      const frame = t => {
        const k = (t - t0) / 1200;
        if (k >= 1) { rad.p.setAttribute("d", `M${c} ${c}L${ex} ${ey}`); return; }
        const amp = 9 * (1 - k) * Math.sin(k * 30);
        const mx = (c + ex) / 2 + nx * amp, my = (c + ey) / 2 + ny * amp;
        rad.p.setAttribute("d", `M${c} ${c}Q${mx} ${my} ${ex} ${ey}`);
        requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
    }
  }

  function sketch() {
    return `<svg viewBox="0 0 120 80" fill="none" stroke="#8a8f96" stroke-linecap="round"><path d="M60 40L10 6M60 40l50-34M60 40L8 74M60 40l52 34M60 40V2M60 40v38"/><path d="M40 27q20 10 40 0M32 51q28 14 56 0M48 35q12 6 24 0" stroke-dasharray="2 4"/></svg>`;
  }

  return { SEV, hours, Web, sketch };
})();
