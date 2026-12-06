// SVG charts: the throughput trace, bar lists, a column chart and sparklines.
// Marks carry series colour; every label uses text tokens.

import { el, svg, niceTicks, axisBits, fmtBits, fmtClock, bindTip, showTip, hideTip, fmtInt } from "./util.js";

export const SERIES = [
  { key: "in", label: "Inbound", color: "#338ced" },
  { key: "out", label: "Outbound", color: "#e76624" },
  { key: "local", label: "Local", color: "#00a888" },
];
const SURFACE = "#141c27";

// ---------- throughput trace ----------

export class TraceChart {
  constructor(box, height = 220) {
    this.box = box;
    this.h = height;
    this.points = [];
    this.hover = -1;
    this.m = { l: 52, r: 10, t: 8, b: 24 };
    this.root = svg("svg", { height, role: "img", tabindex: "0", "aria-label": "Throughput over time" });
    this.gGrid = svg("g");
    this.gX = svg("g");
    this.gSeries = svg("g");
    this.cross = svg("line", { class: "crosshair", visibility: "hidden" });
    this.gDots = svg("g", { visibility: "hidden" });
    this.hit = svg("rect", { fill: "transparent" });
    this.paths = SERIES.map((s) => {
      const area = svg("path", { fill: s.color, "fill-opacity": "0.1", stroke: "none" });
      const line = svg("path", { fill: "none", stroke: s.color, "stroke-width": "2", "stroke-linejoin": "round", "stroke-linecap": "round" });
      const dot = svg("circle", { r: "4", fill: s.color, stroke: SURFACE, "stroke-width": "2" });
      this.gDots.append(dot);
      return { area, line, dot };
    });
    for (const p of [...this.paths].reverse()) this.gSeries.append(p.area);
    for (const p of [...this.paths].reverse()) this.gSeries.append(p.line);
    this.root.append(this.gGrid, this.gX, this.gSeries, this.cross, this.gDots, this.hit);
    box.append(this.root);

    this.hit.addEventListener("pointermove", (e) => this.pointer(e));
    this.hit.addEventListener("pointerleave", () => this.clearHover());
    this.root.addEventListener("keydown", (e) => this.key(e));
    this.root.addEventListener("blur", () => this.clearHover());
    new ResizeObserver(() => this.draw()).observe(box);
  }

  update(points) {
    this.points = points || [];
    this.draw();
    if (this.hover >= 0) this.showHover(this.hover, this.lastPointer);
  }

  geometry() {
    const w = Math.max(200, this.box.clientWidth);
    const { l, r, t, b } = this.m;
    const n = this.points.length;
    const max = Math.max(1, ...this.points.map((p) => Math.max(p.in, p.out, p.local)));
    const { max: top, ticks } = niceTicks(max, 4);
    const pw = w - l - r, ph = this.h - t - b;
    const x = (i) => l + (n <= 1 ? 0 : (i / (n - 1)) * pw);
    const y = (v) => t + ph - (v / top) * ph;
    return { w, l, r, t, b, pw, ph, n, top, ticks, x, y };
  }

  draw() {
    const g = this.geometry();
    this.g = g;
    this.root.setAttribute("width", g.w);
    this.root.setAttribute("viewBox", `0 0 ${g.w} ${this.h}`);

    this.gGrid.replaceChildren();
    for (const v of g.ticks) {
      const yy = Math.round(g.y(v)) + 0.5;
      this.gGrid.append(svg("line", { class: v === 0 ? "baseline" : "gridline", x1: g.l, x2: g.w - g.r, y1: yy, y2: yy }));
      this.gGrid.append(svg("text", { class: "axis-text", x: g.l - 8, y: yy + 4, "text-anchor": "end" }, axisBits(v)));
    }

    this.gX.replaceChildren();
    if (g.n > 1) {
      const span = g.n;
      const step = span <= 70 ? 15 : span <= 130 ? 30 : span <= 310 ? 60 : 120;
      for (let i = 0; i < g.n; i++) {
        const ts = this.points[i].t;
        if (ts % step !== 0) continue;
        const xx = g.x(i);
        if (xx < g.l + 24 || xx > g.w - g.r - 24) continue;
        this.gX.append(svg("text", { class: "axis-text", x: xx, y: this.h - 6, "text-anchor": "middle" }, fmtClock(ts * 1000).slice(0, step >= 60 ? 5 : 8)));
      }
    }

    SERIES.forEach((s, k) => {
      let d = "";
      this.points.forEach((p, i) => { d += (i ? "L" : "M") + g.x(i).toFixed(1) + "," + g.y(p[s.key]).toFixed(1); });
      this.paths[k].line.setAttribute("d", d);
      this.paths[k].area.setAttribute("d", d ? `${d}L${g.x(g.n - 1).toFixed(1)},${g.y(0)}L${g.x(0).toFixed(1)},${g.y(0)}Z` : "");
    });

    this.hit.setAttribute("x", g.l);
    this.hit.setAttribute("y", g.t);
    this.hit.setAttribute("width", g.pw);
    this.hit.setAttribute("height", g.ph);
  }

  pointer(e) {
    const g = this.g;
    if (!g || g.n < 2) return;
    const rect = this.root.getBoundingClientRect();
    const px = e.clientX - rect.left;
    const i = Math.max(0, Math.min(g.n - 1, Math.round(((px - g.l) / g.pw) * (g.n - 1))));
    this.lastPointer = { x: e.clientX, y: e.clientY };
    this.showHover(i, this.lastPointer);
  }

  key(e) {
    const g = this.g;
    if (!g || g.n < 2) return;
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    let i = this.hover < 0 ? g.n - 1 : this.hover;
    if (e.key === "ArrowLeft") i = Math.max(0, i - 1);
    if (e.key === "ArrowRight") i = Math.min(g.n - 1, i + 1);
    if (e.key === "Home") i = 0;
    if (e.key === "End") i = g.n - 1;
    const rect = this.root.getBoundingClientRect();
    this.lastPointer = { x: rect.left + g.x(i), y: rect.top + g.t + 10 };
    this.showHover(i, this.lastPointer);
  }

  showHover(i, at) {
    const g = this.g;
    const p = this.points[i];
    if (!p || !at) return;
    this.hover = i;
    const xx = Math.round(g.x(i)) + 0.5;
    this.cross.setAttribute("x1", xx);
    this.cross.setAttribute("x2", xx);
    this.cross.setAttribute("y1", g.t);
    this.cross.setAttribute("y2", g.t + g.ph);
    this.cross.setAttribute("visibility", "visible");
    SERIES.forEach((s, k) => {
      this.paths[k].dot.setAttribute("cx", g.x(i));
      this.paths[k].dot.setAttribute("cy", g.y(p[s.key]));
    });
    this.gDots.setAttribute("visibility", "visible");
    showTip(at.x, at.y, fmtClock(p.t * 1000), [
      ...SERIES.map((s) => ({ key: s.color, value: fmtBits(p[s.key]), label: s.label })),
      { key: null, value: fmtInt(p.pkts), label: "packets" },
    ]);
  }

  clearHover() {
    this.hover = -1;
    this.cross.setAttribute("visibility", "hidden");
    this.gDots.setAttribute("visibility", "hidden");
    hideTip();
  }
}

// ---------- bar list ----------

/**
 * Horizontal bars, one series. items: [{name, hint, value, display, tip:[title, rows]}]
 */
export function barList(box, items, empty = "Nothing yet") {
  box.replaceChildren();
  if (!items.length) {
    box.append(el("div", { class: "empty-note" }, empty));
    return;
  }
  const max = Math.max(...items.map((i) => i.value), 1);
  for (const it of items) {
    const fill = el("span", { class: "fill", style: { width: `${Math.max(0.4, (it.value / max) * 100)}%` } });
    const row = el("div", { class: "bar-row", tabindex: "0", "aria-label": `${it.name}: ${it.display}` },
      el("span", { class: "name", title: it.name }, it.name, it.hint ? el("span", { class: "hint" }, it.hint) : null),
      el("span", { class: "track" }, fill),
      el("span", { class: "v" }, it.display));
    if (it.tip) bindTip(row, () => it.tip);
    box.append(row);
  }
}

// ---------- column chart ----------

function colPath(x, y, w, h, r) {
  r = Math.min(r, w / 2, h);
  if (h <= 0) return "";
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

/** Vertical columns for an ordered category axis (packet size buckets). */
export function columnChart(box, items, { height = 180, fmt = fmtInt, unit = "packets" } = {}) {
  box.replaceChildren();
  const w = Math.max(220, box.clientWidth || 320);
  const m = { l: 44, r: 6, t: 10, b: 24 };
  const pw = w - m.l - m.r, ph = height - m.t - m.b;
  const total = items.reduce((a, i) => a + i.value, 0);
  const { max, ticks } = niceTicks(Math.max(1, ...items.map((i) => i.value)), 3);
  const root = svg("svg", { width: w, height, viewBox: `0 0 ${w} ${height}`, role: "img", "aria-label": "Packet size distribution" });
  for (const v of ticks) {
    const yy = Math.round(m.t + ph - (v / max) * ph) + 0.5;
    root.append(svg("line", { class: v === 0 ? "baseline" : "gridline", x1: m.l, x2: w - m.r, y1: yy, y2: yy }));
    root.append(svg("text", { class: "axis-text", x: m.l - 8, y: yy + 4, "text-anchor": "end" }, v >= 10000 ? `${+(v / 1000).toFixed(0)}k` : fmtInt(v)));
  }
  const band = pw / items.length;
  const cw = Math.min(24, band * 0.62);
  items.forEach((it, i) => {
    const h = (it.value / max) * ph;
    const x = m.l + band * i + (band - cw) / 2;
    const g = svg("g", { tabindex: "0", "aria-label": `${it.name} bytes: ${fmt(it.value)} ${unit}` });
    g.append(svg("rect", { x: m.l + band * i, y: m.t, width: band, height: ph, fill: "transparent" }));
    const bar = svg("path", { d: colPath(x, m.t + ph - h, cw, h, 4), fill: "#338ced" });
    g.append(bar);
    g.append(svg("text", { class: "axis-text", x: x + cw / 2, y: height - 6, "text-anchor": "middle" }, it.name));
    g.addEventListener("pointerenter", () => bar.setAttribute("fill", "#5aa3f1"));
    g.addEventListener("pointerleave", () => bar.setAttribute("fill", "#338ced"));
    bindTip(g, () => [`${it.name} bytes`, [
      { key: null, value: fmt(it.value), label: unit },
      { key: null, value: total ? `${((it.value / total) * 100).toFixed(1)}%` : "0%", label: "of all packets" },
    ]]);
    root.append(g);
  });
  box.append(root);
}

// ---------- sparkline ----------

/** De-emphasised history line with the current value marked in the accent. */
export function sparkline(values, w = 84, h = 28) {
  const s = svg("svg", { class: "spark", viewBox: `0 0 ${w} ${h}`, "aria-hidden": "true" });
  if (values.length < 2) return s;
  const max = Math.max(...values), min = Math.min(...values);
  const span = max - min || 1;
  const x = (i) => 2 + (i / (values.length - 1)) * (w - 6);
  const y = (v) => h - 3 - ((v - min) / span) * (h - 6);
  let d = "";
  values.forEach((v, i) => { d += (i ? "L" : "M") + x(i).toFixed(1) + "," + y(v).toFixed(1); });
  s.append(svg("path", { d, fill: "none", stroke: "#4a5a70", "stroke-width": "1.5", "stroke-linejoin": "round" }));
  const last = values.length - 1;
  s.append(svg("circle", { cx: x(last), cy: y(values[last]), r: "2.5", fill: "#338ced" }));
  return s;
}
