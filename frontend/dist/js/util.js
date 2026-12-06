// Formatting, DOM helpers, icons, tooltip and toast.

// ---------- numbers ----------

const intFmt = new Intl.NumberFormat("en-US");
const compactFmt = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

export const fmtInt = (n) => intFmt.format(Math.round(n || 0));
export const fmtCompact = (n) => (n < 10000 ? fmtInt(n) : compactFmt.format(n));

function scaled(v, units, base) {
  let i = 0;
  v = v || 0;
  while (Math.abs(v) >= base && i < units.length - 1) { v /= base; i++; }
  const digits = i === 0 ? 0 : v < 10 ? 2 : v < 100 ? 1 : 0;
  return { value: v.toFixed(digits), unit: units[i] };
}

/** Bits per second, decimal units. */
export function bits(bps) { return scaled(bps, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"], 1000); }
export function fmtBits(bps) { const s = bits(bps); return `${s.value} ${s.unit}`; }

/** Bytes, binary units with the familiar Windows labels. */
export function bytes(n) { return scaled(n, ["B", "KB", "MB", "GB", "TB"], 1024); }
export function fmtBytes(n) { const s = bytes(n); return `${s.value} ${s.unit}`; }

/** Axis-friendly bit-rate label: 0, 500 k, 2 M. */
export function axisBits(v) {
  if (v === 0) return "0";
  const u = [["G", 1e9], ["M", 1e6], ["k", 1e3]];
  for (const [s, d] of u) if (v >= d) return `${+(v / d).toFixed(v / d < 10 ? 1 : 0)} ${s}`;
  return String(Math.round(v));
}

/** Round a maximum up to a clean axis value and return ticks. */
export function niceTicks(max, count = 4) {
  if (!(max > 0)) return { max: 1, ticks: [0, 1] };
  const raw = max / count;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let t = 0; t <= top + step / 2; t += step) ticks.push(t);
  return { max: top, ticks };
}

export function fmtDuration(sec) {
  sec = Math.max(0, sec || 0);
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)} s`;
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  if (m < 60) return `${m} min ${String(s).padStart(2, "0")} s`;
  const h = Math.floor(m / 60);
  return `${h} h ${String(m % 60).padStart(2, "0")} min`;
}

export function fmtClock(ms) {
  const d = new Date(ms);
  return d.toLocaleTimeString("en-GB", { hour12: false });
}

export function fmtAgo(ms, now = Date.now()) {
  const s = Math.max(0, (now - ms) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(ms).toLocaleDateString();
}

// ---------- DOM ----------

/**
 * el("div", {class: "x", onclick: fn}, "text", child)
 * Strings become text nodes, so data is never parsed as HTML.
 */
export function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
      else if (k === "class") n.className = v;
      else if (k === "style" && typeof v === "object") Object.assign(n.style, v);
      else if (k === "dataset") Object.assign(n.dataset, v);
      else n.setAttribute(k, v === true ? "" : v);
    }
  }
  append(n, children);
  return n;
}

function append(n, children) {
  for (const c of children) {
    if (c == null || c === false) continue;
    if (Array.isArray(c)) append(n, c);
    else n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

const SVGNS = "http://www.w3.org/2000/svg";
export function svg(tag, attrs, ...children) {
  const n = document.createElementNS(SVGNS, tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, v);
  for (const c of children) if (c) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ---------- severity ----------

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

// A distinct shape per level so severity never rests on colour alone.
const SEV_SHAPES = {
  critical: '<path d="M4 0h4l4 4v4l-4 4H4L0 8V4z" fill="currentColor"/>',
  high: '<path d="M6 0.5l6 11H0z" fill="currentColor"/>',
  medium: '<path d="M6 0l6 6-6 6-6-6z" fill="currentColor"/>',
  low: '<circle cx="6" cy="6" r="4.5" fill="none" stroke="currentColor" stroke-width="2"/>',
  info: '<circle cx="6" cy="6" r="3" fill="currentColor"/>',
};

export function sevIcon(sev) {
  const s = svg("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" });
  s.innerHTML = SEV_SHAPES[sev] || SEV_SHAPES.info; // static markup, not data
  return s;
}

export function sevBadge(sev) {
  return el("span", { class: `sev ${sev}` }, sevIcon(sev), SEV_LABEL[sev] || sev);
}

// ---------- tooltip ----------

const tip = () => document.getElementById("tooltip");

/**
 * rows: [{key: cssColor|null, value: "4.2 Mbit/s", label: "Inbound"}]
 * Values lead, labels follow; series keyed by a short line.
 */
export function showTip(x, y, title, rows) {
  const t = tip();
  t.replaceChildren();
  if (title) t.append(el("div", { class: "tt-title" }, title));
  for (const r of rows) {
    const row = el("div", { class: r.key ? "tt-row" : "tt-row nokey" });
    if (r.key) row.append(el("span", { class: "tt-key", style: { background: r.key } }));
    row.append(el("span", { class: "tt-val" }, r.value), el("span", { class: "tt-lab" }, r.label || ""));
    t.append(row);
  }
  t.hidden = false;
  const w = t.offsetWidth, h = t.offsetHeight;
  let left = x + 14, top = y + 14;
  if (left + w > innerWidth - 8) left = x - w - 14;
  if (top + h > innerHeight - 8) top = y - h - 14;
  t.style.left = Math.max(8, left) + "px";
  t.style.top = Math.max(8, top) + "px";
}

export function hideTip() { tip().hidden = true; }

/** Tooltip on hover and keyboard focus for a mark. */
export function bindTip(node, fn) {
  node.addEventListener("pointermove", (e) => { const [t, r] = fn(); showTip(e.clientX, e.clientY, t, r); });
  node.addEventListener("pointerleave", hideTip);
  node.addEventListener("focus", () => { const b = node.getBoundingClientRect(); const [t, r] = fn(); showTip(b.right - 20, b.top, t, r); });
  node.addEventListener("blur", hideTip);
}

// ---------- toast ----------

let toastTimer;
export function toast(msg, kind = "") {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = `toast show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = "toast"; }, kind === "error" ? 7000 : 3800);
}

export function errorToast(e) { toast(e && e.message ? e.message : String(e), "error"); }
