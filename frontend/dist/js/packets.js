// Packets: filterable live packet list, decoded layer tree and hex dump.

import { api } from "./api.js";
import { $, el, fmtInt, debounce, errorToast, toast, sevIcon } from "./util.js";

const ROW = 24;
const INITIAL = 20000;
const MAX_ROWS = 100000;

let ctx;
let rows = [];
let next = 0, epoch = -1, filter = "", selected = 0, busy = false, headCut = false, total = 0;
let programmatic = false, stickyRange = null, detailRow = null;

const body = () => $("#pk-body");
const spacer = () => $("#pk-spacer");

export function initPackets(c) {
  ctx = c;
  const input = $("#pk-filter");
  const apply = () => applyFilter(input.value.trim());
  $("#pk-apply").addEventListener("click", apply);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); if (e.key === "Escape") { input.value = filter; validate(); } });
  const validate = debounce(async () => {
    const msg = await api.ValidateFilter(input.value.trim()).catch(() => "");
    input.classList.toggle("invalid", !!msg);
    input.title = msg || "";
  }, 250);
  input.addEventListener("input", validate);
  $("#pk-clear").addEventListener("click", () => { input.value = ""; input.classList.remove("invalid"); applyFilter(""); });
  $("#pk-follow").addEventListener("change", (e) => { if (e.target.checked) scrollToEnd(); });
  $("#pk-export").addEventListener("click", exportPcap);

  const b = body();
  b.addEventListener("scroll", () => {
    render();
    if (programmatic) { programmatic = false; return; }
    const atEnd = b.scrollTop + b.clientHeight >= b.scrollHeight - ROW * 2;
    const f = $("#pk-follow");
    if (!atEnd && f.checked) f.checked = false;
  });
  spacer().addEventListener("click", (e) => {
    const r = e.target.closest(".vrow");
    if (r) select(+r.dataset.seq, true);
  });
  b.addEventListener("keydown", keyNav);
  new ResizeObserver(() => render()).observe(b);
  initSplitter();
  $("#pd-follow").addEventListener("click", followConversation);
}

/** Show packets matching expr (used by other views). */
export function showFilter(expr) {
  $("#pk-filter").value = expr;
  $("#pk-filter").classList.remove("invalid");
  applyFilter(expr);
}

async function applyFilter(expr) {
  const msg = await api.ValidateFilter(expr).catch((e) => e.message);
  if (msg) {
    $("#pk-filter").classList.add("invalid");
    $("#pk-info").textContent = msg;
    return;
  }
  filter = expr;
  $("#pk-follow").checked = true;
  await poll(true);
}

export async function poll(force = false) {
  if (busy) return;
  busy = true;
  try {
    let fresh = force || epoch < 0;
    let pg = await api.Packets(fresh ? 0 : next, filter, fresh ? INITIAL : 5000);
    if (!fresh && pg.epoch !== epoch) {
      fresh = true;
      pg = await api.Packets(0, filter, INITIAL);
    }
    if (pg.error) {
      $("#pk-info").textContent = pg.error;
      return;
    }
    epoch = pg.epoch;
    total = pg.total;
    const b = body();
    if (fresh) {
      rows = pg.rows;
      headCut = pg.gap;
      if (!rows.some((r) => r[0] === selected)) clearDetail();
    } else if (pg.rows.length) {
      for (const r of pg.rows) rows.push(r);
      if (pg.gap) headCut = true;
    }
    next = pg.next;

    let cut = 0;
    while (cut < rows.length && rows[cut][0] < pg.oldest) cut++;
    if (rows.length - cut > MAX_ROWS) cut = rows.length - MAX_ROWS;
    if (cut) {
      rows.splice(0, cut);
      headCut = true;
      if (!$("#pk-follow").checked) { programmatic = true; b.scrollTop = Math.max(0, b.scrollTop - cut * ROW); }
    }
    updateInfo();
    if ($("#pk-follow").checked) scrollToEnd();
    else render();
  } catch (e) {
    $("#pk-info").textContent = e.message;
  } finally {
    busy = false;
  }
}

function updateInfo() {
  let s = filter ? `${fmtInt(rows.length)} matching` : `${fmtInt(rows.length)} packets`;
  if (filter) s += ` of ${fmtInt(total)}`;
  if (headCut) s += ", older ones not shown";
  $("#pk-info").textContent = s;
}

function scrollToEnd() {
  const b = body();
  spacer().style.height = rows.length * ROW + "px";
  const target = Math.max(0, rows.length * ROW - b.clientHeight);
  if (Math.abs(b.scrollTop - target) > 1) { programmatic = true; b.scrollTop = target; }
  render();
}

function render() {
  const b = body(), sp = spacer();
  sp.style.height = rows.length * ROW + "px";
  const top = b.scrollTop, h = b.clientHeight || 400;
  const first = Math.max(0, Math.floor(top / ROW) - 8);
  const last = Math.min(rows.length, Math.ceil((top + h) / ROW) + 8);
  const out = [];
  for (let i = first; i < last; i++) out.push(rowEl(rows[i], i));
  sp.replaceChildren(...out);
}

const CLS = { bad: "bad", cred: "cred", syn: "ctl", rst: "ctl" };

function rowEl(r, i) {
  const [seq, t, src, dst, proto, len, info, cls] = r;
  const flag = cls === "bad" ? sevIcon("critical") : cls === "cred" ? sevIcon("high") : null;
  return el("div", {
    class: `vrow pk-cols ${CLS[cls] || ""}${seq === selected ? " sel" : ""}`,
    style: { top: i * ROW + "px" }, "data-seq": seq,
    "aria-selected": seq === selected ? "true" : null,
  },
  el("div", { class: "r num" }, seq),
  el("div", { class: "r num" }, t.toFixed(6)),
  el("div", { class: "mono", title: src }, src),
  el("div", { class: "mono", title: dst }, dst),
  el("div", null, proto),
  el("div", { class: "r num" }, len),
  el("div", { title: info }, flag ? el("span", { class: "flag", title: cls === "bad" ? "Malformed packet" : "Contains credentials" }, flag) : null, info));
}

function keyNav(e) {
  if (!rows.length) return;
  const b = body();
  const page = Math.max(1, Math.floor(b.clientHeight / ROW) - 1);
  let idx = rows.findIndex((r) => r[0] === selected);
  const moves = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page };
  if (e.key in moves) idx = idx < 0 ? (moves[e.key] > 0 ? 0 : rows.length - 1) : idx + moves[e.key];
  else if (e.key === "Home") idx = 0;
  else if (e.key === "End") idx = rows.length - 1;
  else return;
  e.preventDefault();
  idx = Math.max(0, Math.min(rows.length - 1, idx));
  select(rows[idx][0], false);
  const y = idx * ROW;
  if (y < b.scrollTop) b.scrollTop = y;
  else if (y + ROW > b.scrollTop + b.clientHeight) b.scrollTop = y + ROW - b.clientHeight;
}

async function select(seq, byClick) {
  selected = seq;
  if (byClick && $("#pk-follow").checked) $("#pk-follow").checked = false;
  render();
  try {
    const d = await api.PacketDetail(seq);
    if (selected !== seq) return;
    renderDetail(d);
  } catch (e) {
    clearDetail(e.message);
  }
}

function clearDetail(msg) {
  selected = msg ? selected : 0;
  detailRow = null;
  $("#pd-sub").textContent = "";
  $("#pd-bytes-sub").textContent = "";
  $("#pd-follow").hidden = true;
  $("#pd-tree").replaceChildren(el("div", { class: "detail-empty" }, msg || "Select a packet to see its decoded layers."));
  $("#pd-hex").replaceChildren();
}

function renderDetail(d) {
  const row = rows.find((r) => r[0] === d.seq);
  detailRow = { row, layers: d.layers };
  $("#pd-sub").textContent = `packet ${fmtInt(d.seq)}${d.host ? `, ${d.host}` : ""}`;
  const port = (name) => {
    for (const l of d.layers) for (const f of l.fields || []) if (f.name === name) return f.value;
    return "";
  };
  $("#pd-follow").hidden = !(row && port("Source port"));
  stickyRange = null;

  const tree = $("#pd-tree");
  tree.replaceChildren(...d.layers.map((l, i) => {
    const sum = el("summary", null, el("b", null, l.name), el("span", { title: l.summary }, l.summary || ""));
    const det = el("details", { open: i > 0 && i >= d.layers.length - 2 ? true : null }, sum,
      l.fields && l.fields.length ? el("dl", { class: "fields" }, l.fields.flatMap((f) => [el("dt", null, f.name), el("dd", null, f.value)])) : null);
    const range = [l.start, l.end];
    sum.addEventListener("pointerenter", () => highlight(range));
    sum.addEventListener("pointerleave", () => highlight(stickyRange));
    sum.addEventListener("focus", () => highlight(range));
    sum.addEventListener("click", () => {
      stickyRange = range;
      for (const s of tree.querySelectorAll("summary.hl")) s.classList.remove("hl");
      sum.classList.add("hl");
      highlight(range);
    });
    return det;
  }));

  const bytes = hexBytes(d.hex);
  $("#pd-bytes-sub").textContent = `${fmtInt(bytes.length)} bytes captured`;
  renderHex(bytes);
}

function hexBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

function renderHex(b) {
  const box = $("#pd-hex");
  const lines = [];
  for (let off = 0; off < b.length; off += 16) {
    const line = el("div");
    line.append(el("span", { class: "off" }, off.toString(16).padStart(4, "0")), "  ");
    const asc = el("span", { class: "asc" });
    for (let i = 0; i < 16; i++) {
      if (i === 8) line.append(" ");
      if (off + i < b.length) {
        const v = b[off + i];
        line.append(el("span", { class: "b", "data-i": off + i }, v.toString(16).padStart(2, "0")), " ");
        asc.append(el("span", { class: "b", "data-i": off + i }, v >= 32 && v < 127 ? String.fromCharCode(v) : "."));
      } else {
        line.append("   ");
      }
    }
    line.append(" ", asc);
    lines.push(line);
  }
  box.replaceChildren(...lines);
}

function highlight(range) {
  const box = $("#pd-hex");
  for (const s of box.querySelectorAll(".b.hl")) s.classList.remove("hl");
  if (!range || range[1] <= range[0]) return;
  let first = null;
  for (const s of box.querySelectorAll(".b")) {
    const i = +s.dataset.i;
    if (i >= range[0] && i < range[1]) { s.classList.add("hl"); first = first || s; }
  }
  if (first) {
    const r = first.getBoundingClientRect(), br = box.getBoundingClientRect();
    if (r.top < br.top || r.bottom > br.bottom) first.scrollIntoView({ block: "nearest" });
  }
}

function followConversation() {
  if (!detailRow || !detailRow.row) return;
  const [, , src, dst, proto] = detailRow.row;
  let sp = "", dp = "", tr = "";
  for (const l of detailRow.layers) {
    if (l.name === "Transmission Control Protocol") tr = "tcp";
    if (l.name === "User Datagram Protocol") tr = "udp";
    for (const f of l.fields || []) {
      if (f.name === "Source port" && !sp) sp = f.value;
      if (f.name === "Destination port" && !dp) dp = f.value;
    }
  }
  const parts = [tr || proto.toLowerCase(), `host ${src}`, `host ${dst}`];
  if (sp) parts.push(`port ${sp}`);
  if (dp && dp !== sp) parts.push(`port ${dp}`);
  showFilter(parts.join(" and "));
}

async function exportPcap() {
  try {
    const r = await api.ExportPcap();
    if (r && r.path) toast(`Saved ${fmtInt(r.count)} packets to ${r.path}`);
  } catch (e) { errorToast(e); }
}

function initSplitter() {
  const sp = $("#pk-splitter"), split = $("#pk-split");
  let startY = 0, startH = 0;
  const move = (e) => {
    const total = split.clientHeight;
    const h = Math.max(140, Math.min(total - 126, startH - (e.clientY - startY)));
    split.style.setProperty("--detail-h", h + "px");
  };
  sp.addEventListener("pointerdown", (e) => {
    startY = e.clientY;
    startH = split.lastElementChild.getBoundingClientRect().height;
    sp.setPointerCapture(e.pointerId);
    sp.addEventListener("pointermove", move);
  });
  sp.addEventListener("pointerup", (e) => { sp.releasePointerCapture(e.pointerId); sp.removeEventListener("pointermove", move); });
  sp.tabIndex = 0;
  sp.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
    e.preventDefault();
    const cur = split.lastElementChild.getBoundingClientRect().height;
    const h = Math.max(140, Math.min(split.clientHeight - 126, cur + (e.key === "ArrowUp" ? 24 : -24)));
    split.style.setProperty("--detail-h", h + "px");
  });
}
