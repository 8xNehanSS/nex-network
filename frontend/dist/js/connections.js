// Connections: every tracked flow, sortable and searchable, with a detail drawer.

import { api } from "./api.js";
import { $, el, fmtInt, fmtBytes, fmtDuration, fmtClock, debounce, errorToast, toast } from "./util.js";

const ROW = 24;
const STATE = {
  ESTABLISHED: "Established", SYN_SENT: "SYN sent", SYN_RCVD: "SYN received", CLOSING: "Closing",
  CLOSED: "Closed", RESET: "Reset", NEW: "New", ACTIVE: "Active", EXPIRED: "Expired",
};
const COLS = [
  { key: "transport", label: "Protocol" },
  { key: "app", label: "Application" },
  { key: "client", label: "Client" },
  { key: "server", label: "Server" },
  { key: "host", label: "Host name" },
  { key: "state", label: "State" },
  { key: "process", label: "Process" },
  { key: "pkts", label: "Packets", num: true },
  { key: "bytesOut", label: "Sent", num: true },
  { key: "bytesIn", label: "Received", num: true },
  { key: "duration", label: "Duration", num: true },
];

let ctx, rows = [], sortKey = "", sortDir = 1, selected = 0, busy = false, lastPage = null;

export function initConnections(c) {
  ctx = c;
  renderHead();
  $("#cn-search").addEventListener("input", debounce(() => poll(), 200));
  $("#cn-closed").addEventListener("change", () => poll());
  $("#cn-export").addEventListener("click", async () => {
    try {
      const r = await api.ExportConnections();
      if (r && r.path) toast(`Saved ${fmtInt(r.count)} connections to ${r.path}`);
    } catch (e) { errorToast(e); }
  });
  const body = $("#cn-body");
  body.addEventListener("scroll", render);
  new ResizeObserver(render).observe(body);
  $("#cn-spacer").addEventListener("click", (e) => {
    const r = e.target.closest(".vrow");
    if (r) select(+r.dataset.id);
  });
  body.addEventListener("keydown", (e) => {
    if (!rows.length || !["ArrowDown", "ArrowUp", "Escape"].includes(e.key)) return;
    e.preventDefault();
    if (e.key === "Escape") return select(0);
    let i = rows.findIndex((r) => r.id === selected);
    i = Math.max(0, Math.min(rows.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)));
    select(rows[i].id);
    const y = i * ROW;
    if (y < body.scrollTop) body.scrollTop = y;
    else if (y + ROW > body.scrollTop + body.clientHeight) body.scrollTop = y + ROW - body.clientHeight;
  });
}

function renderHead() {
  $("#cn-head").replaceChildren(...COLS.map((c) => el("div", { class: c.num ? "r" : "" },
    el("button", {
      onclick: () => { if (sortKey === c.key) sortDir = -sortDir; else { sortKey = c.key; sortDir = c.num ? -1 : 1; } renderHead(); sortRows(); render(); },
      "aria-sort": sortKey === c.key ? (sortDir > 0 ? "ascending" : "descending") : null,
    }, c.label, sortKey === c.key ? el("span", { class: "sort-ind", "aria-hidden": "true" }, sortDir > 0 ? "▲" : "▼") : null))));
}

const val = (r, k) => (k === "pkts" ? r.pktsOut + r.pktsIn : r[k]);

function sortRows() {
  if (!sortKey) return;
  rows.sort((a, b) => {
    const x = val(a, sortKey), y = val(b, sortKey);
    if (typeof x === "number") return (x - y) * sortDir;
    return String(x || "").localeCompare(String(y || ""), undefined, { numeric: true }) * sortDir;
  });
}

export async function poll() {
  if (busy) return;
  busy = true;
  try {
    const pg = await api.Connections($("#cn-search").value, $("#cn-closed").checked, 5000);
    lastPage = pg;
    rows = pg.rows;
    sortRows();
    const shown = pg.shown > rows.length ? `${fmtInt(rows.length)} of ${fmtInt(pg.shown)} shown` : `${fmtInt(rows.length)} shown`;
    $("#cn-info").textContent = `${fmtInt(pg.active)} active, ${fmtInt(pg.total)} seen, ${shown}`;
    render();
    if (selected) {
      const r = rows.find((x) => x.id === selected);
      if (r) renderDrawer(r);
    }
  } catch (e) {
    $("#cn-info").textContent = e.message;
  } finally {
    busy = false;
  }
}

function render() {
  const body = $("#cn-body"), sp = $("#cn-spacer");
  sp.style.height = rows.length * ROW + "px";
  if (!rows.length) {
    sp.replaceChildren(el("div", { class: "empty-note", style: { padding: "14px" } },
      $("#cn-search").value ? "No connections match the search." : "No connections yet. They appear as soon as traffic is captured."));
    return;
  }
  const first = Math.max(0, Math.floor(body.scrollTop / ROW) - 8);
  const last = Math.min(rows.length, Math.ceil((body.scrollTop + (body.clientHeight || 400)) / ROW) + 8);
  const out = [];
  for (let i = first; i < last; i++) {
    const r = rows[i];
    out.push(el("div", { class: `vrow conn-cols${r.id === selected ? " sel" : ""}`, style: { top: i * ROW + "px" }, "data-id": r.id },
      el("div", null, r.transport),
      el("div", null, r.app || ""),
      el("div", { class: "mono", title: r.client }, r.client),
      el("div", { class: "mono", title: r.server }, r.server),
      el("div", { title: r.host }, r.host || ""),
      el("div", null, el("span", { class: `state-txt${r.active ? " on" : ""}` }, STATE[r.state] || r.state)),
      el("div", { title: r.pid ? `${r.process} (PID ${r.pid})` : "" }, r.process || ""),
      el("div", { class: "r num" }, fmtInt(r.pktsOut + r.pktsIn)),
      el("div", { class: "r num" }, fmtBytes(r.bytesOut)),
      el("div", { class: "r num" }, fmtBytes(r.bytesIn)),
      el("div", { class: "r num" }, fmtDuration(r.duration))));
  }
  sp.replaceChildren(...out);
}

function select(id) {
  selected = id;
  render();
  const r = rows.find((x) => x.id === id);
  const drawer = $("#cn-drawer");
  if (!r) { drawer.hidden = true; $("#cn-layout").classList.remove("open"); return; }
  drawer.hidden = false;
  $("#cn-layout").classList.add("open");
  renderDrawer(r);
}

/** Split "1.2.3.4:443" or "[::1]:443" into address and port. */
export function splitAddr(s) {
  const m = /^\[(.+)\]:(\d+)$/.exec(s) || /^([^:]+):(\d+)$/.exec(s);
  return m ? [m[1], m[2]] : [s, ""];
}

export function conversationFilter(r) {
  const [ca, cp] = splitAddr(r.client), [sa, spt] = splitAddr(r.server);
  const parts = [r.transport.toLowerCase(), `host ${ca}`, `host ${sa}`];
  if (cp) parts.push(`port ${cp}`);
  if (spt && spt !== cp) parts.push(`port ${spt}`);
  return parts.join(" and ");
}

function renderDrawer(r) {
  const kv = [
    ["Protocol", r.transport + (r.app ? `, ${r.app}` : "")],
    ["Client", r.client, true],
    ["Server", r.server, true],
    ["Server scope", r.scope],
    ["Host name", r.host],
    ["State", STATE[r.state] || r.state],
    ["Process", r.process ? `${r.process}${r.pid ? ` (PID ${r.pid})` : ""}` : ""],
    ["First seen", r.firstSeen ? fmtClock(r.firstSeen) : ""],
    ["Duration", fmtDuration(r.duration)],
    ["Idle for", r.active ? fmtDuration(r.idle) : ""],
    ["Sent", `${fmtBytes(r.bytesOut)} in ${fmtInt(r.pktsOut)} packets`],
    ["Received", `${fmtBytes(r.bytesIn)} in ${fmtInt(r.pktsIn)} packets`],
    ["TLS", r.tls],
    ["JA3 fingerprint", r.ja3, true],
  ].filter((x) => x[1]);
  $("#cn-drawer").replaceChildren(
    el("div", { class: "panel-head" }, el("h2", null, r.host || r.app || r.transport), el("div", { class: "tools" },
      el("button", { class: "btn small ghost", onclick: () => select(0), "aria-label": "Close details" }, "Close"))),
    el("div", { class: "scroll" },
      el("dl", { class: "kv", style: { marginTop: "10px" } }, kv.flatMap(([k, v, mono]) => [el("dt", null, k), el("dd", { class: mono ? "mono" : "" }, v)])),
      r.tags && r.tags.length ? el("div", { style: { marginTop: "14px" } },
        el("div", { class: "muted", style: { marginBottom: "6px" } }, "Flagged as"),
        el("div", { class: "chips" }, r.tags.map((t) => el("span", { class: "chip" }, t)))) : null),
    el("div", { class: "drawer-actions" },
      el("button", { class: "btn", onclick: () => ctx.showPackets(conversationFilter(r)) }, "Show packets"),
      el("button", { class: "btn ghost", onclick: () => ctx.showPackets(`host ${splitAddr(r.server)[0]}`) }, "All traffic with server")));
}
