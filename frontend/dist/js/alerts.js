// Alerts: severity filter, list and the evidence view.

import { api } from "./api.js";
import { $, el, fmtInt, fmtAgo, fmtClock, sevBadge, sevIcon, SEVERITIES, SEV_LABEL, errorToast, toast } from "./util.js";

let ctx, alerts = [], selected = 0, sevFilter = "all", rules = {}, busy = false;

/** Go RFC 3339 times can carry nanoseconds; trim to milliseconds for Date. */
export function parseTime(s) {
  return Date.parse(String(s).replace(/(\.\d{3})\d+/, "$1"));
}

export function initAlerts(c) {
  ctx = c;
  $("#al-hide-acked").addEventListener("change", render);
  $("#al-ack-all").addEventListener("click", async () => { await api.AckAlert(0); poll(); });
  $("#al-clear").addEventListener("click", async () => {
    if (!alerts.length) return;
    if (!confirm(`Remove all ${alerts.length} alerts? Rules keep running and will raise new alerts.`)) return;
    await api.ClearAlerts();
    selected = 0;
    poll();
  });
  $("#al-export").addEventListener("click", async () => {
    try {
      const r = await api.ExportAlerts();
      if (r && r.path) toast(`Saved ${fmtInt(r.count)} alerts to ${r.path}`);
    } catch (e) { errorToast(e); }
  });
  api.GetRules().then((rs) => { for (const r of rs.rules) rules[r.id] = r; }).catch(() => {});
}

export function selectAlert(id) {
  selected = id;
  sevFilter = "all";
  $("#al-hide-acked").checked = false;
  poll();
}

export async function poll() {
  if (busy) return;
  busy = true;
  try {
    alerts = await api.Alerts();
    render();
  } finally {
    busy = false;
  }
}

function when(a) {
  const t = parseTime(a.lastSeen);
  return ctx.state.live ? fmtAgo(t, ctx.state.now || Date.now()) : fmtClock(t);
}

function render() {
  const counts = { all: alerts.length };
  for (const a of alerts) counts[a.severity] = (counts[a.severity] || 0) + 1;
  const levels = ["all", ...SEVERITIES.filter((s) => s !== "info" || counts.info)];
  $("#al-sev").replaceChildren(...levels.map((s) => el("button", {
    "aria-pressed": String(sevFilter === s),
    onclick: () => { sevFilter = s; render(); },
  }, s === "all" ? null : el("span", { class: `sev ${s}` }, sevIcon(s)), s === "all" ? "All" : SEV_LABEL[s], el("span", { class: "n" }, fmtInt(counts[s] || 0)))));

  const hide = $("#al-hide-acked").checked;
  const list = alerts.filter((a) => (sevFilter === "all" || a.severity === sevFilter) && !(hide && a.acked));
  const box = $("#al-list");
  if (!list.length) {
    box.replaceChildren(el("div", { class: "empty-note", style: { padding: "18px" } },
      alerts.length ? "No alerts match this filter." : "No alerts yet. When a detection rule fires, the alert appears here with its evidence."));
  } else {
    box.replaceChildren(...list.map((a) => el("div", {
      class: `alert-row${a.id === selected ? " sel" : ""}${a.acked ? " acked" : ""}`, tabindex: "0", role: "button",
      onclick: () => { selected = a.id; render(); },
      onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selected = a.id; render(); } },
    },
    sevBadge(a.severity),
    el("span", { class: "title", title: a.title }, a.title),
    el("span", { class: "when" }, when(a)),
    el("span", { class: "meta" },
      el("span", null, a.ruleName),
      el("span", { class: "mono" }, a.src),
      a.dst ? el("span", { class: "mono" }, a.dst) : null,
      a.count > 1 ? el("span", null, `${fmtInt(a.count)} times`) : null,
      a.acked ? el("span", null, "Acknowledged") : null))));
  }

  const a = alerts.find((x) => x.id === selected);
  renderDetail(a);
}

function renderDetail(a) {
  const box = $("#al-detail");
  if (!a) {
    box.replaceChildren(el("div", { class: "empty-note" }, "Select an alert to see the evidence and what to do about it."));
    return;
  }
  const meta = rules[a.rule] || {};
  const kv = [
    ["Source", a.src, true],
    ["Destination", a.dst, true],
    ["First seen", new Date(parseTime(a.firstSeen)).toLocaleString()],
    ["Last seen", new Date(parseTime(a.lastSeen)).toLocaleString()],
    ["Occurrences", fmtInt(a.count)],
    ["Category", a.category],
    ["MITRE ATT&CK", a.mitre && a.mitre !== "—" ? a.mitre : ""],
    ["Status", a.acked ? "Acknowledged" : "Open"],
  ].filter((x) => x[1]);
  const host = (s) => (s || "").replace(/^\[(.+)\]:\d+$/, "$1").replace(/^([^:\[\]]+):\d+$/, "$1");
  const related = [a.src, a.dst].map(host).filter((h) => /^[0-9a-f.:]+$/i.test(h) && h.length > 2);

  box.replaceChildren(...[
    sevBadge(a.severity),
    el("h3", null, a.title),
    el("div", { class: "rule" }, a.ruleName),
    el("h4", null, "What happened"),
    el("p", null, a.description || meta.description || ""),
    a.evidence && a.evidence.length ? [el("h4", null, "Evidence"), el("ul", { class: "evidence" }, a.evidence.map((e) => el("li", null, e)))] : null,
    meta.recommendation ? [el("h4", null, "What to do"), el("p", null, meta.recommendation)] : null,
    el("h4", null, "Details"),
    el("dl", { class: "kv" }, kv.flatMap(([k, v, mono]) => [el("dt", null, k), el("dd", { class: mono ? "mono" : "" }, v)])),
    el("div", { class: "detail-actions" },
      a.acked ? null : el("button", { class: "btn primary", onclick: async () => { await api.AckAlert(a.id); poll(); } }, "Acknowledge"),
      related.length ? el("button", { class: "btn", onclick: () => ctx.showPackets(related.map((h) => `host ${h}`).join(" and ")) }, "Show related packets") : null),
  ].flat().filter(Boolean));
}
