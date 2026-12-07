// Rules: enable or disable detections, tune thresholds and edit the blocklist.

import { api } from "./api.js";
import { $, el, sevBadge, fmtInt, errorToast, toast } from "./util.js";

let state = null;      // as loaded from the backend
let draft = null;      // {values, disabled, blocklist}

const clone = (c) => ({ values: { ...c.values }, disabled: { ...(c.disabled || {}) } });

export function initRules() {
  const sw = $("#notify-on");
  sw.addEventListener("change", async () => {
    try {
      const st = await api.SetNotifications(sw.checked);
      sw.checked = st.enabled;
      toast(st.enabled ? "Notifications on for high and critical alerts" : "Notifications off");
    } catch (e) {
      sw.checked = !sw.checked;
      errorToast(e);
    }
  });
  $("#bl-text").addEventListener("input", (e) => { draft.blocklist = e.target.value; dirty(); });
  $("#rules-save").addEventListener("click", save);
  $("#rules-revert").addEventListener("click", () => { reset(); render(); });
  $("#rules-defaults").addEventListener("click", () => {
    draft.values = { ...state.defaults.values };
    draft.disabled = {};
    render();
    dirty();
  });
}

export async function load() {
  const [rs, notify] = await Promise.all([api.GetRules(), api.GetNotifications()]);
  state = rs;
  const sw = $("#notify-on");
  sw.checked = notify.enabled;
  sw.disabled = !notify.available;
  $("#notify-help").textContent = notify.available
    ? "Shows a Windows notification when a high or critical alert is raised, at most one every 10 seconds. Click it to open the alert."
    : "Available in the desktop app.";
  reset();
  render();
}

function reset() {
  draft = { ...clone(state.config), blocklist: state.blocklist };
  $("#bl-text").value = draft.blocklist;
  $("#bl-invalid").hidden = true;
  $("#bl-count").textContent = state.entries ? `${fmtInt(state.entries)} entries active` : "empty";
  dirty();
}

function changed() {
  if (!state) return false;
  const c = state.config;
  if (draft.blocklist !== state.blocklist) return true;
  for (const k of Object.keys(draft.values)) if (+draft.values[k] !== +c.values[k]) return true;
  for (const r of state.rules) if (!!draft.disabled[r.id] !== !!(c.disabled || {})[r.id]) return true;
  return false;
}

function dirty() {
  const d = changed();
  $("#rules-save").disabled = !d;
  $("#rules-revert").disabled = !d;
  $("#rules-status").textContent = d ? "You have unsaved changes." : "Changes apply to new traffic as soon as you save.";
}

function render() {
  const groups = new Map();
  for (const r of state.rules) {
    if (!groups.has(r.category)) groups.set(r.category, []);
    groups.get(r.category).push(r);
  }
  const box = $("#rules-list");
  box.replaceChildren(...[...groups].map(([cat, list]) => el("div", { class: "rule-group" },
    el("h3", null, cat),
    list.map(ruleEl))));
}

function ruleEl(r) {
  const on = !draft.disabled[r.id];
  const ths = state.thresholds.filter((t) => t.rule === r.id);
  const input = el("input", { type: "checkbox", "aria-label": `Enable ${r.name}` });
  input.checked = on;
  const node = el("div", { class: `rule${on ? "" : " off"}` },
    el("label", { class: "switch" }, input, el("span")),
    el("div", null, el("span", { class: "name" }, r.name), " ", el("span", { style: { marginLeft: "10px" } }, sevBadge(r.severity))),
    el("div", { class: "mitre" }, r.mitre && r.mitre !== "—" ? r.mitre : ""),
    el("div", { class: "desc" }, r.description, r.needsL2 ? " Needs Ethernet headers, so it works with Npcap and capture files but not raw-socket capture." : ""),
    ths.length ? el("div", { class: "thresholds" }, ths.map(thresholdEl)) : null);
  input.addEventListener("change", () => {
    if (input.checked) delete draft.disabled[r.id];
    else draft.disabled[r.id] = true;
    node.classList.toggle("off", !input.checked);
    dirty();
  });
  return node;
}

function thresholdEl(t) {
  const id = `thr-${t.key}`;
  const input = el("input", { id, class: "input", type: "number", min: t.min, max: t.max, step: t.step, value: draft.values[t.key] });
  const wrap = el("div", { class: "thr" }, el("label", { for: id }, t.label), input, el("span", { class: "unit" }, t.unit));
  const mark = () => wrap.classList.toggle("changed", +input.value !== +state.config.values[t.key]);
  mark();
  input.addEventListener("input", () => {
    const v = parseFloat(input.value);
    input.classList.toggle("invalid", !(v >= t.min && v <= t.max));
    if (!isNaN(v)) draft.values[t.key] = v;
    mark();
    dirty();
  });
  return wrap;
}

async function save() {
  if (document.querySelector("#rules-list .input.invalid")) {
    $("#rules-status").textContent = "Fix the highlighted values before saving.";
    return;
  }
  try {
    const res = await api.SaveRules({ values: draft.values, disabled: draft.disabled }, draft.blocklist);
    state = await api.GetRules();
    reset();
    render();
    const bad = res.invalid || [];
    const inv = $("#bl-invalid");
    inv.hidden = !bad.length;
    if (bad.length) {
      inv.replaceChildren(el("div", null, `${bad.length} blocklist ${bad.length === 1 ? "line was" : "lines were"} ignored because ${bad.length === 1 ? "it is not" : "they are not"} an IP address, network or domain:`),
        el("div", { style: { marginTop: "4px", display: "flex", gap: "6px", flexWrap: "wrap" } }, bad.slice(0, 20).map((b) => el("code", null, b))));
    }
    $("#rules-status").textContent = "Saved. New traffic is checked with these settings.";
    toast("Rules saved");
  } catch (e) {
    errorToast(e);
  }
}

export function hasUnsaved() { return changed(); }
