// The capture source picker.

import { api, isWeb } from "./api.js";
import { $, el, errorToast } from "./util.js";

let ctx, devices = [], chosen = "";

const GROUPS = [
  { kind: "npcap", title: "Network interfaces through Npcap" },
  { kind: "raw", title: "Network interfaces through Windows raw sockets" },
  { kind: "sim", title: "Demo" },
];

const warn = () => {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 16 16");
  s.setAttribute("aria-hidden", "true");
  s.innerHTML = '<path d="M8 1.5l7 12.5H1z" fill="currentColor"/>';
  return s;
};

export function initSource(c) {
  ctx = c;
  const dlg = $("#source-dialog");
  $("#source-btn").addEventListener("click", open);
  $("#src-start").addEventListener("click", start);
  $("#src-elevate").addEventListener("click", () => ctx.restartElevated());
  $("#open-file-btn").addEventListener("click", async () => {
    if (isWeb || !ctx.state.env.dialogs) {
      $("#file-path-row").hidden = false;
      $("#file-path").focus();
      return;
    }
    if (await ctx.openFile($("#opt-realtime").checked)) dlg.close();
  });
  const openPath = async () => {
    const p = $("#file-path").value.trim().replace(/^"(.*)"$/, "$1");
    if (!p) return;
    if (await ctx.openFile($("#opt-realtime").checked, p)) dlg.close();
  };
  $("#file-path-go").addEventListener("click", openPath);
  $("#file-path").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); openPath(); } });
}

export async function open() {
  try {
    devices = await api.ListDevices();
  } catch (e) {
    errorToast(e);
    return;
  }
  ctx.state.devices = devices;
  if (!devices.some((d) => d.id === chosen && d.available)) {
    const best = ctx.bestLiveDevice();
    chosen = best ? best.id : "sim";
  }
  render();
  $("#source-dialog").showModal();
}

function render() {
  const list = $("#dev-list");
  list.replaceChildren(...GROUPS.map((g) => {
    const ds = devices.filter((d) => d.kind === g.kind);
    if (!ds.length) return null;
    return el("div", { class: "dev-group" }, el("h3", null, g.title), ds.map(devEl));
  }).filter(Boolean));
  const env = ctx.state.env;
  const anyLive = devices.some((d) => d.kind !== "sim" && d.available);
  $("#src-info").textContent = anyLive ? "" : env.npcap ? "" : env.elevated
    ? "No active interface found."
    : "To capture live traffic, restart as administrator or install Npcap.";
  const dev = devices.find((d) => d.id === chosen);
  $("#npcap-opts").hidden = !dev || dev.kind !== "npcap";
  $("#sim-opts").hidden = !dev || dev.kind !== "sim";
  $("#src-start").disabled = !dev || !dev.available;
  // Raw-socket interfaces need elevation; offer it here too, since the
  // banner that also offers it can be dismissed.
  $("#src-elevate").hidden = isWeb || env.elevated || env.npcap || !devices.some((d) => d.kind === "raw");
  $("#file-path-row").hidden = true;
}

function devEl(d) {
  const id = `dev-${d.id}`;
  const radio = el("input", { type: "radio", name: "dev", id, value: d.id, disabled: !d.available });
  radio.checked = d.id === chosen;
  radio.addEventListener("change", () => { chosen = d.id; render(); });
  // Raw-socket descriptions already name their address; Npcap ones name the adapter.
  const addrs = d.kind === "npcap" ? (d.addrs || []).join(", ") : "";
  return el("label", { class: `dev${d.id === chosen ? " sel" : ""}${d.available ? "" : " na"}`, for: id },
    radio,
    el("span", { class: "name" }, d.name, d.primary ? el("span", { class: "tag", title: "This computer reaches the internet through this interface" }, "Internet connection") : null),
    d.description || addrs ? el("span", { class: "desc" }, [d.description, addrs].filter(Boolean).join(", ")) : null,
    d.note ? el("span", { class: "note" }, d.available ? null : warn(), d.note) : null);
}

async function start() {
  const dev = devices.find((d) => d.id === chosen);
  if (!dev) return;
  const ok = await ctx.startDevice(dev.id, {
    promiscuous: $("#opt-promisc").checked,
    bpf: $("#opt-bpf").value,
    simAttacks: $("#opt-attacks").checked,
  });
  if (ok) $("#source-dialog").close();
}
