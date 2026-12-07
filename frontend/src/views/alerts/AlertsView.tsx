// Alerts: severity filter, list and the evidence view.

import { useEffect, useRef, useState } from "react";
import { api, type Alert, type RuleMeta } from "../../api/bridge";
import { errorToast, toast } from "../../components/overlays";
import { SEVERITIES, SEV_LABEL, Sev, SevIcon } from "../../components/sev";
import { Button, Check, EmptyNote, KeyValues, Panel, Seg, SegButton, Toolbar, cx } from "../../components/ui";
import { fmtAgo, fmtClock, fmtInt, parseTime } from "../../lib/format";
import { usePoll } from "../../lib/hooks";
import { app, showPackets, useApp } from "../../state/app";

export function AlertsView({ active }: { active: boolean }) {
  const ready = useApp((s) => s.ready);
  const nav = useApp((s) => s.nav);
  const request = useApp((s) => s.alertRequest);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selected, setSelected] = useState(0);
  const [sevFilter, setSevFilter] = useState("all");
  const [hideAcked, setHideAcked] = useState(false);
  const [rules, setRules] = useState<Record<string, RuleMeta>>({});
  const busy = useRef(false);

  const poll = async () => {
    if (busy.current) return;
    busy.current = true;
    try {
      setAlerts((await api.Alerts()) ?? []);
    } finally {
      busy.current = false;
    }
  };
  usePoll(poll, 2000, active && ready, nav);

  // Rule descriptions and recommendations, for the detail pane.
  useEffect(() => {
    api
      .GetRules()
      .then((rs) => setRules(Object.fromEntries((rs.rules ?? []).map((r) => [r.id, r]))))
      .catch(() => {});
  }, []);

  // Opened from the overview or a notification: show that alert.
  const handled = useRef(0);
  useEffect(() => {
    if (request && request.n !== handled.current) {
      handled.current = request.n;
      setSelected(request.id);
      setSevFilter("all");
      setHideAcked(false);
      void poll().catch(() => {});
    }
    // poll only uses refs and state setters, so it need not be a dependency.
  }, [request]);

  const counts: Record<string, number> = { all: alerts.length };
  for (const a of alerts) counts[a.severity] = (counts[a.severity] ?? 0) + 1;
  const levels = ["all", ...SEVERITIES.filter((s) => s !== "info" || counts.info)];
  const list = alerts.filter((a) => (sevFilter === "all" || a.severity === sevFilter) && !(hideAcked && a.acked));
  const current = alerts.find((x) => x.id === selected);

  const clearAll = async () => {
    if (!alerts.length) return;
    if (!confirm(`Remove all ${alerts.length} alerts? Rules keep running and will raise new alerts.`)) return;
    await api.ClearAlerts();
    setSelected(0);
    await poll();
  };

  const exportJSON = async () => {
    try {
      const r = await api.ExportAlerts();
      if (r?.path) toast(`Saved ${fmtInt(r.count)} alerts to ${r.path}`);
    } catch (e) {
      errorToast(e);
    }
  };

  return (
    <section
      id="view-alerts"
      role="tabpanel"
      aria-label="Alerts"
      hidden={!active}
      className="absolute inset-0 flex flex-col gap-3 overflow-hidden p-4"
    >
      <Toolbar>
        <Seg aria-label="Filter by severity">
          {levels.map((s) => (
            <SegButton key={s} pressed={sevFilter === s} onClick={() => setSevFilter(s)} className="inline-flex items-center gap-1.5">
              {s !== "all" && (
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <SevIcon sev={s} />
                </span>
              )}
              {s === "all" ? "All" : SEV_LABEL[s]}
              <span className="text-ink-2 tabular-nums">{fmtInt(counts[s] ?? 0)}</span>
            </SegButton>
          ))}
        </Seg>
        <Check label="Hide acknowledged" checked={hideAcked} onChange={(e) => setHideAcked(e.target.checked)} />
        <span className="flex-1" />
        <Button
          onClick={async () => {
            await api.AckAlert(0);
            await poll();
          }}
        >
          Acknowledge all
        </Button>
        <Button onClick={exportJSON}>Export JSON</Button>
        <Button variant="danger" onClick={clearAll}>
          Clear alerts
        </Button>
      </Toolbar>

      <div className="grid min-h-0 flex-1 grid-cols-[minmax(420px,1fr)_minmax(380px,0.9fr)] gap-3 max-xl:grid-cols-1 max-xl:grid-rows-[1fr_1fr]">
        <Panel as="div" className="min-h-0 overflow-auto">
          {!list.length && (
            <EmptyNote className="p-[18px]">
              {alerts.length ? "No alerts match this filter." : "No alerts yet. When a detection rule fires, the alert appears here with its evidence."}
            </EmptyNote>
          )}
          {list.map((a) => (
            <AlertRow key={a.id} a={a} selected={a.id === selected} onSelect={() => setSelected(a.id)} />
          ))}
        </Panel>
        <Panel as="div" className="min-h-0 overflow-auto px-5 py-[18px] select-text">
          {current ? (
            <AlertDetail a={current} meta={rules[current.rule]} onAck={() => void api.AckAlert(current.id).then(poll)} />
          ) : (
            <EmptyNote>Select an alert to see the evidence and what to do about it.</EmptyNote>
          )}
        </Panel>
      </div>
    </section>
  );
}

function when(a: Alert) {
  const t = parseTime(a.lastSeen);
  const d = app.get().dash;
  return d?.live ? fmtAgo(t, d.now || Date.now()) : fmtClock(t);
}

function AlertRow({ a, selected, onSelect }: { a: Alert; selected: boolean; onSelect: () => void }) {
  const dim = a.acked && "opacity-55";
  return (
    <div
      tabIndex={0}
      role="button"
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect();
        }
      }}
      className={cx(
        "grid cursor-pointer grid-cols-[96px_1fr_auto] items-center gap-x-3 gap-y-0.5 border-b border-l-2 border-b-grid px-3.5 py-2.5",
        selected ? "border-l-accent bg-accent-wash" : "border-l-transparent hover:bg-hover",
      )}
    >
      <Sev sev={a.severity} className={dim || undefined} />
      <span className={cx("overflow-hidden text-ellipsis whitespace-nowrap", dim)} title={a.title}>
        {a.title}
      </span>
      <span className="text-md text-ink-2 tabular-nums">{when(a)}</span>
      <span className="col-start-2 col-end-4 flex gap-3.5 overflow-hidden text-md whitespace-nowrap text-ink-2">
        <span>{a.ruleName}</span>
        <span className="font-mono text-sm">{a.src}</span>
        {a.dst && <span className="font-mono text-sm">{a.dst}</span>}
        {a.count > 1 && <span>{`${fmtInt(a.count)} times`}</span>}
        {a.acked && <span>Acknowledged</span>}
      </span>
    </div>
  );
}

const h4 = "mt-5 mb-2 font-display text-lead/[1.3] font-medium text-ink";
const p = "m-0 max-w-[72ch] text-ink";

function AlertDetail({ a, meta, onAck }: { a: Alert; meta: RuleMeta | undefined; onAck: () => void }) {
  const host = (s: string) => (s || "").replace(/^\[(.+)\]:\d+$/, "$1").replace(/^([^:[\]]+):\d+$/, "$1");
  const related = [a.src, a.dst].map(host).filter((h) => /^[0-9a-f.:]+$/i.test(h) && h.length > 2);
  return (
    <>
      <Sev sev={a.severity} />
      <h3 className="mt-2.5 mb-1 font-display text-[22px]/[1.25] font-normal">{a.title}</h3>
      {/* Also styled as a rules-list row, which gives the rule name its rule line. */}
      <div className="mb-4 grid grid-cols-[auto_1fr_auto] gap-x-3.5 gap-y-1 border-t border-grid py-3 text-ink-2">{a.ruleName}</div>
      <h4 className={h4}>What happened</h4>
      <p className={p}>{a.description || meta?.description || ""}</p>
      {a.evidence && a.evidence.length > 0 && (
        <>
          <h4 className={h4}>Evidence</h4>
          <ul className="m-0 list-none overflow-hidden rounded-ui border border-line p-0">
            {a.evidence.map((e, i) => (
              <li key={i} className="border-t border-grid px-2.5 py-1.5 font-mono text-md wrap-anywhere first:border-t-0">
                {e}
              </li>
            ))}
          </ul>
        </>
      )}
      {meta?.recommendation && (
        <>
          <h4 className={h4}>What to do</h4>
          <p className={p}>{meta.recommendation}</p>
        </>
      )}
      <h4 className={h4}>Details</h4>
      <KeyValues
        items={[
          ["Source", a.src, true],
          ["Destination", a.dst, true],
          ["First seen", new Date(parseTime(a.firstSeen)).toLocaleString()],
          ["Last seen", new Date(parseTime(a.lastSeen)).toLocaleString()],
          ["Occurrences", fmtInt(a.count)],
          ["Category", a.category],
          ["MITRE ATT&CK", a.mitre && a.mitre !== "—" ? a.mitre : ""],
          ["Status", a.acked ? "Acknowledged" : "Open"],
        ]}
      />
      <div className="mt-5 flex gap-2">
        {!a.acked && (
          <Button variant="primary" onClick={onAck}>
            Acknowledge
          </Button>
        )}
        {related.length > 0 && (
          <Button onClick={() => showPackets(related.map((h) => `host ${h}`).join(" and "))}>Show related packets</Button>
        )}
      </div>
    </>
  );
}
