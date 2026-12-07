// Overview: the live trace, stat tiles and the ranked lists.

import { useRef, useState, type ReactNode } from "react";
import { openURL, type Dashboard, type Point } from "../../api/bridge";
import { BarList, ColumnChart, Sparkline } from "../../charts/small";
import { SERIES, TraceChart } from "../../charts/TraceChart";
import { Sev, SevIcon } from "../../components/sev";
import { Button, EmptyNote, Panel, PanelBody, PanelHead, Seg, SegButton, WarnIcon, cx } from "../../components/ui";
import { bits, bytes, fmtAgo, fmtBits, fmtBytes, fmtClock, fmtCompact, fmtInt, parseTime } from "../../lib/format";
import { goto, openSource, setWindow, useApp } from "../../state/app";
import { Welcome } from "./Welcome";

const HIST = 40;
const WINDOWS: [number, string][] = [
  [60, "1 min"],
  [120, "2 min"],
  [300, "5 min"],
  [590, "10 min"],
];

// What to say when a live capture shows less than expected (Dashboard.hint).
const HINTS: Record<string, (d: Dashboard) => { title: string; body: string; actions: [string, () => void][] }> = {
  "no-packets": (d) => ({
    title: `No packets yet on ${d.source}`,
    body: "This interface may not be the one carrying your traffic, for example when a VPN or a second network adapter is active. Choose another interface, or check that this one is connected.",
    actions: [["Choose another interface", openSource]],
  }),
  "outbound-only": () => ({
    title: "Only outgoing traffic is visible",
    body: "Windows Firewall filters incoming packets before a raw socket receives them, so replies are missing. Install Npcap to capture both directions, or allow NexNetwork through Windows Firewall (Windows Security, Firewall & network protection, Allow an app through firewall).",
    actions: [["Get Npcap", () => openURL("https://npcap.com/#download")]],
  }),
};

const span = {
  12: "col-span-12",
  5: "col-span-5 max-xl:col-span-6 max-md:col-span-12",
  4: "col-span-4 max-xl:col-span-6 max-md:col-span-12",
  3: "col-span-3 max-xl:col-span-6 max-md:col-span-12",
};

function push(arr: number[], v: number) {
  arr.push(v);
  if (arr.length > HIST) arr.shift();
}

export function Overview({ active }: { active: boolean }) {
  const live = useApp((s) => s.dash);
  // Like a hidden window, the overview keeps the last snapshot it showed.
  const shown = useRef<Dashboard | null>(null);
  if (active) shown.current = live;
  const d = shown.current;

  // Tile sparklines: one sample per snapshot shown.
  const history = useRef({ flows: [] as number[], hosts: [] as number[], alerts: [] as number[], last: null as Dashboard | null });
  const empty = !d || (!d.running && d.packets === 0 && !d.source);
  if (d && !empty && history.current.last !== d) {
    const h = history.current;
    h.last = d;
    push(h.flows, d.activeFlows);
    push(h.hosts, d.hosts);
    push(h.alerts, d.alerts?.open || 0);
  }

  return (
    <section
      id="view-overview"
      role="tabpanel"
      aria-label="Overview"
      hidden={!active}
      className="absolute inset-0 overflow-auto p-4"
    >
      {d && empty && <Welcome />}
      {d && !empty && <Dash d={d} history={history.current} />}
    </section>
  );
}

function Dash({ d, history }: { d: Dashboard; history: { flows: number[]; hosts: number[] } }) {
  const tl = d.timeline ?? [];
  const transports = d.transports ?? [];
  const tb = transports.reduce((a, t) => a + t.value, 0) || 1;
  return (
    <div className="grid grid-cols-12 content-start gap-3">
      <CaptureHint d={d} />
      <TracePanel d={d} timeline={tl} />
      <Tiles d={d} history={history} />

      <Panel className={span[4]}>
        <PanelHead
          title="Applications"
          sub={transports
            .slice(0, 3)
            .map((t) => `${t.name} ${Math.round((t.value / tb) * 100)}%`)
            .join(", ")}
        />
        <PanelBody>
          <BarList
            empty="No traffic decoded yet"
            items={(d.protocols ?? []).map((p) => ({
              name: p.name,
              value: p.value,
              display: fmtBytes(p.value),
              tip: [
                p.name,
                [
                  { value: fmtBytes(p.value), label: "bytes" },
                  { value: fmtInt(p.count), label: "packets" },
                  { value: `${((p.value / (d.bytes || 1)) * 100).toFixed(1)}%`, label: "of traffic" },
                ],
              ],
            }))}
          />
        </PanelBody>
      </Panel>
      <Panel className={span[5]}>
        <PanelHead title="Top talkers" sub="by bytes sent and received" />
        <PanelBody>
          <Talkers d={d} />
        </PanelBody>
      </Panel>
      <Panel className={span[3]}>
        <PanelHead
          title="Latest alerts"
          tools={
            <Button variant="ghost" small onClick={() => goto("alerts")}>
              View all
            </Button>
          }
        />
        <PanelBody>
          <RecentAlerts d={d} />
        </PanelBody>
      </Panel>

      <Panel className={span[4]}>
        <PanelHead title="Domains" sub="from DNS, TLS and HTTP" />
        <PanelBody>
          <BarList
            empty="No host names seen yet"
            items={(d.topDomains ?? []).map((x) => ({
              name: x.name,
              value: x.value,
              display: x.value ? fmtBytes(x.value) : `${fmtInt(x.count)} lookups`,
              tip: [
                x.name,
                [
                  { value: fmtBytes(x.value), label: "transferred" },
                  { value: fmtInt(x.count), label: "DNS lookups" },
                  { value: x.extra || "0", label: "connections" },
                ],
              ],
            }))}
          />
        </PanelBody>
      </Panel>
      <Panel className={span[4]}>
        <PanelHead title="Destination ports" />
        <PanelBody>
          <BarList
            empty="No ports seen yet"
            items={(d.topPorts ?? []).map((x) => {
              const [proto, port] = x.name.split("/");
              const label = port ? `${port}/${proto!.toLowerCase()}` : x.name;
              return {
                name: label,
                hint: x.extra || "",
                value: x.value,
                display: fmtBytes(x.value),
                tip: [
                  label + (x.extra ? ` (${x.extra})` : ""),
                  [
                    { value: fmtBytes(x.value), label: "bytes" },
                    { value: fmtInt(x.count), label: "packets" },
                  ],
                ],
              };
            })}
          />
        </PanelBody>
      </Panel>
      <Panel className={span[4]}>
        <PanelHead title="Packet sizes" sub="bytes on the wire" />
        <PanelBody>
          <ColumnChart items={d.sizes ?? []} />
        </PanelBody>
      </Panel>
    </div>
  );
}

function CaptureHint({ d }: { d: Dashboard }) {
  const make = HINTS[d.hint];
  if (!make) return null;
  const h = make(d);
  return (
    <Panel role="status" className={cx(span[12], "flex items-start gap-3 border-l-[3px] border-l-medium px-3.5 py-3")}>
      <WarnIcon cut="#141c27" className="mt-0.5 size-4 flex-none text-medium" />
      <div className="min-w-0 flex-1">
        <b className="font-semibold">{h.title}</b>
        <p className="mt-[3px] mb-0 max-w-[88ch] leading-[1.45] text-ink-2">{h.body}</p>
      </div>
      <div className="flex flex-none gap-2 self-center">
        {h.actions.map(([label, fn], i) => (
          <Button key={label} small variant={i ? "ghost" : "default"} onClick={fn}>
            {label}
          </Button>
        ))}
      </div>
    </Panel>
  );
}

function TracePanel({ d, timeline }: { d: Dashboard; timeline: Point[] }) {
  const window = useApp((s) => s.window);
  const [table, setTable] = useState(false);
  const b = bits(d.bpsIn + d.bpsOut + d.bpsLocal);
  const rate = { in: d.bpsIn, out: d.bpsOut, local: d.bpsLocal };
  return (
    <Panel aria-label="Throughput" className={cx(span[12], "px-[18px] pt-4 pb-3")}>
      <div className="flex flex-wrap items-start gap-6">
        <div>
          <div className="flex items-baseline gap-2.5">
            <span className="font-display text-[56px]/none font-light tracking-[-0.01em]">{b.value}</span>
            <span className="font-display text-[20px]/none font-normal text-ink-2">{b.unit}</span>
          </div>
          <div className="mt-1.5 text-note text-ink-2">
            {d.live
              ? `Throughput now, ${fmtInt(d.pps)} packets per second`
              : d.running
                ? `Replay throughput, ${fmtInt(d.pps)} packets per second`
                : `Last measured throughput, ${fmtInt(d.pps)} packets per second`}
          </div>
        </div>
        <div className="ml-auto flex flex-col items-end gap-3">
          <Seg aria-label="Trace length">
            {WINDOWS.map(([w, label]) => (
              <SegButton key={w} pressed={window === w} onClick={() => setWindow(w)}>
                {label}
              </SegButton>
            ))}
          </Seg>
          <div className="flex flex-wrap gap-[18px] text-note">
            {SERIES.map((s) => (
              <span key={s.key} className="flex items-center gap-2 text-ink-2">
                <span className="h-0.5 w-3.5 rounded-[1px]" style={{ background: s.color }} />
                {s.label} <span className="text-ink tabular-nums">{fmtBits(rate[s.key])}</span>
              </span>
            ))}
          </div>
        </div>
      </div>
      <TraceChart points={timeline} />
      <div className="mt-1.5 flex items-center">
        <span className="text-ink-2">{d.live ? "" : "Times come from the capture file."}</span>
        <Button variant="ghost" small className="ml-auto" aria-expanded={table} onClick={() => setTable(!table)}>
          {table ? "Hide table" : "Show as table"}
        </Button>
      </div>
      {table && <TraceTable timeline={timeline} />}
    </Panel>
  );
}

const th = "sticky top-0 bg-panel px-2 py-1.5 text-left font-semibold whitespace-nowrap text-ink-2 border-b border-line";
const td = "border-b border-grid px-2 py-1 whitespace-nowrap";

function TraceTable({ timeline }: { timeline: Point[] }) {
  return (
    <div className="mt-2.5 max-h-[260px] overflow-auto rounded-ui border border-line">
      <table className="w-full border-collapse text-md tabular-nums">
        <thead>
          <tr>
            <th className={th}>Time</th>
            <th className={cx(th, "text-right")}>Inbound</th>
            <th className={cx(th, "text-right")}>Outbound</th>
            <th className={cx(th, "text-right")}>Local</th>
            <th className={cx(th, "text-right")}>Packets</th>
          </tr>
        </thead>
        <tbody>
          {[...timeline].reverse().map((p) => (
            <tr key={p.t}>
              <td className={td}>{fmtClock(p.t * 1000)}</td>
              <td className={cx(td, "text-right")}>{fmtBits(p.in)}</td>
              <td className={cx(td, "text-right")}>{fmtBits(p.out)}</td>
              <td className={cx(td, "text-right")}>{fmtBits(p.local)}</td>
              <td className={cx(td, "text-right")}>{fmtInt(p.pkts)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Tile({ label, value, unit, detail, spark }: { label: string; value: string; unit?: string; detail: ReactNode; spark?: ReactNode }) {
  return (
    <Panel className="relative grid grid-rows-[auto_auto_auto] gap-0.5 px-3.5 pt-3 pb-2.5">
      <div className="text-note text-ink-2">{label}</div>
      <div className="font-display text-[28px]/[1.15] font-normal">
        {value}
        {unit && <small className="ml-1 text-lead text-ink-2">{unit}</small>}
      </div>
      <div className="flex min-h-[18px] items-center gap-2.5 overflow-hidden text-md whitespace-nowrap text-ink-2">{detail}</div>
      {spark}
    </Panel>
  );
}

function Tiles({ d, history }: { d: Dashboard; history: { flows: number[]; hosts: number[] } }) {
  const t = (d.timeline ?? []).slice(-HIST);
  const by = bytes(d.bytes);
  const est = (d.tcpStates ?? []).find((s) => s.name === "ESTABLISHED");
  const a = d.alerts ?? {};
  const sevBits = (["critical", "high", "medium"] as const)
    .filter((s) => (a[s] ?? 0) > 0)
    .map((s) => <Sev key={s} sev={s}>{`${a[s]} ${s}`}</Sev>);
  return (
    <div className="col-span-12 grid grid-cols-6 gap-3 max-xl:grid-cols-3 max-md:grid-cols-2">
      <Tile label="Packets" value={fmtCompact(d.packets)} detail={`${fmtInt(d.pps)} per second`} spark={<Sparkline values={t.map((p) => p.pkts)} />} />
      <Tile
        label="Data"
        value={by.value}
        unit={by.unit}
        detail={
          <>
            <span>{`In ${fmtBytes(d.bytesIn)}`}</span>
            <span>{`Out ${fmtBytes(d.bytesOut)}`}</span>
          </>
        }
        spark={<Sparkline values={t.map((p) => p.in + p.out + p.local)} />}
      />
      <Tile
        label="Active connections"
        value={fmtInt(d.activeFlows)}
        detail={`${fmtInt(est ? est.count : 0)} established, ${fmtCompact(d.totalFlows)} seen`}
        spark={<Sparkline values={[...history.flows]} />}
      />
      <Tile label="Hosts" value={fmtInt(d.hosts)} detail="unique addresses seen" spark={<Sparkline values={[...history.hosts]} />} />
      <Tile
        label="Open alerts"
        value={fmtInt(a.open || 0)}
        detail={sevBits.length ? sevBits : a.total ? `${fmtInt(a.total)} in total, all reviewed` : "nothing suspicious so far"}
      />
      <Tile label="Dropped" value={fmtInt(d.dropped)} detail={`${fmtInt(d.malformed)} malformed`} />
    </div>
  );
}

function Talkers({ d }: { d: Dashboard }) {
  const hosts = d.topHosts ?? [];
  if (!hosts.length) return <EmptyNote>No hosts seen yet</EmptyNote>;
  const max = Math.max(...hosts.map((h) => h.sent + h.recv), 1);
  const head = "px-1.5 pt-0 pb-1.5 text-left text-md font-semibold text-ink-2";
  const cell = "border-t border-grid px-1.5 py-1 whitespace-nowrap tabular-nums group-hover:bg-hover";
  return (
    <table className="w-full border-collapse text-note">
      <thead>
        <tr>
          <th className={head}>Host</th>
          <th className={head}>Scope</th>
          <th className={cx(head, "text-right")}>Sent</th>
          <th className={cx(head, "text-right")}>Received</th>
          <th className={cx(head, "text-right")}>Connections</th>
        </tr>
      </thead>
      <tbody>
        {hosts.map((h) => (
          <tr key={h.addr} className="group">
            <td className={cell}>
              <span className="font-mono text-md">{h.addr}</span>
              {h.name && (
                <div className="max-w-[180px] overflow-hidden text-ellipsis text-ink-2" title={h.name}>
                  {h.name}
                </div>
              )}
            </td>
            <td className={cx(cell, "text-sm text-ink-2")}>{h.scope}</td>
            <td className={cx(cell, "text-right")}>{fmtBytes(h.sent)}</td>
            <td className={cx(cell, "text-right")}>{fmtBytes(h.recv)}</td>
            <td className={cx(cell, "text-right")}>
              {fmtInt(h.flows)}
              <span aria-hidden="true" className="ml-2 inline-block h-1.5 w-[54px] align-middle">
                <i className="block h-full min-w-px rounded-[0_3px_3px_0] bg-s-in" style={{ width: `${((h.sent + h.recv) / max) * 100}%` }} />
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function RecentAlerts({ d }: { d: Dashboard }) {
  const list = d.recentAlerts ?? [];
  if (!list.length) {
    return <EmptyNote>{d.running ? "Nothing suspicious so far. Alerts appear here the moment a rule fires." : "No alerts."}</EmptyNote>;
  }
  return (
    <ul className="m-0 list-none p-0">
      {list.map((a) => (
        <li
          key={a.id}
          tabIndex={0}
          role="button"
          onClick={() => goto("alerts", { alert: a.id })}
          onKeyDown={(e) => {
            if (e.key === "Enter") goto("alerts", { alert: a.id });
          }}
          className="grid cursor-pointer grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 rounded-[4px] border-t border-grid px-1 py-2 first:border-t-0 hover:bg-hover"
        >
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap" title={a.severity}>
            <SevIcon sev={a.severity} />
          </span>
          <span className="overflow-hidden text-ellipsis whitespace-nowrap">{a.title}</span>
          <span className="col-start-2 overflow-hidden text-md text-ellipsis whitespace-nowrap text-ink-2">
            {`${a.src}${a.dst ? " to " + a.dst : ""}, ${fmtAgo(parseTime(a.lastSeen), d.now)}`}
          </span>
        </li>
      ))}
    </ul>
  );
}
