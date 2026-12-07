// Bar lists, the packet-size column chart and tile sparklines.

import { memo, useRef, useState } from "react";
import type { Item } from "../api/bridge";
import { tipHandlers, type Tip } from "../components/overlays";
import { EmptyNote } from "../components/ui";
import { fmtInt, niceTicks } from "../lib/format";
import { useSize } from "../lib/hooks";
import { AXIS_TEXT, BASELINE, GRIDLINE } from "./marks";

// ---------- bar list ----------

export interface BarItem {
  name: string;
  hint?: string;
  value: number;
  display: string;
  tip?: Tip;
}

/** Horizontal bars, one series. */
export function BarList({ items, empty = "Nothing yet" }: { items: BarItem[]; empty?: string }) {
  const max = Math.max(...items.map((i) => i.value), 1);
  return (
    <div className="grid gap-0.5">
      {!items.length && <EmptyNote>{empty}</EmptyNote>}
      {items.map((it, i) => (
        <div
          key={i + it.name}
          tabIndex={0}
          aria-label={`${it.name}: ${it.display}`}
          className="group grid h-[26px] cursor-default grid-cols-[minmax(80px,38%)_1fr_auto] items-center gap-2.5 rounded-[4px] px-1 hover:bg-hover focus-visible:bg-hover"
          {...(it.tip ? tipHandlers(() => it.tip!) : {})}
        >
          <span className="overflow-hidden text-ellipsis whitespace-nowrap" title={it.name}>
            {it.name}
            {it.hint && <span className="ml-1.5 text-ink-2">{it.hint}</span>}
          </span>
          <span className="relative h-2.5">
            <span
              className="absolute top-0 bottom-0 left-0 min-w-0.5 rounded-[0_4px_4px_0] bg-s-in group-hover:bg-accent-light group-focus-visible:bg-accent-light"
              style={{ width: `${Math.max(0.4, (it.value / max) * 100)}%` }}
            />
          </span>
          <span className="min-w-16 text-right text-md text-ink tabular-nums">{it.display}</span>
        </div>
      ))}
    </div>
  );
}

// ---------- column chart ----------

function colPath(x: number, y: number, w: number, h: number, r: number) {
  r = Math.min(r, w / 2, h);
  if (h <= 0) return "";
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

interface ColumnProps {
  items: Item[];
  height?: number;
  fmt?: (n: number) => string;
  unit?: string;
}

/** Vertical columns for an ordered category axis (packet size buckets). */
export function ColumnChart(props: ColumnProps) {
  const box = useRef<HTMLDivElement>(null);
  const { width } = useSize(box);
  return (
    <div ref={box} className="relative">
      <Columns {...props} width={Math.max(220, width || 320)} />
    </div>
  );
}

const Columns = memo(function Columns({ items, height = 180, fmt = fmtInt, unit = "packets", width: w }: ColumnProps & { width: number }) {
  const [hover, setHover] = useState(-1);
  const m = { l: 44, r: 6, t: 10, b: 24 };
  const pw = w - m.l - m.r,
    ph = height - m.t - m.b;
  const total = items.reduce((a, i) => a + i.value, 0);
  const { max, ticks } = niceTicks(Math.max(1, ...items.map((i) => i.value)), 3);
  const band = pw / items.length;
  const cw = Math.min(24, band * 0.62);
  return (
    <svg
      width={w}
      height={height}
      viewBox={`0 0 ${w} ${height}`}
      role="img"
      aria-label="Packet size distribution"
      className="block w-full overflow-visible"
    >
      {ticks.map((v) => {
        const yy = Math.round(m.t + ph - (v / max) * ph) + 0.5;
        return (
          <g key={v}>
            <line className={v === 0 ? BASELINE : GRIDLINE} x1={m.l} x2={w - m.r} y1={yy} y2={yy} />
            <text className={AXIS_TEXT} x={m.l - 8} y={yy + 4} textAnchor="end">
              {v >= 10000 ? `${+(v / 1000).toFixed(0)}k` : fmtInt(v)}
            </text>
          </g>
        );
      })}
      {items.map((it, i) => {
        const h = (it.value / max) * ph;
        const x = m.l + band * i + (band - cw) / 2;
        const tip = tipHandlers(() => [
          `${it.name} bytes`,
          [
            { key: null, value: fmt(it.value), label: unit },
            { key: null, value: total ? `${((it.value / total) * 100).toFixed(1)}%` : "0%", label: "of all packets" },
          ],
        ]);
        return (
          <g
            key={it.name}
            tabIndex={0}
            aria-label={`${it.name} bytes: ${fmt(it.value)} ${unit}`}
            {...tip}
            onPointerEnter={() => setHover(i)}
            onPointerLeave={() => {
              setHover(-1);
              tip.onPointerLeave();
            }}
          >
            <rect x={m.l + band * i} y={m.t} width={band} height={ph} fill="transparent" />
            <path d={colPath(x, m.t + ph - h, cw, h, 4)} fill={hover === i ? "#5aa3f1" : "#338ced"} />
            <text className={AXIS_TEXT} x={x + cw / 2} y={height - 6} textAnchor="middle">
              {it.name}
            </text>
          </g>
        );
      })}
    </svg>
  );
});

// ---------- sparkline ----------

/** De-emphasised history line with the current value marked in the accent. */
export function Sparkline({ values, w = 84, h = 28 }: { values: number[]; w?: number; h?: number }) {
  let d = "";
  let last: [number, number] | null = null;
  if (values.length >= 2) {
    const max = Math.max(...values),
      min = Math.min(...values);
    const span = max - min || 1;
    const x = (i: number) => 2 + (i / (values.length - 1)) * (w - 6);
    const y = (v: number) => h - 3 - ((v - min) / span) * (h - 6);
    values.forEach((v, i) => {
      d += (i ? "L" : "M") + x(i).toFixed(1) + "," + y(v).toFixed(1);
    });
    last = [x(values.length - 1), y(values[values.length - 1]!)];
  }
  return (
    <svg viewBox={`0 0 ${w} ${h}`} aria-hidden="true" className="absolute top-3.5 right-3 h-7 w-[84px]">
      {last && (
        <>
          <path d={d} fill="none" stroke="#4a5a70" strokeWidth="1.5" strokeLinejoin="round" />
          <circle cx={last[0]} cy={last[1]} r="2.5" fill="#338ced" />
        </>
      )}
    </svg>
  );
}
