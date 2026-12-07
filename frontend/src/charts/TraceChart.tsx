// The throughput trace: three series over time, with a crosshair and a
// tooltip that follow the pointer or the arrow keys.

import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import type { Point } from "../api/bridge";
import { hideTip, showTip } from "../components/overlays";
import { axisBits, fmtBits, fmtClock, fmtInt, niceTicks } from "../lib/format";
import { useSize } from "../lib/hooks";
import { AXIS_TEXT, BASELINE, GRIDLINE, SURFACE } from "./marks";

export const SERIES = [
  { key: "in", label: "Inbound", color: "#338ced" },
  { key: "out", label: "Outbound", color: "#e76624" },
  { key: "local", label: "Local", color: "#00a888" },
] as const;

const M = { l: 52, r: 10, t: 8, b: 24 };

function geometry(points: Point[], width: number, h: number) {
  const w = Math.max(200, width);
  const n = points.length;
  const max = Math.max(1, ...points.map((p) => Math.max(p.in, p.out, p.local)));
  const { max: top, ticks } = niceTicks(max, 4);
  const pw = w - M.l - M.r,
    ph = h - M.t - M.b;
  const x = (i: number) => M.l + (n <= 1 ? 0 : (i / (n - 1)) * pw);
  const y = (v: number) => M.t + ph - (v / top) * ph;
  return { w, n, pw, ph, top, ticks, x, y };
}

export function TraceChart({ points, height = 220 }: { points: Point[]; height?: number }) {
  const box = useRef<HTMLDivElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const { width } = useSize(box);
  const g = useMemo(() => geometry(points, width, height), [points, width, height]);
  const [hover, setHover] = useState(-1);
  const at = useRef<{ x: number; y: number } | null>(null);

  // The tooltip follows the hovered sample, also as new data arrives.
  const p = hover >= 0 ? points[hover] : undefined;
  useEffect(() => {
    if (!p || !at.current) return;
    showTip(at.current.x, at.current.y, fmtClock(p.t * 1000), [
      ...SERIES.map((s) => ({ key: s.color, value: fmtBits(p[s.key]), label: s.label })),
      { key: null, value: fmtInt(p.pkts), label: "packets" },
    ]);
  }, [p]);

  const clear = () => {
    setHover(-1);
    hideTip();
  };

  const onPointerMove = (e: PointerEvent) => {
    if (g.n < 2 || !svg.current) return;
    const rect = svg.current.getBoundingClientRect();
    const i = Math.max(0, Math.min(g.n - 1, Math.round(((e.clientX - rect.left - M.l) / g.pw) * (g.n - 1))));
    at.current = { x: e.clientX, y: e.clientY };
    setHover(i);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (g.n < 2 || !svg.current) return;
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    let i = hover < 0 ? g.n - 1 : hover;
    if (e.key === "ArrowLeft") i = Math.max(0, i - 1);
    if (e.key === "ArrowRight") i = Math.min(g.n - 1, i + 1);
    if (e.key === "Home") i = 0;
    if (e.key === "End") i = g.n - 1;
    const rect = svg.current.getBoundingClientRect();
    at.current = { x: rect.left + g.x(i), y: rect.top + M.t + 10 };
    setHover(i);
  };

  // Time labels on whole 15 s, 30 s, 1 min or 2 min marks.
  const step = g.n <= 70 ? 15 : g.n <= 130 ? 30 : g.n <= 310 ? 60 : 120;
  const xLabels: { x: number; text: string }[] = [];
  if (g.n > 1) {
    points.forEach((pt, i) => {
      if (pt.t % step !== 0) return;
      const xx = g.x(i);
      if (xx < M.l + 24 || xx > g.w - M.r - 24) return;
      xLabels.push({ x: xx, text: fmtClock(pt.t * 1000).slice(0, step >= 60 ? 5 : 8) });
    });
  }

  const paths = SERIES.map((s) => {
    let d = "";
    points.forEach((pt, i) => {
      d += (i ? "L" : "M") + g.x(i).toFixed(1) + "," + g.y(pt[s.key]).toFixed(1);
    });
    const area = d ? `${d}L${g.x(g.n - 1).toFixed(1)},${g.y(0)}L${g.x(0).toFixed(1)},${g.y(0)}Z` : "";
    return { ...s, line: d, area };
  });
  const back = [...paths].reverse(); // inbound draws last, on top

  const cx = Math.round(g.x(hover)) + 0.5;

  return (
    <div ref={box} className="relative mt-3.5">
      <svg
        ref={svg}
        width={g.w}
        height={height}
        viewBox={`0 0 ${g.w} ${height}`}
        role="img"
        tabIndex={0}
        aria-label="Throughput over time"
        className="block w-full overflow-visible"
        onKeyDown={onKeyDown}
        onBlur={clear}
      >
        <g>
          {g.ticks.map((v) => {
            const yy = Math.round(g.y(v)) + 0.5;
            return (
              <g key={v}>
                <line className={v === 0 ? BASELINE : GRIDLINE} x1={M.l} x2={g.w - M.r} y1={yy} y2={yy} />
                <text className={AXIS_TEXT} x={M.l - 8} y={yy + 4} textAnchor="end">
                  {axisBits(v)}
                </text>
              </g>
            );
          })}
        </g>
        <g>
          {xLabels.map((l) => (
            <text key={l.text} className={AXIS_TEXT} x={l.x} y={height - 6} textAnchor="middle">
              {l.text}
            </text>
          ))}
        </g>
        <g>
          {back.map((s) => (
            <path key={"a" + s.key} d={s.area} fill={s.color} fillOpacity="0.1" stroke="none" />
          ))}
          {back.map((s) => (
            <path
              key={"l" + s.key}
              d={s.line}
              fill="none"
              stroke={s.color}
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          ))}
        </g>
        <line
          className="pointer-events-none stroke-ink-2 [shape-rendering:crispEdges]"
          strokeWidth={1}
          visibility={hover >= 0 && p ? "visible" : "hidden"}
          x1={cx}
          x2={cx}
          y1={M.t}
          y2={M.t + g.ph}
        />
        <g visibility={hover >= 0 && p ? "visible" : "hidden"}>
          {p &&
            SERIES.map((s) => (
              <circle key={s.key} r="4" fill={s.color} stroke={SURFACE} strokeWidth="2" cx={g.x(hover)} cy={g.y(p[s.key])} />
            ))}
        </g>
        <rect
          fill="transparent"
          x={M.l}
          y={M.t}
          width={Math.max(0, g.pw)}
          height={Math.max(0, g.ph)}
          onPointerMove={onPointerMove}
          onPointerLeave={clear}
        />
      </svg>
    </div>
  );
}
