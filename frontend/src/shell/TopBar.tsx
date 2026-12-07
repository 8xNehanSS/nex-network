import { Button, StateDot, cx, type DotState } from "../components/ui";
import { fmtInt } from "../lib/format";
import { goto, openSource, restartLast, stopCapture, useApp, type View } from "../state/app";

const TABS: [View, string][] = [
  ["overview", "Overview"],
  ["packets", "Packets"],
  ["connections", "Connections"],
  ["alerts", "Alerts"],
  ["rules", "Rules"],
];

export function captureState(d: { error: string; running: boolean; live: boolean } | null): DotState {
  if (!d) return "idle";
  return d.error ? "error" : d.running ? (d.live ? "live" : "replay") : "idle";
}

export function TopBar() {
  const view = useApp((s) => s.view);
  const d = useApp((s) => s.dash);
  const last = useApp((s) => s.last);
  const open = d?.alerts?.open ?? 0;

  return (
    <header className="flex h-12 items-center gap-6 border-b border-line px-4 [grid-area:top]">
      <div className="flex items-center gap-2.5 font-display text-[16px]/none font-semibold tracking-[0.01em]">
        <svg viewBox="0 0 24 24" aria-hidden="true" className="size-[22px]">
          <rect x="1" y="1" width="22" height="22" rx="5" fill="#1a2431" stroke="#36465d" />
          <path
            d="M4 14h3l2-6 3 10 2.5-7 1.5 3H20"
            fill="none"
            stroke="#338ced"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
        <span className="max-md:hidden">NexNetwork</span>
      </div>

      <nav className="flex h-full gap-1" role="tablist" aria-label="Views">
        {TABS.map(([v, label]) => (
          <button
            key={v}
            type="button"
            role="tab"
            aria-selected={view === v}
            onClick={() => goto(v)}
            className={cx(
              "relative flex h-full items-center gap-1.5 border-0 bg-transparent px-3 text-body hover:text-ink max-md:px-2",
              view === v
                ? "text-ink after:absolute after:right-3 after:-bottom-px after:left-3 after:h-0.5 after:rounded-[2px_2px_0_0] after:bg-accent"
                : "text-ink-2",
            )}
          >
            {label}
            {v === "alerts" && open > 0 && (
              <span
                aria-label="open alerts"
                className="min-w-[18px] rounded-[9px] border border-line bg-raised px-[5px] text-center text-xs/4 text-ink"
              >
                {fmtInt(open)}
              </span>
            )}
          </button>
        ))}
      </nav>

      <div className="ml-auto flex items-center gap-2">
        <button
          type="button"
          title="Choose what to capture"
          onClick={openSource}
          className="flex h-[30px] max-w-[360px] items-center gap-2 rounded-ui border border-line bg-raised px-2.5 hover:border-axis"
        >
          <StateDot state={captureState(d)} />
          <span className="overflow-hidden text-ellipsis whitespace-nowrap">{d?.source || "Choose a source"}</span>
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" className="flex-none text-ink-2">
            <path d="M2 3.5l3 3 3-3" fill="none" stroke="currentColor" strokeWidth="1.4" />
          </svg>
        </button>
        {d?.running && <Button onClick={stopCapture}>Stop</Button>}
        {d && !d.running && last && <Button onClick={restartLast}>{"file" in last ? "Replay again" : "Start again"}</Button>}
      </div>
    </header>
  );
}
