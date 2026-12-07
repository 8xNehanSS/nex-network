import type { ReactNode } from "react";
import { StateDot, cx } from "../components/ui";
import { fmtDuration, fmtInt } from "../lib/format";
import { useApp } from "../state/app";
import { captureState } from "./TopBar";

/** Packets the packet list keeps (engine ring size). */
const BUFFER = 100000;

function Cell({ children, title, className }: { children: ReactNode; title?: string; className?: string }) {
  return (
    <div
      title={title}
      className={cx(
        "flex items-center gap-1.5 border-r border-line px-3 whitespace-nowrap last:ml-auto last:border-r-0 last:border-l",
        className,
      )}
    >
      {children}
    </div>
  );
}

const B = ({ children }: { children: ReactNode }) => <b className="font-medium text-ink">{children}</b>;

export function StatusBar() {
  const d = useApp((s) => s.dash);
  const env = useApp((s) => s.env);

  let cells: ReactNode = null;
  if (d) {
    let status;
    if (d.error) status = "Capture stopped with an error";
    else if (d.running) status = d.live ? "Capturing" : "Replaying file";
    else if (d.finished) status = d.live ? "Stopped" : "Replay finished";
    else if (d.source) status = "Stopped";
    else status = "Idle";
    const dot = captureState({ ...d, error: "" });
    const buffered = Math.min(d.packets, BUFFER);

    cells = (
      <>
        <Cell>
          <StateDot state={dot} still />
          <B>{status}</B>
        </Cell>
        {(d.source || d.packets > 0) && (
          <>
            <Cell>
              {d.live ? "Elapsed" : "Capture span"}
              <B>{fmtDuration(d.elapsed)}</B>
            </Cell>
            <Cell>
              Packets<B>{fmtInt(d.packets)}</B>
            </Cell>
            <Cell>
              Connections<B>{fmtInt(d.totalFlows)}</B>
            </Cell>
            <Cell title="Packets the capture could not keep up with">
              Dropped<B>{fmtInt(d.dropped)}</B>
            </Cell>
            <Cell title={`The packet list keeps the newest ${fmtInt(BUFFER)} packets`}>
              Buffer<B>{`${Math.round((buffered / BUFFER) * 100)}%`}</B>
            </Cell>
          </>
        )}
        {d.error ? (
          <Cell title={d.error} className="text-ink">
            {d.error}
          </Cell>
        ) : (
          <Cell>
            {env.elevated ? "Administrator" : "Standard user"}
            <B>{`NexNetwork ${env.version || ""}`}</B>
          </Cell>
        )}
      </>
    );
  }

  return (
    <footer
      aria-live="off"
      className="flex h-[26px] items-stretch border-t border-line text-md text-ink-2 tabular-nums [grid-area:status]"
    >
      {cells}
    </footer>
  );
}
