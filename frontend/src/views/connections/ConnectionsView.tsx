// Connections: every tracked flow, sortable and searchable, with a detail drawer.

import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import { api, type ConnPage, type ConnRow } from "../../api/bridge";
import { errorToast, toast } from "../../components/overlays";
import { Button, Check, EmptyNote, Info, Input, KeyValues, Panel, PanelHead, Toolbar, cx } from "../../components/ui";
import { debounce, errorMessage, fmtBytes, fmtClock, fmtDuration, fmtInt } from "../../lib/format";
import { usePoll, useSize } from "../../lib/hooks";
import { showPackets, useApp } from "../../state/app";

const ROW = 24;

const STATE: Record<string, string> = {
  ESTABLISHED: "Established",
  SYN_SENT: "SYN sent",
  SYN_RCVD: "SYN received",
  CLOSING: "Closing",
  CLOSED: "Closed",
  RESET: "Reset",
  NEW: "New",
  ACTIVE: "Active",
  EXPIRED: "Expired",
};

type SortKey = "transport" | "app" | "client" | "server" | "host" | "state" | "process" | "pkts" | "bytesOut" | "bytesIn" | "duration";

const COLS: { key: SortKey; label: string; num?: boolean }[] = [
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

const CONN_COLS =
  "grid-cols-[62px_84px_minmax(150px,1.3fr)_minmax(150px,1.3fr)_minmax(140px,1.4fr)_104px_minmax(100px,1fr)_70px_80px_80px_74px]";

const CELL = "overflow-hidden px-2 text-ellipsis whitespace-nowrap";

const val = (r: ConnRow, k: SortKey) => (k === "pkts" ? r.pktsOut + r.pktsIn : r[k]);

function sortRows(rows: ConnRow[], key: SortKey | "", dir: number) {
  if (!key) return rows;
  return [...rows].sort((a, b) => {
    const x = val(a, key),
      y = val(b, key);
    if (typeof x === "number" && typeof y === "number") return (x - y) * dir;
    return String(x || "").localeCompare(String(y || ""), undefined, { numeric: true }) * dir;
  });
}

/** Split "1.2.3.4:443" or "[::1]:443" into address and port. */
export function splitAddr(s: string): [string, string] {
  const m = /^\[(.+)\]:(\d+)$/.exec(s) || /^([^:]+):(\d+)$/.exec(s);
  return m ? [m[1]!, m[2]!] : [s, ""];
}

export function conversationFilter(r: ConnRow) {
  const [ca, cp] = splitAddr(r.client),
    [sa, spt] = splitAddr(r.server);
  const parts = [r.transport.toLowerCase(), `host ${ca}`, `host ${sa}`];
  if (cp) parts.push(`port ${cp}`);
  if (spt && spt !== cp) parts.push(`port ${spt}`);
  return parts.join(" and ");
}

export function ConnectionsView({ active }: { active: boolean }) {
  const ready = useApp((s) => s.ready);
  const nav = useApp((s) => s.nav);
  const [page, setPage] = useState<ConnPage | null>(null);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [closed, setClosed] = useState(false);
  const [sort, setSort] = useState<{ key: SortKey | ""; dir: number }>({ key: "", dir: 1 });
  const [selected, setSelected] = useState(0);
  const busy = useRef(false);
  const query = useRef({ search, closed });
  query.current = { search, closed };

  const rows = useMemo(() => sortRows(page?.rows ?? [], sort.key, sort.dir), [page, sort]);

  const poll = async () => {
    if (busy.current) return;
    busy.current = true;
    try {
      const pg = await api.Connections(query.current.search, query.current.closed, 5000);
      setPage(pg);
      setError("");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      busy.current = false;
    }
  };
  usePoll(poll, 2000, active && ready, nav);

  // Typing waits for a pause; the checkbox reloads at once.
  const searchLater = useMemo(() => debounce(() => void poll(), 200), []);

  // The drawer follows its connection's latest numbers, and keeps the last
  // ones while the connection is not listed.
  const drawer = useRef<ConnRow | null>(null);
  const current = selected ? rows.find((r) => r.id === selected) : undefined;
  if (current) drawer.current = current;
  const shownRow = selected ? drawer.current : null;

  const select = (id: number) => {
    setSelected(id);
    drawer.current = rows.find((x) => x.id === id) ?? null;
  };

  const body = useRef<HTMLDivElement>(null);
  const { height } = useSize(body);
  const [scrollTop, setScrollTop] = useState(0);
  const first = Math.max(0, Math.floor(scrollTop / ROW) - 8);
  const last = Math.min(rows.length, Math.ceil((scrollTop + (height || 400)) / ROW) + 8);

  const onKeyDown = (e: KeyboardEvent) => {
    const b = body.current;
    if (!rows.length || !b || !["ArrowDown", "ArrowUp", "Escape"].includes(e.key)) return;
    e.preventDefault();
    if (e.key === "Escape") return select(0);
    let i = rows.findIndex((r) => r.id === selected);
    i = Math.max(0, Math.min(rows.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)));
    select(rows[i]!.id);
    const y = i * ROW;
    if (y < b.scrollTop) b.scrollTop = y;
    else if (y + ROW > b.scrollTop + b.clientHeight) b.scrollTop = y + ROW - b.clientHeight;
  };

  let info = error;
  if (!error && page) {
    const shown = page.shown > rows.length ? `${fmtInt(rows.length)} of ${fmtInt(page.shown)} shown` : `${fmtInt(rows.length)} shown`;
    info = `${fmtInt(page.active)} active, ${fmtInt(page.total)} seen, ${shown}`;
  }

  const exportCSV = async () => {
    try {
      const r = await api.ExportConnections();
      if (r?.path) toast(`Saved ${fmtInt(r.count)} connections to ${r.path}`);
    } catch (e) {
      errorToast(e);
    }
  };

  const open = !!shownRow;
  return (
    <section
      id="view-connections"
      role="tabpanel"
      aria-label="Connections"
      hidden={!active}
      className="absolute inset-0 flex flex-col gap-3 overflow-hidden p-4"
    >
      <Toolbar>
        <Input
          id="cn-search"
          className="w-[340px]"
          placeholder="Search address, host name, process, app or tag"
          aria-label="Search connections"
          spellCheck={false}
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            query.current.search = e.target.value;
            searchLater();
          }}
        />
        <Check
          label="Include finished connections"
          checked={closed}
          onChange={(e) => {
            setClosed(e.target.checked);
            query.current.closed = e.target.checked;
            void poll();
          }}
        />
        <span className="flex-1" />
        <Info>{info}</Info>
        <Button onClick={exportCSV}>Export CSV</Button>
      </Toolbar>

      <div className={cx("grid min-h-0 flex-1", open ? "grid-cols-[1fr_360px] gap-3 max-md:grid-cols-1" : "grid-cols-[1fr_0] gap-0")}>
        <Panel as="div" className="flex min-h-0 flex-col overflow-hidden">
          <div className={cx("grid h-[30px] flex-none items-center border-b border-line pr-2.5 text-md font-semibold text-ink-2", CONN_COLS)}>
            {COLS.map((c) => {
              const on = sort.key === c.key;
              return (
                <div key={c.key} className={cx(CELL, c.num && "text-right")}>
                  <button
                    type="button"
                    aria-sort={on ? (sort.dir > 0 ? "ascending" : "descending") : undefined}
                    onClick={() => setSort(on ? { key: c.key, dir: -sort.dir } : { key: c.key, dir: c.num ? -1 : 1 })}
                    className="inline-flex cursor-pointer items-center gap-1 font-semibold focus-visible:rounded-none focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-accent"
                  >
                    {c.label}
                    {on && (
                      <span aria-hidden="true" className="text-2xs text-ink-2">
                        {sort.dir > 0 ? "▲" : "▼"}
                      </span>
                    )}
                  </button>
                </div>
              );
            })}
          </div>
          <div
            ref={body}
            tabIndex={0}
            aria-label="Connection list"
            onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
            onKeyDown={onKeyDown}
            className="relative flex-1 overflow-x-hidden overflow-y-auto outline-none focus-visible:shadow-[inset_0_0_0_2px_var(--color-accent)]"
          >
            <div className="relative" style={{ height: rows.length * ROW }}>
              {!rows.length && (
                <EmptyNote className="p-3.5">
                  {search ? "No connections match the search." : "No connections yet. They appear as soon as traffic is captured."}
                </EmptyNote>
              )}
              {rows.slice(first, last).map((r, k) => (
                <div
                  key={r.id}
                  onClick={() => select(r.id)}
                  style={{ top: (first + k) * ROW }}
                  className={cx(
                    "absolute right-0 left-0 grid h-row cursor-default items-center border-l-2 text-md",
                    CONN_COLS,
                    r.id === selected ? "border-l-accent bg-accent-wash" : "border-l-transparent hover:bg-hover",
                  )}
                >
                  <div className={CELL}>{r.transport}</div>
                  <div className={CELL}>{r.app || ""}</div>
                  <div className={cx(CELL, "font-mono text-md")} title={r.client}>
                    {r.client}
                  </div>
                  <div className={cx(CELL, "font-mono text-md")} title={r.server}>
                    {r.server}
                  </div>
                  <div className={CELL} title={r.host}>
                    {r.host || ""}
                  </div>
                  <div className={CELL}>
                    <span className={cx("text-sm", r.active ? "text-ink" : "text-ink-2")}>{STATE[r.state] ?? r.state}</span>
                  </div>
                  <div className={CELL} title={r.pid ? `${r.process} (PID ${r.pid})` : ""}>
                    {r.process || ""}
                  </div>
                  <div className={cx(CELL, "text-right tabular-nums")}>{fmtInt(r.pktsOut + r.pktsIn)}</div>
                  <div className={cx(CELL, "text-right tabular-nums")}>{fmtBytes(r.bytesOut)}</div>
                  <div className={cx(CELL, "text-right tabular-nums")}>{fmtBytes(r.bytesIn)}</div>
                  <div className={cx(CELL, "text-right tabular-nums")}>{fmtDuration(r.duration)}</div>
                </div>
              ))}
            </div>
          </div>
        </Panel>
        {shownRow && <Drawer r={shownRow} onClose={() => select(0)} />}
      </div>
    </section>
  );
}

function Drawer({ r, onClose }: { r: ConnRow; onClose: () => void }) {
  return (
    <Panel as="aside" className="flex min-h-0 flex-col overflow-hidden">
      <PanelHead
        title={r.host || r.app || r.transport}
        tools={
          <Button variant="ghost" small onClick={onClose} aria-label="Close details">
            Close
          </Button>
        }
      />
      <div className="overflow-auto px-3.5 pt-1 pb-3.5">
        <KeyValues
          className="mt-2.5"
          items={[
            ["Protocol", r.transport + (r.app ? `, ${r.app}` : "")],
            ["Client", r.client, true],
            ["Server", r.server, true],
            ["Server scope", r.scope],
            ["Host name", r.host],
            ["State", STATE[r.state] ?? r.state],
            ["Process", r.process ? `${r.process}${r.pid ? ` (PID ${r.pid})` : ""}` : ""],
            ["First seen", r.firstSeen ? fmtClock(r.firstSeen) : ""],
            ["Duration", fmtDuration(r.duration)],
            ["Idle for", r.active ? fmtDuration(r.idle) : ""],
            ["Sent", `${fmtBytes(r.bytesOut)} in ${fmtInt(r.pktsOut)} packets`],
            ["Received", `${fmtBytes(r.bytesIn)} in ${fmtInt(r.pktsIn)} packets`],
            ["TLS", r.tls],
            ["JA3 fingerprint", r.ja3, true],
          ]}
        />
        {r.tags && r.tags.length > 0 && (
          <div className="mt-3.5">
            <div className="mb-1.5 text-ink-2">Flagged as</div>
            <div className="flex flex-wrap gap-1.5">
              {r.tags.map((t) => (
                <span key={t} className="rounded-[10px] border border-line bg-raised px-2 py-px text-sm text-ink">
                  {t}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
      <div className="flex gap-2 border-t border-line px-3.5 py-3">
        <Button onClick={() => showPackets(conversationFilter(r))}>Show packets</Button>
        <Button variant="ghost" onClick={() => showPackets(`host ${splitAddr(r.server)[0]}`)}>
          All traffic with server
        </Button>
      </div>
    </Panel>
  );
}
