// Packets: filterable live packet list, decoded layer tree and hex dump.

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from "react";
import { api, type PacketDetail, type PacketRow } from "../../api/bridge";
import { errorToast, toast } from "../../components/overlays";
import { SevIcon } from "../../components/sev";
import { Button, Check, Info, Input, Panel, Toolbar, cx } from "../../components/ui";
import { debounce, errorMessage, fmtInt } from "../../lib/format";
import { usePoll, useSize } from "../../lib/hooks";
import { useApp } from "../../state/app";
import { DetailPane } from "./DetailPane";

const ROW = 24;
const INITIAL = 20000;
const MAX_ROWS = 100000;

export const PK_COLS = "grid-cols-[76px_96px_minmax(120px,1fr)_minmax(120px,1fr)_86px_64px_minmax(260px,3fr)]";

export interface Selected {
  detail: PacketDetail;
  row: PacketRow | undefined;
  n: number; // a fresh pane for each selection
}

export function PacketsView({ active }: { active: boolean }) {
  const ready = useApp((s) => s.ready);
  const nav = useApp((s) => s.nav);
  const filterRequest = useApp((s) => s.filterRequest);

  // The list grows in place; version re-renders it.
  const st = useRef({
    rows: [] as PacketRow[],
    next: 0,
    epoch: -1,
    filter: "",
    busy: false,
    forceAgain: false,
    headCut: false,
    total: 0,
    programmatic: false,
    scrollTo: -1, // after the next render, for rows cut from the head
  });
  const [version, setVersion] = useState(0);
  const [info, setInfo] = useState("");
  const [follow, setFollowState] = useState(true);
  const followRef = useRef(true);
  const setFollow = (v: boolean) => {
    followRef.current = v;
    setFollowState(v);
  };

  const [text, setText] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [invalidMsg, setInvalidMsg] = useState("");

  const selRef = useRef(0);
  const [selected, setSelectedState] = useState(0);
  const setSelected = (seq: number) => {
    selRef.current = seq;
    setSelectedState(seq);
  };
  const [detail, setDetail] = useState<Selected | null>(null);
  const [detailMsg, setDetailMsg] = useState("");

  const body = useRef<HTMLDivElement>(null);
  const { height: viewH } = useSize(body);
  const [scrollTop, setScrollTop] = useState(0);

  const clearDetail = useCallback((msg?: string) => {
    if (!msg) setSelected(0);
    setDetail(null);
    setDetailMsg(msg ?? "");
  }, []);

  const infoText = () => {
    const s = st.current;
    let t = s.filter ? `${fmtInt(s.rows.length)} matching` : `${fmtInt(s.rows.length)} packets`;
    if (s.filter) t += ` of ${fmtInt(s.total)}`;
    if (s.headCut) t += ", older ones not shown";
    return t;
  };

  const poll = useCallback(
    async (force = false): Promise<void> => {
      const s = st.current;
      if (s.busy) {
        if (force) s.forceAgain = true;
        return;
      }
      s.busy = true;
      try {
        let fresh = force || s.epoch < 0;
        let pg = await api.Packets(fresh ? 0 : s.next, s.filter, fresh ? INITIAL : 5000);
        if (!fresh && pg.epoch !== s.epoch) {
          fresh = true;
          pg = await api.Packets(0, s.filter, INITIAL);
        }
        if (pg.error) {
          setInfo(pg.error);
          return;
        }
        s.epoch = pg.epoch;
        s.total = pg.total;
        if (fresh) {
          s.rows = pg.rows;
          s.headCut = pg.gap;
          if (!s.rows.some((r) => r[0] === selRef.current)) clearDetail();
        } else if (pg.rows.length) {
          for (const r of pg.rows) s.rows.push(r);
          if (pg.gap) s.headCut = true;
        }
        s.next = pg.next;

        let cut = 0;
        while (cut < s.rows.length && s.rows[cut]![0] < pg.oldest) cut++;
        if (s.rows.length - cut > MAX_ROWS) cut = s.rows.length - MAX_ROWS;
        if (cut) {
          s.rows.splice(0, cut);
          s.headCut = true;
          if (!followRef.current && body.current) s.scrollTo = Math.max(0, body.current.scrollTop - cut * ROW);
        }
        setInfo(infoText());
        setVersion((v) => v + 1);
      } catch (e) {
        setInfo(errorMessage(e));
      } finally {
        s.busy = false;
        if (s.forceAgain) {
          s.forceAgain = false;
          void poll(true);
        }
      }
    },
    [clearDetail],
  );

  const scrollToEnd = useCallback(() => {
    const b = body.current;
    if (!b) return;
    const target = Math.max(0, st.current.rows.length * ROW - b.clientHeight);
    if (Math.abs(b.scrollTop - target) > 1) {
      st.current.programmatic = true;
      b.scrollTop = target;
    }
    setScrollTop(b.scrollTop);
  }, []);

  // After new rows render: keep the view on the same packets, or follow the end.
  useLayoutEffect(() => {
    const b = body.current;
    if (!b) return;
    const s = st.current;
    if (s.scrollTo >= 0) {
      s.programmatic = true;
      b.scrollTop = s.scrollTo;
      s.scrollTo = -1;
    }
    if (followRef.current) scrollToEnd();
    else setScrollTop(b.scrollTop);
  }, [version, scrollToEnd]);

  usePoll(() => poll(), 500, active && ready, nav);

  const applyFilter = async (expr: string) => {
    const msg = await api.ValidateFilter(expr).catch((e: unknown) => errorMessage(e));
    if (msg) {
      setInvalid(true);
      setInfo(msg);
      return;
    }
    st.current.filter = expr;
    setFollow(true);
    await poll(true);
  };

  const showFilter = (expr: string) => {
    setText(expr);
    setInvalid(false);
    void applyFilter(expr);
  };

  // Another view asked for a filter (Show packets, Show related packets).
  const handled = useRef(0);
  useEffect(() => {
    if (filterRequest && filterRequest.n !== handled.current) {
      handled.current = filterRequest.n;
      showFilter(filterRequest.expr);
    }
    // showFilter only uses refs and state setters, so it need not be a dependency.
  }, [filterRequest]);

  const validate = useMemo(
    () =>
      debounce(async (expr: string) => {
        const msg = await api.ValidateFilter(expr.trim()).catch(() => "");
        setInvalid(!!msg);
        setInvalidMsg(msg || "");
      }, 250),
    [],
  );

  const select = async (seq: number, byClick: boolean) => {
    setSelected(seq);
    if (byClick && followRef.current) setFollow(false);
    try {
      const d = await api.PacketDetail(seq);
      if (selRef.current !== seq) return;
      if (!d) return clearDetail("packet not found");
      const row = st.current.rows.find((r) => r[0] === d.seq);
      setDetail((prev) => ({ detail: d, row, n: (prev?.n ?? 0) + 1 }));
      setDetailMsg("");
    } catch (e) {
      clearDetail(errorMessage(e));
    }
  };

  const onScroll = () => {
    const b = body.current!;
    setScrollTop(b.scrollTop);
    const s = st.current;
    if (s.programmatic) {
      s.programmatic = false;
      return;
    }
    const atEnd = b.scrollTop + b.clientHeight >= b.scrollHeight - ROW * 2;
    if (!atEnd && followRef.current) setFollow(false);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const rows = st.current.rows;
    const b = body.current;
    if (!rows.length || !b) return;
    const page = Math.max(1, Math.floor(b.clientHeight / ROW) - 1);
    let idx = rows.findIndex((r) => r[0] === selRef.current);
    const moves: Record<string, number> = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page };
    const mv = moves[e.key];
    if (mv !== undefined) idx = idx < 0 ? (mv > 0 ? 0 : rows.length - 1) : idx + mv;
    else if (e.key === "Home") idx = 0;
    else if (e.key === "End") idx = rows.length - 1;
    else return;
    e.preventDefault();
    idx = Math.max(0, Math.min(rows.length - 1, idx));
    void select(rows[idx]![0], false);
    const y = idx * ROW;
    if (y < b.scrollTop) b.scrollTop = y;
    else if (y + ROW > b.scrollTop + b.clientHeight) b.scrollTop = y + ROW - b.clientHeight;
  };

  const exportPcap = async () => {
    try {
      const r = await api.ExportPcap();
      if (r?.path) toast(`Saved ${fmtInt(r.count)} packets to ${r.path}`);
    } catch (e) {
      errorToast(e);
    }
  };

  // ---------- splitter ----------

  const split = useRef<HTMLDivElement>(null);
  const [detailH, setDetailH] = useState<number | null>(null);
  const drag = useRef<{ y: number; h: number } | null>(null);
  const paneHeight = () => (split.current!.lastElementChild as HTMLElement).getBoundingClientRect().height;
  const clampH = (h: number) => Math.max(140, Math.min(split.current!.clientHeight - 126, h));
  const splitter = {
    onPointerDown: (e: PointerEvent<HTMLDivElement>) => {
      drag.current = { y: e.clientY, h: paneHeight() };
      e.currentTarget.setPointerCapture(e.pointerId);
    },
    onPointerMove: (e: PointerEvent) => {
      if (drag.current) setDetailH(clampH(drag.current.h - (e.clientY - drag.current.y)));
    },
    onPointerUp: (e: PointerEvent<HTMLDivElement>) => {
      e.currentTarget.releasePointerCapture(e.pointerId);
      drag.current = null;
    },
    onKeyDown: (e: KeyboardEvent) => {
      if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
      e.preventDefault();
      setDetailH(clampH(paneHeight() + (e.key === "ArrowUp" ? 24 : -24)));
    },
  };

  // ---------- rows in view ----------

  const rows = st.current.rows;
  const h = viewH || 400;
  const first = Math.max(0, Math.floor(scrollTop / ROW) - 8);
  const last = Math.min(rows.length, Math.ceil((scrollTop + h) / ROW) + 8);
  const visible: { r: PacketRow; i: number }[] = [];
  for (let i = first; i < last; i++) visible.push({ r: rows[i]!, i });

  return (
    <section
      id="view-packets"
      role="tabpanel"
      aria-label="Packets"
      hidden={!active}
      className="absolute inset-0 flex flex-col gap-3 overflow-hidden p-4"
    >
      <Toolbar>
        <Input
          id="pk-filter"
          mono
          invalid={invalid}
          title={invalidMsg}
          className="min-w-[280px] flex-1"
          spellCheck={false}
          autoComplete="off"
          placeholder="Display filter, for example: tls.sni contains google  or  host 192.168.1.10 and not port 443"
          aria-label="Display filter"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            validate(e.target.value);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") void applyFilter(text.trim());
            if (e.key === "Escape") {
              setText(st.current.filter);
              validate(st.current.filter);
            }
          }}
        />
        <Button onClick={() => void applyFilter(text.trim())}>Apply</Button>
        <Button
          variant="ghost"
          onClick={() => {
            setText("");
            setInvalid(false);
            void applyFilter("");
          }}
        >
          Clear
        </Button>
        <Check
          label="Follow new packets"
          checked={follow}
          onChange={(e) => {
            setFollow(e.target.checked);
            if (e.target.checked) scrollToEnd();
          }}
        />
        <Info>{info}</Info>
        <Button onClick={exportPcap}>Save as pcap</Button>
      </Toolbar>

      <div
        ref={split}
        className="grid min-h-0 flex-1 grid-rows-[minmax(120px,1fr)_6px_minmax(140px,var(--detail-h,38%))]"
        style={detailH != null ? ({ "--detail-h": detailH + "px" } as CSSProperties) : undefined}
      >
        <Panel as="div" className="flex min-h-0 flex-col overflow-hidden">
          <div className={cx("grid h-[30px] flex-none items-center border-b border-line pr-2.5 text-md font-semibold text-ink-2", PK_COLS)}>
            {[
              ["No.", true],
              ["Time", true],
              ["Source"],
              ["Destination"],
              ["Protocol"],
              ["Length", true],
              ["Info"],
            ].map(([label, right]) => (
              <div key={label as string} className={cx("overflow-hidden px-2 text-ellipsis whitespace-nowrap", right && "text-right")}>
                {label}
              </div>
            ))}
          </div>
          <div
            ref={body}
            tabIndex={0}
            aria-label="Packet list"
            onScroll={onScroll}
            onKeyDown={onKeyDown}
            className="relative flex-1 overflow-x-hidden overflow-y-auto outline-none focus-visible:shadow-[inset_0_0_0_2px_var(--color-accent)]"
          >
            <div className="relative" style={{ height: rows.length * ROW }}>
              {visible.map(({ r, i }) => (
                <Row key={r[0]} r={r} top={i * ROW} selected={r[0] === selected} onClick={() => void select(r[0], true)} />
              ))}
            </div>
          </div>
        </Panel>
        <div
          role="separator"
          aria-orientation="horizontal"
          aria-label="Resize detail pane"
          tabIndex={0}
          className="flex cursor-row-resize items-center justify-center before:h-0.5 before:w-10 before:rounded-[1px] before:bg-line hover:before:bg-axis"
          {...splitter}
        />
        <DetailPane key={detail?.n ?? 0} selected={detail} message={detailMsg} onFilter={showFilter} />
      </div>
    </section>
  );
}

const ROW_TINT: Record<string, string> = {
  bad: "bg-[rgb(220_60_61/0.10)] hover:bg-hover",
  cred: "bg-[rgb(241_138_89/0.10)] hover:bg-hover",
};

function Row({ r, top, selected, onClick }: { r: PacketRow; top: number; selected: boolean; onClick: () => void }) {
  const [seq, t, src, dst, proto, len, info, cls] = r;
  const quiet = cls === "syn" || cls === "rst";
  const flag = cls === "bad" || cls === "cred";
  return (
    <div
      aria-selected={selected || undefined}
      onClick={onClick}
      style={{ top }}
      className={cx(
        "absolute right-0 left-0 grid h-row cursor-default items-center border-l-2 text-md",
        PK_COLS,
        ROW_TINT[cls] ?? (selected ? "bg-accent-wash" : "hover:bg-hover"),
        selected ? "border-l-accent" : "border-l-transparent",
        quiet && "text-ink-2",
      )}
    >
      <div className="overflow-hidden px-2 text-right text-ellipsis whitespace-nowrap tabular-nums">{seq}</div>
      <div className="overflow-hidden px-2 text-right text-ellipsis whitespace-nowrap tabular-nums">{t.toFixed(6)}</div>
      <div className="overflow-hidden px-2 font-mono text-md text-ellipsis whitespace-nowrap" title={src}>
        {src}
      </div>
      <div className="overflow-hidden px-2 font-mono text-md text-ellipsis whitespace-nowrap" title={dst}>
        {dst}
      </div>
      <div className="overflow-hidden px-2 text-ellipsis whitespace-nowrap">{proto}</div>
      <div className="overflow-hidden px-2 text-right text-ellipsis whitespace-nowrap tabular-nums">{len}</div>
      <div className="overflow-hidden px-2 text-ellipsis whitespace-nowrap" title={info}>
        {flag && (
          <span
            className={cx("mr-[5px] inline-flex align-[-1px]", cls === "bad" ? "text-critical" : "text-high")}
            title={cls === "bad" ? "Malformed packet" : "Contains credentials"}
          >
            <SevIcon sev={cls === "bad" ? "critical" : "high"} className="size-[11px]" />
          </span>
        )}
        {info}
      </div>
    </div>
  );
}
