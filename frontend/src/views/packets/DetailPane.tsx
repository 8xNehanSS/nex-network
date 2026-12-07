// The selected packet: decoded layers beside its bytes. Pointing at a
// layer highlights its bytes; clicking one keeps it highlighted.

import { memo, useEffect, useMemo, useRef, useState } from "react";
import type { Layer } from "../../api/bridge";
import { Button, Panel, PanelHead, cx } from "../../components/ui";
import { fmtInt } from "../../lib/format";
import type { Selected } from "./PacketsView";

type Range = [number, number] | null;

const SCROLL = "min-h-0 flex-1 overflow-auto px-2 pt-1.5 pb-2.5";

function hexBytes(h: string) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

function field(layers: Layer[], name: string) {
  for (const l of layers) for (const f of l.fields ?? []) if (f.name === name) return f.value;
  return "";
}

/** A display filter for the packet's conversation, from its row and layers. */
function conversation(sel: Selected) {
  const [, , src, dst, proto] = sel.row!;
  let sp = "",
    dp = "",
    tr = "";
  for (const l of sel.detail.layers ?? []) {
    if (l.name === "Transmission Control Protocol") tr = "tcp";
    if (l.name === "User Datagram Protocol") tr = "udp";
    for (const f of l.fields ?? []) {
      if (f.name === "Source port" && !sp) sp = f.value;
      if (f.name === "Destination port" && !dp) dp = f.value;
    }
  }
  const parts = [tr || proto.toLowerCase(), `host ${src}`, `host ${dst}`];
  if (sp) parts.push(`port ${sp}`);
  if (dp && dp !== sp) parts.push(`port ${dp}`);
  return parts.join(" and ");
}

export function DetailPane({ selected, message, onFilter }: { selected: Selected | null; message: string; onFilter: (expr: string) => void }) {
  const d = selected?.detail;
  const layers = d?.layers ?? [];
  const bytes = useMemo(() => hexBytes(d?.hex ?? ""), [d]);
  const [sticky, setSticky] = useState<{ i: number; range: Range }>({ i: -1, range: null });
  const [hl, setHl] = useState<Range>(null);
  const canFollow = !!(selected?.row && field(layers, "Source port"));

  return (
    <div className="grid min-h-0 grid-cols-[minmax(280px,1fr)_minmax(360px,1.15fr)] gap-3 max-md:grid-cols-1">
      <Panel className="flex min-h-0 flex-col">
        <PanelHead
          title="Packet details"
          sub={d ? `packet ${fmtInt(d.seq)}${d.host ? `, ${d.host}` : ""}` : ""}
          tools={
            canFollow && (
              <Button variant="ghost" small onClick={() => onFilter(conversation(selected!))}>
                Show this conversation
              </Button>
            )
          }
        />
        <div className={SCROLL}>
          {!d && <div className="p-3.5 text-ink-2">{message || "Select a packet to see its decoded layers."}</div>}
          {layers.map((l, i) => {
            const range: Range = [l.start, l.end];
            return (
              <details key={i} open={i > 0 && i >= layers.length - 2} className="group rounded-[4px]">
                <summary
                  onPointerEnter={() => setHl(range)}
                  onPointerLeave={() => setHl(sticky.range)}
                  onFocus={() => setHl(range)}
                  onClick={() => {
                    setSticky({ i, range });
                    setHl(range);
                  }}
                  className={cx(
                    "flex cursor-pointer list-none items-baseline gap-2 rounded-[4px] px-1.5 py-[3px] hover:bg-hover",
                    "before:mr-0.5 before:h-0 before:w-0 before:origin-[2px_4px] before:self-center before:border-4 before:border-l-[5px] before:border-transparent before:border-l-ink-2 before:transition-transform before:duration-[120ms] before:ease-[ease] group-open:before:rotate-90",
                    sticky.i === i && "bg-hover",
                  )}
                >
                  <b className="font-semibold">{l.name}</b>
                  <span className="overflow-hidden text-ellipsis whitespace-nowrap text-ink-2" title={l.summary}>
                    {l.summary || ""}
                  </span>
                </summary>
                {l.fields && l.fields.length > 0 && (
                  <dl className="mt-0 mr-0 mb-1.5 ml-[22px] grid grid-cols-[max-content_1fr] gap-x-3.5 gap-y-px text-md select-text">
                    {l.fields.map((f, j) => [
                      <dt key={j + "k"} className="text-ink-2">
                        {f.name}
                      </dt>,
                      <dd key={j + "v"} className="m-0 font-mono text-md wrap-anywhere">
                        {f.value}
                      </dd>,
                    ])}
                  </dl>
                )}
              </details>
            );
          })}
        </div>
      </Panel>
      <Panel className="flex min-h-0 flex-col">
        <PanelHead title="Bytes" sub={d ? `${fmtInt(bytes.length)} bytes captured` : ""} />
        <HexView bytes={bytes} hl={hl} />
      </Panel>
    </div>
  );
}

function HexView({ bytes, hl }: { bytes: Uint8Array; hl: Range }) {
  const box = useRef<HTMLDivElement>(null);

  // Bring the highlighted bytes into view.
  useEffect(() => {
    const el = box.current;
    if (!el || !hl || hl[1] <= hl[0]) return;
    const first = el.querySelector(`[data-i="${hl[0]}"]`);
    if (!first) return;
    const r = first.getBoundingClientRect(),
      br = el.getBoundingClientRect();
    if (r.top < br.top || r.bottom > br.bottom) first.scrollIntoView({ block: "nearest" });
  }, [hl]);

  const on = hl && hl[1] > hl[0] ? hl : null;
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const lo = on && on[0] < off + 16 && on[1] > off ? Math.max(on[0], off) : -1;
    const hi = lo >= 0 ? Math.min(on![1], off + 16) : -1;
    lines.push(<HexLine key={off} bytes={bytes} off={off} lo={lo} hi={hi} />);
  }
  return (
    <div ref={box} className={cx(SCROLL, "font-mono text-md/[19px] whitespace-pre select-text")}>
      {lines}
    </div>
  );
}

const HL = "rounded-[2px] bg-[rgb(51_140_237/0.28)] text-white";

/** One row of 16 bytes; lo..hi (exclusive) are highlighted, -1 for none. */
const HexLine = memo(function HexLine({ bytes, off, lo, hi }: { bytes: Uint8Array; off: number; lo: number; hi: number }) {
  const hex = [],
    asc = [];
  for (let i = 0; i < 16; i++) {
    if (i === 8) hex.push(" ");
    const at = off + i;
    if (at < bytes.length) {
      const v = bytes[at]!;
      const cls = at >= lo && at < hi ? HL : undefined;
      hex.push(
        <span key={at} data-i={at} className={cls}>
          {v.toString(16).padStart(2, "0")}
        </span>,
        " ",
      );
      asc.push(
        <span key={at} data-i={at} className={cls}>
          {v >= 32 && v < 127 ? String.fromCharCode(v) : "."}
        </span>,
      );
    } else {
      hex.push("   ");
    }
  }
  return (
    <div>
      <span className="text-ink-3">{off.toString(16).padStart(4, "0")}</span>
      {"  "}
      {hex} <span className="text-ink-2">{asc}</span>
    </div>
  );
});
