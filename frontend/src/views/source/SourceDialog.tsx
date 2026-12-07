// The capture source picker.

import { useEffect, useRef, useState } from "react";
import { api, isWeb, type Device } from "../../api/bridge";
import { errorToast } from "../../components/overlays";
import { Button, Check, Input, Toolbar, WarnIcon, cx } from "../../components/ui";
import { app, bestLiveDevice, openFile, restartElevated, startDevice, useApp } from "../../state/app";

const GROUPS = [
  { kind: "npcap", title: "Network interfaces through Npcap" },
  { kind: "raw", title: "Network interfaces through Windows raw sockets" },
  { kind: "sim", title: "Demo" },
];

const OPTS = "mt-3 grid gap-2.5 border-t border-line pt-3";

export function SourceDialog() {
  const request = useApp((s) => s.sourceRequest);
  const env = useApp((s) => s.env);
  const dialog = useRef<HTMLDialogElement>(null);
  const pathInput = useRef<HTMLInputElement>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [chosen, setChosen] = useState("");
  const [pathRow, setPathRow] = useState(false);
  const [path, setPath] = useState("");
  const [promisc, setPromisc] = useState(true);
  const [bpf, setBpf] = useState("");
  const [attacks, setAttacks] = useState(true);
  const [realtime, setRealtime] = useState(false);

  // Opened from the source button, a hint, or a start that needs a choice.
  useEffect(() => {
    if (!request) return;
    let cancelled = false;
    api
      .ListDevices()
      .then((list) => {
        if (cancelled) return;
        const ds = list ?? [];
        app.set({ devices: ds });
        setDevices(ds);
        setChosen((c) => (ds.some((d) => d.id === c && d.available) ? c : (bestLiveDevice()?.id ?? "sim")));
        setPathRow(false);
        if (!dialog.current?.open) dialog.current?.showModal();
      })
      .catch(errorToast);
    return () => {
      cancelled = true;
    };
  }, [request]);

  useEffect(() => {
    if (pathRow) pathInput.current?.focus();
  }, [pathRow]);

  const close = () => dialog.current?.close();
  const choose = (id: string) => {
    setChosen(id);
    setPathRow(false);
  };

  const dev = devices.find((d) => d.id === chosen);
  const anyLive = devices.some((d) => d.kind !== "sim" && d.available);
  const info = anyLive || env.npcap ? "" : env.elevated ? "No active interface found." : "To capture live traffic, restart as administrator or install Npcap.";
  // Raw-socket interfaces need elevation; offer it here too, since the
  // banner that also offers it can be dismissed.
  const offerElevate = !isWeb && !env.elevated && !env.npcap && devices.some((d) => d.kind === "raw");

  const start = async () => {
    if (!dev) return;
    if (await startDevice(dev.id, { promiscuous: promisc, bpf, simAttacks: attacks })) close();
  };

  const openDialog = async () => {
    if (isWeb || !env.dialogs) {
      setPathRow(true);
      pathInput.current?.focus();
      return;
    }
    if (await openFile(realtime)) close();
  };

  const openPath = async () => {
    const p = path.trim().replace(/^"(.*)"$/, "$1");
    if (!p) return;
    if (await openFile(realtime, p)) close();
  };

  return (
    <dialog
      ref={dialog}
      aria-labelledby="src-title"
      className="m-auto max-h-[calc(100vh-80px)] w-[min(640px,calc(100vw-48px))] rounded-[8px] border border-axis bg-panel p-0 text-ink backdrop:bg-[rgb(5_9_14/0.6)]"
    >
      <form method="dialog" className="flex max-h-[calc(100vh-80px)] flex-col">
        <header className="flex items-center px-[18px] pt-4 pb-2">
          <h2 id="src-title" className="m-0 font-display text-[18px]/[1.3] font-medium">
            Choose a capture source
          </h2>
          <Button type="submit" variant="ghost" small value="cancel" formNoValidate className="ml-auto">
            Close
          </Button>
        </header>
        <div className="overflow-auto px-[18px] pt-1 pb-3">
          <div>
            {GROUPS.map((g) => {
              const ds = devices.filter((d) => d.kind === g.kind);
              if (!ds.length) return null;
              return (
                <div key={g.kind}>
                  <h3 className="mt-3.5 mb-1.5 font-ui text-body/[1.3] font-medium text-ink-2">{g.title}</h3>
                  {ds.map((d) => (
                    <DeviceRow key={d.id} d={d} chosen={d.id === chosen} onChoose={() => choose(d.id)} />
                  ))}
                </div>
              );
            })}
          </div>
          {dev?.kind === "npcap" && (
            <div className={OPTS}>
              <Check
                label="Promiscuous mode (also see traffic between other devices)"
                checked={promisc}
                onChange={(e) => setPromisc(e.target.checked)}
              />
              <label className="grid gap-1 text-note text-ink-2">
                Capture filter (BPF), optional
                <Input
                  mono
                  placeholder="for example: not port 3389"
                  spellCheck={false}
                  autoComplete="off"
                  value={bpf}
                  onChange={(e) => setBpf(e.target.value)}
                />
              </label>
            </div>
          )}
          {dev?.kind === "sim" && (
            <div className={OPTS}>
              <Check
                label="Inject attacks (scans, tunnelling, brute force, spoofing and more)"
                checked={attacks}
                onChange={(e) => setAttacks(e.target.checked)}
              />
            </div>
          )}
          <div className={OPTS}>
            <Toolbar>
              <Button onClick={openDialog}>Open capture file…</Button>
              <Check label="Replay at original speed" checked={realtime} onChange={(e) => setRealtime(e.target.checked)} />
            </Toolbar>
            {pathRow && (
              <Toolbar>
                <Input
                  ref={pathInput}
                  mono
                  className="flex-1"
                  placeholder="C:\path\to\capture.pcapng"
                  spellCheck={false}
                  aria-label="Capture file path"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void openPath();
                    }
                  }}
                />
                <Button onClick={openPath}>Open</Button>
              </Toolbar>
            )}
          </div>
        </div>
        <footer className="flex items-center gap-2 border-t border-line px-[18px] py-3">
          <span className="flex-1 text-note text-ink-2">{info}</span>
          {offerElevate && <Button onClick={restartElevated}>Restart as administrator</Button>}
          <Button type="submit" value="cancel" formNoValidate>
            Cancel
          </Button>
          <Button variant="primary" disabled={!dev || !dev.available} onClick={start}>
            Start capture
          </Button>
        </footer>
      </form>
    </dialog>
  );
}

function DeviceRow({ d, chosen, onChoose }: { d: Device; chosen: boolean; onChoose: () => void }) {
  const id = `dev-${d.id}`;
  // Raw-socket descriptions already name their address; Npcap ones name the adapter.
  const addrs = d.kind === "npcap" ? (d.addrs ?? []).join(", ") : "";
  const dim = !d.available && "opacity-60";
  return (
    <label
      htmlFor={id}
      className={cx(
        "mb-1.5 grid grid-cols-[auto_1fr] items-start gap-x-3 gap-y-0.5 rounded-ui border px-3 py-2.5",
        chosen ? "border-accent bg-accent-wash" : "border-line hover:border-axis",
        d.available ? "cursor-pointer" : "cursor-default",
      )}
    >
      <input
        type="radio"
        name="dev"
        id={id}
        value={d.id}
        disabled={!d.available}
        checked={chosen}
        onChange={onChoose}
        className="mx-0 mt-[3px] mb-0 accent-accent"
      />
      <span className={dim || undefined}>
        {d.name}
        {d.primary && (
          <span
            title="This computer reaches the internet through this interface"
            className="ml-2 rounded-[3px] border border-axis px-1.5 text-sm whitespace-nowrap text-ink-2"
          >
            Internet connection
          </span>
        )}
      </span>
      {(d.description || addrs) && <span className={cx("col-start-2 text-md text-ink-2", dim)}>{[d.description, addrs].filter(Boolean).join(", ")}</span>}
      {d.note && (
        <span className="col-start-2 flex items-center gap-1.5 text-md text-ink">
          {!d.available && <WarnIcon className="size-3 text-medium" />}
          {d.note}
        </span>
      )}
    </label>
  );
}
