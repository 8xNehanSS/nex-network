// The first-run state: three ways to start.

import type { ReactNode } from "react";
import { openFile, startDevice, startLive, useApp } from "../../state/app";

function Start({ icon, title, children, onClick }: { icon: ReactNode; title: string; children: ReactNode; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="grid min-h-[132px] content-start gap-1.5 rounded-ui border border-line bg-panel p-4 text-left hover:border-axis hover:bg-raised disabled:cursor-default disabled:opacity-50"
    >
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true" className="mb-1 size-[22px] text-accent">
        {icon}
      </svg>
      <b className="font-display text-title/[1.3] font-medium">{title}</b>
      <span className="text-note text-ink-2">{children}</span>
    </button>
  );
}

export function Welcome() {
  const env = useApp((s) => s.env);
  const devices = useApp((s) => s.devices);
  const live = devices.some((d) => d.kind !== "sim" && d.available);
  return (
    <div className="mx-auto mt-[6vh] max-w-[760px]">
      <h1 className="mt-0 mb-2.5 font-display text-[36px]/[1.15] font-normal">See what your network is doing</h1>
      <p className="mt-0 mb-6 max-w-[60ch] text-lead text-ink-2">
        NexNetwork decodes every packet, follows each connection, and flags scans, tunnels, brute-force attempts and other suspicious
        behaviour as it happens. Pick a source to begin.
      </p>
      <div className="grid grid-cols-3 gap-3 max-md:grid-cols-1">
        <Start icon={<path d="M2 12h4l2-6 4 12 3-8 2 2h5" />} title="Capture live traffic" onClick={() => void startLive()}>
          {live
            ? "Watch this computer's network interfaces as traffic happens."
            : env.npcap || env.elevated
              ? "No active network interface was found."
              : "Needs Administrator rights or Npcap. Choose this to see your options."}
        </Start>
        <Start
          icon={
            <>
              <path d="M6 2h8l5 5v15H6z" />
              <path d="M14 2v5h5M9 13h7M9 17h7" />
            </>
          }
          title="Open a capture file"
          onClick={() => void openFile()}
        >
          Analyse a .pcap or .pcapng recording from Wireshark, tcpdump or another tool.
        </Start>
        <Start
          icon={
            <>
              <circle cx="12" cy="5" r="2.5" />
              <circle cx="5" cy="18" r="2.5" />
              <circle cx="19" cy="18" r="2.5" />
              <path d="M10.8 7.2L6.3 15.8M13.2 7.2l4.5 8.6M7.5 18h9" />
            </>
          }
          title="Run the demo network"
          onClick={() => void startDevice("sim", { simAttacks: true })}
        >
          A simulated home network with everyday traffic and a rotating set of attacks to detect.
        </Start>
      </div>
    </div>
  );
}
