// App shell: top bar, banner, views and status bar; start-up, polling and
// keyboard shortcuts.

import { useEffect, useState } from "react";
import { api, isWeb, onOpenAlert } from "../api/bridge";
import { Toast, Tooltip, errorToast } from "../components/overlays";
import { Button, WarnIcon } from "../components/ui";
import { usePoll } from "../lib/hooks";
import { VIEWS, app, goto, refresh, restartElevated, startLive, useApp } from "../state/app";
import { AlertsView } from "../views/alerts/AlertsView";
import { ConnectionsView } from "../views/connections/ConnectionsView";
import { Overview } from "../views/overview/Overview";
import { PacketsView } from "../views/packets/PacketsView";
import { RulesView } from "../views/rules/RulesView";
import { SourceDialog } from "../views/source/SourceDialog";
import { StatusBar } from "./StatusBar";
import { TopBar } from "./TopBar";

const BANNER_KEY = "nex.banner";
let started = false;

/** Loads the environment, then resumes a capture asked for on the command line. */
async function start(showBanner: () => void) {
  if (started) return;
  started = true;
  try {
    const [env, devices] = await Promise.all([api.GetEnvironment(), api.ListDevices()]);
    app.set({ env, devices: devices ?? [] });
  } catch (e) {
    errorToast(e);
  }
  const env = app.get().env;
  if (!env.elevated && !env.npcap && localStorage.getItem(BANNER_KEY) !== "dismissed") showBanner();

  // Restarted as administrator to capture live: carry on where the user was.
  try {
    if ((await api.TakeAutoStart()) === "live") void startLive();
  } catch {
    // older backend: nothing to resume
  }
  app.set({ ready: true });
}

export function App() {
  const view = useApp((s) => s.view);
  const ready = useApp((s) => s.ready);
  const [banner, setBanner] = useState(false);

  useEffect(() => {
    void start(() => setBanner(true));
  }, []);

  // Clicking a desktop notification opens its alert.
  useEffect(() => onOpenAlert((id) => goto("alerts", { alert: id })), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key >= "1" && e.key <= "5") {
        e.preventDefault();
        goto(VIEWS[+e.key - 1]!);
      }
      if (e.ctrlKey && e.key.toLowerCase() === "f") {
        const id = ({ packets: "pk-filter", connections: "cn-search" } as Record<string, string>)[app.get().view];
        const input = id && (document.getElementById(id) as HTMLInputElement | null);
        if (input) {
          e.preventDefault();
          input.focus();
          input.select();
        }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  usePoll(refresh, 1000, ready);

  const dismiss = () => {
    setBanner(false);
    localStorage.setItem(BANNER_KEY, "dismissed");
  };

  return (
    <>
      <div
        id="app"
        className="grid h-screen grid-rows-[auto_auto_minmax(0,1fr)_auto] [grid-template-areas:'top'_'banner'_'views'_'status']"
      >
        <TopBar />
        {banner && (
          <div className="flex items-center gap-3 border-b border-line [background:linear-gradient(0deg,rgb(251_179_21/0.07),rgb(251_179_21/0.07)),var(--color-page)] px-4 py-2 text-ink [grid-area:banner]">
            <WarnIcon cut="#0e151f" className="size-4 flex-none text-medium" />
            <div className="flex-1">
              Live capture needs Administrator rights or Npcap.{" "}
              <span className="text-ink-2">You can still open capture files or run the demo network.</span>
            </div>
            {!isWeb && (
              <Button small onClick={restartElevated}>
                Restart as administrator
              </Button>
            )}
            <Button small variant="ghost" aria-label="Dismiss" onClick={dismiss}>
              Dismiss
            </Button>
          </div>
        )}
        <main className="relative min-h-0 overflow-hidden [grid-area:views]">
          <Overview active={view === "overview"} />
          <PacketsView active={view === "packets"} />
          <ConnectionsView active={view === "connections"} />
          <AlertsView active={view === "alerts"} />
          <RulesView active={view === "rules"} />
        </main>
        <StatusBar />
      </div>
      <SourceDialog />
      <Tooltip />
      <Toast />
    </>
  );
}
