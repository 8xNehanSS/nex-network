// Rules: enable or disable detections, tune thresholds and edit the blocklist.

import { useEffect, useState } from "react";
import { api, type NotificationState, type RuleMeta, type RulesState, type ThresholdDef } from "../../api/bridge";
import { errorToast, toast } from "../../components/overlays";
import { Sev } from "../../components/sev";
import { Button, Panel, PanelBody, PanelHead, Switch, TextArea, cx } from "../../components/ui";
import { fmtInt } from "../../lib/format";
import { useApp } from "../../state/app";

interface Draft {
  values: Record<string, number>;
  disabled: Record<string, boolean>;
  blocklist: string;
}

const CLEAN = "Changes apply to new traffic as soon as you save.";

function draftOf(s: RulesState): Draft {
  return { values: { ...s.config.values }, disabled: { ...(s.config.disabled ?? {}) }, blocklist: s.blocklist };
}

const textsOf = (values: Record<string, number>) => Object.fromEntries(Object.entries(values).map(([k, v]) => [k, String(v)]));

function changed(s: RulesState, d: Draft) {
  const c = s.config;
  if (d.blocklist !== s.blocklist) return true;
  for (const k of Object.keys(d.values)) if (+d.values[k]! !== +(c.values?.[k] ?? NaN)) return true;
  for (const r of s.rules ?? []) if (!!d.disabled[r.id] !== !!c.disabled?.[r.id]) return true;
  return false;
}

const inRange = (t: ThresholdDef, text: string) => {
  const v = parseFloat(text);
  return v >= t.min && v <= t.max;
};

export function RulesView({ active }: { active: boolean }) {
  const nav = useApp((s) => s.nav);
  const [state, setState] = useState<RulesState | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  // What each threshold box shows, which may not be a number yet.
  const [texts, setTexts] = useState<Record<string, string>>({});
  const [status, setStatus] = useState<string | null>(null);
  const [invalidLines, setInvalidLines] = useState<string[]>([]);
  const [notify, setNotify] = useState<NotificationState | null>(null);

  const reset = (s: RulesState) => {
    const d = draftOf(s);
    setDraft(d);
    setTexts(textsOf(d.values));
    setInvalidLines([]);
    setStatus(null);
  };

  // Loaded each time the view is shown, as the saved settings may have changed.
  useEffect(() => {
    if (!active) return;
    Promise.all([api.GetRules(), api.GetNotifications()])
      .then(([rs, n]) => {
        setState(rs);
        setNotify(n);
        reset(rs);
      })
      .catch(errorToast);
  }, [active, nav]);

  const dirty = !!(state && draft && changed(state, draft));
  const edit = (patch: Partial<Draft>) => {
    setDraft((d) => d && { ...d, ...patch });
    setStatus(null);
  };

  const setNotifications = async (on: boolean) => {
    setNotify((n) => n && { ...n, enabled: on });
    try {
      const st = await api.SetNotifications(on);
      setNotify(st);
      toast(st.enabled ? "Notifications on for high and critical alerts" : "Notifications off");
    } catch (e) {
      setNotify((n) => n && { ...n, enabled: !on });
      errorToast(e);
    }
  };

  const save = async () => {
    if (!state || !draft) return;
    if ((state.thresholds ?? []).some((t) => t.key in texts && !inRange(t, texts[t.key]!))) {
      setStatus("Fix the highlighted values before saving.");
      return;
    }
    try {
      const res = await api.SaveRules({ values: draft.values, disabled: draft.disabled }, draft.blocklist);
      const rs = await api.GetRules();
      setState(rs);
      reset(rs);
      setInvalidLines(res.invalid ?? []);
      setStatus("Saved. New traffic is checked with these settings.");
      toast("Rules saved");
    } catch (e) {
      errorToast(e);
    }
  };

  const groups = new Map<string, RuleMeta[]>();
  for (const r of state?.rules ?? []) {
    if (!groups.has(r.category)) groups.set(r.category, []);
    groups.get(r.category)!.push(r);
  }

  return (
    <section id="view-rules" role="tabpanel" aria-label="Rules" hidden={!active} className="absolute inset-0 overflow-auto p-4">
      <div className="grid grid-cols-[minmax(560px,1.6fr)_minmax(320px,1fr)] items-start gap-3 max-xl:grid-cols-1">
        <Panel>
          <PanelHead title="Detection rules" sub="Turn rules on or off and tune when they fire" />
          <PanelBody>
            {state &&
              draft &&
              [...groups].map(([cat, list], gi) => (
                <div key={cat}>
                  <h3 className={cx("mb-1.5 font-display text-lead/[1.3] font-medium text-ink-2", gi === 0 ? "mt-1" : "mt-[18px]")}>{cat}</h3>
                  {list.map((r) => (
                    <Rule
                      key={r.id}
                      r={r}
                      on={!draft.disabled[r.id]}
                      thresholds={(state.thresholds ?? []).filter((t) => t.rule === r.id)}
                      saved={state.config.values ?? {}}
                      texts={texts}
                      onToggle={(on) => {
                        const disabled = { ...draft.disabled };
                        if (on) delete disabled[r.id];
                        else disabled[r.id] = true;
                        edit({ disabled });
                      }}
                      onValue={(t, text) => {
                        setTexts((x) => ({ ...x, [t.key]: text }));
                        const v = parseFloat(text);
                        if (!isNaN(v)) edit({ values: { ...draft.values, [t.key]: v } });
                        else setStatus(null);
                      }}
                    />
                  ))}
                </div>
              ))}
          </PanelBody>
        </Panel>

        <div className="grid min-w-0 content-start gap-3">
          <Panel>
            <PanelHead title="Notifications" />
            <PanelBody>
              <label className="flex cursor-pointer items-center gap-2.5 font-semibold">
                <Switch
                  checked={notify?.enabled ?? false}
                  disabled={notify ? !notify.available : false}
                  onChange={(e) => void setNotifications(e.target.checked)}
                />
                Notify me about high and critical alerts
              </label>
              <p className="mt-2 mr-0 mb-0 ml-10 text-note text-ink-2">
                {notify && !notify.available
                  ? "Available in the desktop app."
                  : "Shows a Windows notification when a high or critical alert is raised, at most one every 10 seconds. Click it to open the alert."}
              </p>
            </PanelBody>
          </Panel>
          <Panel>
            <PanelHead title="Blocklist" sub={state ? (state.entries ? `${fmtInt(state.entries)} entries active` : "empty") : ""} />
            <PanelBody>
              <p className="mt-0 mb-2.5 text-note text-ink-2">
                Raise a high-severity alert for any traffic to these hosts. One entry per line: an IP address, a network such as
                203.0.113.0/24, or a domain (which also matches its subdomains). Lines starting with # are comments.
              </p>
              <TextArea
                className="min-h-[280px] w-full font-mono text-note"
                spellCheck={false}
                aria-label="Blocklist entries"
                value={draft?.blocklist ?? ""}
                onChange={(e) => edit({ blocklist: e.target.value })}
              />
              {invalidLines.length > 0 && (
                <div className="mt-2 mb-0 text-note text-ink">
                  <div>
                    {`${invalidLines.length} blocklist ${invalidLines.length === 1 ? "line was" : "lines were"} ignored because ${invalidLines.length === 1 ? "it is not" : "they are not"} an IP address, network or domain:`}
                  </div>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {invalidLines.slice(0, 20).map((b, i) => (
                      <code key={i} className="rounded-[3px] bg-raised px-1 font-mono">
                        {b}
                      </code>
                    ))}
                  </div>
                </div>
              )}
            </PanelBody>
          </Panel>
        </div>
      </div>

      <div className="sticky -bottom-4 mt-3 flex items-center gap-2.5 rounded-t-ui border border-line bg-panel px-3.5 py-2.5 shadow-[0_-12px_0_-11px_var(--color-line),0_12px_0_4px_var(--color-page)]">
        <span className="flex-1 text-ink-2">{status ?? (dirty ? "You have unsaved changes." : CLEAN)}</span>
        <Button
          variant="ghost"
          onClick={() => {
            if (!state || !draft) return;
            const values = { ...(state.defaults.values ?? {}) };
            edit({ values, disabled: {} });
            setTexts(textsOf(values));
          }}
        >
          Restore defaults
        </Button>
        <Button disabled={!dirty} onClick={() => state && reset(state)}>
          Discard changes
        </Button>
        <Button variant="primary" disabled={!dirty} onClick={save}>
          Save changes
        </Button>
      </div>
    </section>
  );
}

interface RuleProps {
  r: RuleMeta;
  on: boolean;
  thresholds: ThresholdDef[];
  saved: Record<string, number>;
  texts: Record<string, string>;
  onToggle: (on: boolean) => void;
  onValue: (t: ThresholdDef, text: string) => void;
}

function Rule({ r, on, thresholds, saved, texts, onToggle, onValue }: RuleProps) {
  const off = !on && "opacity-55";
  return (
    <div className="grid grid-cols-[auto_1fr_auto] gap-x-3.5 gap-y-1 border-t border-grid py-3">
      <Switch aria-label={`Enable ${r.name}`} checked={on} onChange={(e) => onToggle(e.target.checked)} />
      <div>
        <span className={cx("font-semibold", off)}>{r.name}</span>{" "}
        <span className="ml-2.5">
          <Sev sev={r.severity} />
        </span>
      </div>
      <div className="text-md text-ink-2">{r.mitre && r.mitre !== "—" ? r.mitre : ""}</div>
      <div className={cx("col-start-2 col-end-4 max-w-[80ch] text-note text-ink-2", off)}>
        {r.description}
        {r.needsL2 ? " Needs Ethernet headers, so it works with Npcap and capture files but not raw-socket capture." : ""}
      </div>
      {thresholds.length > 0 && (
        <div className="col-start-2 col-end-4 mt-1.5 flex flex-wrap gap-x-5 gap-y-2">
          {thresholds.map((t) => {
            const text = texts[t.key] ?? "";
            const changed = +text !== +(saved[t.key] ?? NaN);
            const bad = !inRange(t, text);
            return (
              <div key={t.key} className="flex items-center gap-2 text-note">
                <label htmlFor={`thr-${t.key}`}>{t.label}</label>
                <input
                  id={`thr-${t.key}`}
                  type="number"
                  min={t.min}
                  max={t.max}
                  step={t.step}
                  value={text}
                  onChange={(e) => onValue(t, e.target.value)}
                  className={cx(
                    "h-[26px] w-[92px] min-w-0 rounded-ui border bg-raised px-2.5 text-right text-ink tabular-nums select-text focus:outline-none",
                    changed ? "border-accent" : bad ? "border-critical" : "border-line focus:border-accent",
                    bad ? "shadow-[0_0_0_1px_var(--color-critical)]" : "focus:shadow-[0_0_0_1px_var(--color-accent)]",
                  )}
                />
                <span className="text-md text-ink-2">{t.unit}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
