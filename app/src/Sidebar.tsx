import type { ReactNode } from "react";
import { api } from "./api/client";
import type { Recording, Status } from "./api/types";
import type { SummaryV2 as Summary } from "./api/sessions";
import { fmtPct, useAppUsage, usageLines } from "./api/usage";
import { useLiveEvery, useLoad, useLockRev, useLockToggle, useNav, useSessionLive, useTick } from "./hooks";
import { Icon } from "./icons";
import { liveEvery, useRange } from "./range";
import { fmtBytes, fmtDuration, fmtNum } from "./util";
import { appVersion } from "./version";

export type NavItem = { key: string; label: string; icon: () => ReactNode };

const TOP = ["home"];
const RECORD = ["activity", "processes", "destinations", "files", "rules"];
const UNDERSTAND = ["sessions", "ask"];
const BOTTOM = ["docs", "setup", "settings"];

/**
 * The capture state for the status line. The host's link is the first
 * condition; then the summary's recording state (/v1/summary).
 */
export function recordingState(conn: string, r?: Recording): { on: boolean; text: string; reason?: string } {
  if (conn === "connecting") return { on: false, text: "Connecting…" };
  if (conn !== "up") return { on: false, text: "Not recording", reason: "The Greywatch host is not reachable." };
  // Not known yet (summary loading or failing): no green light.
  if (!r) return { on: false, text: "Connected" };
  const reason = r.reason || undefined;
  if (r.starting) return { on: false, text: "Starting…", reason };
  if (!r.recording) return { on: false, text: "Not recording", reason };
  return { on: true, text: "Recording", reason };
}

/**
 * The app's CPU and memory. Its own component: the
 * once-a-second reads render this line only, not the whole sidebar. The
 * sidebar mounts it only when expanded, so a collapsed sidebar reads nothing.
 * "*": the host's processes are missing from the sum (the tooltip says why).
 */
function UsageLine() {
  const usage = useAppUsage();
  if (!usage) return null;
  const partial = usage.host_error ? "*" : "";
  return (
    <div className="side-foot side-usage" title={usageLines(usage, fmtBytes)}>
      CPU {fmtPct(usage.cpu)}
      {partial} · {fmtBytes(usage.mem)}
      {partial}
    </div>
  );
}

/** Sidebar: status, Dashboard, Monitoring, Analysis, then Setup and Settings at the bottom. */
export function Sidebar({ items, view, conn, collapsed }: { items: NavItem[]; view: string; conn: string; collapsed: boolean }) {
  const go = useNav();
  const range = useRange();
  const live = useLiveEvery(5000);
  const liveSummary = useLiveEvery(liveEvery(range.key));
  const sessLive = useSessionLive();
  // The status (and the recording light) every 5 s, also without new rows:
  // a capture that stops stores none.
  const tick = useTick(5000);
  // Lock state changes without new rows (an unlock opens content): re-read on page changes too.
  const lockRev = useLockRev();
  const status = useLoad(() => api.get<Status>("/v1/status"), [live, tick, view, conn, lockRev]);
  const summary = useLoad(() => api.get<Summary>("/v1/summary", { from: range.from() }), [liveSummary, sessLive, range.key, conn]);
  const sum = summary.error ? undefined : summary.data;
  // A host that answers is up, even before the shell's link state arrives.
  const link = conn === "connecting" && status.data && !status.error ? "up" : conn;
  // The light from the status (every 5 s), else the summary's.
  const rec = recordingState(link, (status.error ? undefined : status.data?.recording) ?? sum?.recording);
  const { busy: lockBusy, error: lockErr, toggle: toggleLock } = useLockToggle();
  const lost = (status.data?.writer?.dropped ?? 0) + (status.data?.writer?.failed ?? 0);
  const count: Record<string, { n?: number; red?: boolean; title?: string }> = {
    processes: { n: sum?.processes },
    destinations: { n: sum?.destinations },
    files: {
      n: sum?.files,
      red: (sum?.files ?? 0) > 0,
      title: "Reads and changes of keys, credentials and other sensitive files",
    },
    sessions: {
      n: sum?.agent_sessions,
      title: sum?.agent_running ? `${fmtNum(sum.agent_running)} running` : undefined,
    },
    setup: lost > 0 ? { n: lost, red: true, title: `${fmtNum(lost)} rows could not be stored` } : {},
  };
  const byKey = new Map(items.map((i) => [i.key, i]));
  const item = (k: string) => {
    const it = byKey.get(k);
    if (!it) return null;
    const c = count[k] ?? {};
    return (
      <button
        key={k}
        className={k === view ? "nav-item on" : "nav-item"}
        onClick={() => go(k)}
        title={collapsed ? it.label : c.title}
      >
        {it.icon()}
        <span className="nav-label">{it.label}</span>
        {c.n !== undefined && <span className={c.red ? "nav-count red" : "nav-count"}>{fmtNum(c.n)}</span>}
      </button>
    );
  };
  const locked = status.data?.locked;
  return (
    <nav className={collapsed ? "side collapsed" : "side"}>
      <div className="side-status" title={rec.reason ?? rec.text}>
        <div className={rec.on ? "rec on" : "rec"}>
          <span className="dot" />
          <span className="nav-label">{rec.text}</span>
        </div>
        {rec.reason && !collapsed && <div className="muted small">{rec.reason}</div>}
        {locked !== undefined && (
          <div className="lockline-row">
            <button
              className="lockline"
              onClick={() => go("settings")}
              title={locked ? "Sealed content is locked: opening it asks you to confirm" : "Sealed content is unlocked"}
            >
              {locked ? <Icon.lock /> : <Icon.unlock />}
              <span className="nav-label">{locked ? "Store locked" : "Store unlocked"}</span>
            </button>
            {!collapsed && (
              <button
                className="lock-toggle"
                disabled={lockBusy}
                onClick={() => void toggleLock(!locked)}
                title={locked ? "Unlock sealed content now (asks you to confirm)" : "Lock sealed content now"}
              >
                {lockBusy ? "…" : locked ? "Unlock" : "Lock"}
              </button>
            )}
          </div>
        )}
        {lockErr && !collapsed && <div className="muted small">{lockErr}</div>}
      </div>
      {TOP.map(item)}
      <div className="side-head">
        <span className="nav-label">Monitoring</span>
        <span className="nav-label side-range">{range.long}</span>
      </div>
      {RECORD.map(item)}
      <div className="side-head">
        <span className="nav-label">Analysis</span>
      </div>
      {UNDERSTAND.map(item)}
      <div className="side-bottom">
        {BOTTOM.map(item)}
        {!collapsed && <UsageLine />}
        {sum && sum.since > 0 && (
          <div className="side-foot" title={`Oldest stored event: ${new Date(sum.since).toLocaleString()}`}>
            {fmtDuration(Date.now() - sum.since)} on record · {fmtBytes(sum.store_bytes ?? 0)}
          </div>
        )}
        <div className="side-foot side-version" title={`Greywatch ${appVersion}`}>
          Greywatch {appVersion}
        </div>
      </div>
    </nav>
  );
}
