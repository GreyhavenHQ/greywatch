import { useEffect, useMemo, useState, type ReactNode } from "react";
import { onChange, onNotice, onState } from "./api/client";
import type { Notice } from "./api/types";
import { leaveHeld, LiveContext, NavContext, SessionLiveContext, type Focus } from "./hooks";
import { Icon } from "./icons";
import { loadRange, RangeContext, saveRange, type RangeKey } from "./range";
import { Sidebar, type NavItem } from "./Sidebar";
import { TimeRange } from "./ui";
import { wantsCertVariables } from "./util";
import { Activity } from "./views/Activity";
import { Ask } from "./views/Ask";
import { Destinations } from "./views/Destinations";
import { Docs } from "./views/Docs";
import { Files } from "./views/Files";
import { Home } from "./views/Home";
import { Processes } from "./views/Processes";
import { Rules } from "./views/Rules";
import { Sessions } from "./views/Sessions";
import { Settings } from "./views/Settings";
import { Setup } from "./views/Setup";

type View = {
  title: string;
  icon: () => ReactNode;
  render: (focus?: Focus) => ReactNode;
  /** The page does not use the time range: the header hides it. */
  noRange?: boolean;
};

// focus: the item another view linked to (an evidence link, a run link).
const VIEWS: Record<string, View> = {
  home: { title: "Dashboard", icon: Icon.home, render: () => <Home /> },
  activity: { title: "Activity", icon: Icon.activity, render: (f) => <Activity focus={f} /> },
  processes: { title: "Processes", icon: Icon.processes, render: (f) => <Processes focus={f} /> },
  destinations: { title: "Destinations", icon: Icon.destinations, render: (f) => <Destinations focus={f} /> },
  files: { title: "Files", icon: Icon.files, render: (f) => <Files focus={f} /> },
  rules: { title: "Rules", icon: Icon.rules, render: (f) => <Rules focus={f} />, noRange: true },
  sessions: { title: "Agent Sessions", icon: Icon.sessions, render: (f) => <Sessions focus={f} /> },
  ask: { title: "Ask", icon: Icon.ask, render: (f) => <Ask focus={f} /> },
  setup: { title: "Setup", icon: Icon.setup, render: (f) => <Setup focus={f} /> },
  docs: { title: "Docs", icon: Icon.docs, render: (f) => <Docs focus={f} />, noRange: true },
  settings: { title: "Settings", icon: Icon.settings, render: (f) => <Settings focus={f} />, noRange: true },
};

/**
 * The views before layout v2, and where they are now: links (AI evidence,
 * run links) and a remembered view keep working.
 */
const OLD: Record<string, [string, Focus?]> = {
  status: ["setup"],
  events: ["activity"],
  hits: ["activity", { activity: { hits: true } }],
  conversations: ["sessions", { tab: "conversations" }],
  reads: ["files", { tab: "reads" }],
  audit: ["setup", { tab: "audit" }],
  analysis: ["ask"],
  aicalls: ["ask", { tab: "calls" }],
  profiles: ["setup", { tab: "profiles" }],
};

function resolve(v: string, f?: Focus): [string, Focus?] {
  // Activity's file tabs moved to Files: a path (AI evidence "file_read")
  // opens who read it; a file-event filter opens Changes.
  if (v === "activity" && f && ("path" in f || ("activity" in f && f.activity.kind === "fs"))) return ["files", f];
  if (v in VIEWS) return [v, f];
  const old = OLD[v];
  if (old) return [old[0], f ?? old[1]];
  return ["home", f];
}

function stored(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null; // storage unavailable
  }
}

function store(key: string, v: string) {
  try {
    localStorage.setItem(key, v);
  } catch {
    // storage unavailable
  }
}

export function App() {
  const [view, setView] = useState(() => resolve(stored("view") ?? "home")[0]);
  // A new object per link: the view remounts on it (main's key).
  const [focus, setFocus] = useState<{ f?: Focus; n: number }>({ n: 0 });
  const [live, setLive] = useState(0);
  const [sessLive, setSessLive] = useState(0);
  const [conn, setConn] = useState("connecting");
  const [notices, setNotices] = useState<Notice[]>([]);
  const [range, setRange] = useState<RangeKey>(loadRange);
  const [collapsed, setCollapsed] = useState(() => stored("sidebar") === "collapsed");

  useEffect(() => {
    // Coalesce bursts: one re-query per second at most. A change that
    // started or ended agent sessions also bumps sessLive.
    let pending = false;
    let sessions = false;
    const un = [
      onChange((c) => {
        if (c.sessions > 0) sessions = true;
        if (pending) return;
        pending = true;
        setTimeout(() => {
          pending = false;
          setLive((n) => n + 1);
          if (sessions) {
            sessions = false;
            setSessLive((n) => n + 1);
          }
        }, 1000);
      }),
      onState(setConn),
      // A learned MITM bypass: tell the user once per (program, host).
      onNotice((n) =>
        setNotices((list) =>
          list.some((x) => x.kind === n.kind && x.exe === n.exe && x.host === n.host) ? list : [...list, n].slice(-5),
        ),
      ),
    ];
    return () => un.forEach((p) => void p.then((f) => f()));
  }, []);

  const go = (to: string, f0?: Focus) => {
    const [v, f] = resolve(to, f0);
    // The open page has unsaved edits: it asks first.
    if ((f || v !== view) && leaveHeld(() => go(to, f0))) return;
    setView(v);
    // The nav item of the open view keeps it as it is.
    if (f || v !== view) setFocus((x) => ({ f, n: x.n + 1 }));
    store("view", v);
  };

  const rangeCtx = useMemo(
    () => ({
      key: range,
      set: (k: RangeKey) => {
        setRange(k);
        saveRange(k);
      },
    }),
    [range],
  );

  const toggle = () =>
    setCollapsed((c) => {
      store("sidebar", c ? "open" : "collapsed");
      return !c;
    });

  const items: NavItem[] = Object.entries(VIEWS).map(([key, v]) => ({ key, label: v.title, icon: v.icon }));
  const cur = VIEWS[view];

  return (
    <LiveContext.Provider value={live}>
      <SessionLiveContext.Provider value={sessLive}>
      <NavContext.Provider value={go}>
        <RangeContext.Provider value={rangeCtx}>
          <div className="app">
            <Sidebar items={items} view={view} conn={conn} collapsed={collapsed} />
            <main>
              <header className="top">
                <button className="icon-btn" onClick={toggle} title={collapsed ? "Show sidebar" : "Collapse sidebar"}>
                  <Icon.sidebar />
                </button>
                <h1>{cur.title}</h1>
                <span className="grow" />
                {!cur.noRange && <TimeRange />}
              </header>
              {notices.map((n) => (
                <div key={`${n.exe}|${n.host}`} className="notice">
                  <span>
                    <strong>{n.exe || "An app"}</strong> rejected the capture certificate for <strong>{n.host}</strong>
                    {n.reason ? ` (${n.reason})` : ""}. It keeps working, but its requests and replies are not captured.{" "}
                    {wantsCertVariables(n.exe)
                      ? n.vars
                        ? "It has Greywatch's certificate variables but uses its own certificate list, so Greywatch cannot capture it."
                        : "It runs without Greywatch's certificate variables. See that \"Set the certificate variables for all apps\" is on in Settings, then start the program again from a new terminal."
                      : "Key-log capture can capture apps that write their TLS keys (browsers, Node tools; most Electron apps do not)."}
                  </span>
                  <span className="notice-actions">
                    <button onClick={() => go("settings", { tab: "decryption" })}>Settings</button>
                    <button onClick={() => setNotices((l) => l.filter((x) => x !== n))}>Dismiss</button>
                  </span>
                </div>
              ))}
              {/* The page does not scroll: each view keeps its toolbar in place
                  and scrolls its content in its own box (.pane). */}
              <div className="page" key={`${view}/${focus.n}`}>
                {cur.render(focus.f)}
              </div>
            </main>
          </div>
        </RangeContext.Provider>
      </NavContext.Provider>
      </SessionLiveContext.Provider>
    </LiveContext.Provider>
  );
}
