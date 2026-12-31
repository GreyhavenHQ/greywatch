import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError } from "../api/client";
import type {
  ConversationSummary,
  SessionDetail,
  SessionFlag,
  SessionFsItem,
  SessionLink,
  SessionPage,
  SessionProc,
  SessionRow,
  SessionSignature,
  SessionState,
} from "../api/sessions";
import { ErrorLine } from "../components";
import { asApiError, useDebounced, useLiveEvery, useLoad, useNow, useOnLive, useSessionLive } from "../hooks";
import { liveEvery, useRange } from "../range";
import {
  argsText,
  Badge,
  Bytes,
  countText,
  DataTable,
  Drawer,
  MoreSentinel,
  Num,
  Segmented,
  SigBadge,
  Toolbar,
  type Col,
  type Sort,
} from "../ui";
import { appendUnique, cachedShare, fmtCompact, fmtDuration, fmtNum, fmtTime, fmtWhen, tokensTitle } from "../util";
import { KexDetail } from "./Kex";
import { SessionTimeline } from "./Timeline";

const LIMIT = 200;

/** Depth from which a process's children start folded in the tree. */
const FOLD_DEPTH = 3;

const STATE: Record<SessionState, { label: string; title: string }> = {
  running: { label: "Running", title: "The agent process runs now" },
  ended: { label: "Ended", title: "The agent process has exited" },
  unknown: { label: "Unknown", title: "No exit was recorded and the host cannot tell whether it runs" },
};

export function StateBadge({ state }: { state: SessionState }) {
  const s = STATE[state] ?? STATE.unknown;
  return (
    <span className={`state ${state in STATE ? state : "unknown"}`} title={s.title}>
      {state === "running" && <span className="dot" />}
      {s.label}
    </span>
  );
}

/** The end of a process whose exit was not recorded (ended_inferred). */
const INFERRED_NOTE = "(exit not recorded: the last activity seen)";

/** How long a session lasted; a running one ticks once a second (only this cell re-renders). */
export function Lasted({ row }: { row: SessionRow }) {
  const now = useNow(row.state === "running" && row.started > 0);
  const ms = now ? Math.max(row.lasted_ms, now - row.started) : row.lasted_ms;
  const title =
    row.state === "running"
      ? "Running since the start"
      : row.state === "unknown" || row.ended_inferred
        ? "Up to the last activity"
        : undefined;
  return (
    <span title={title}>
      {row.ended_inferred && "≈ "}
      {fmtDuration(ms)}
    </span>
  );
}

function Tokens({ i, o, c, w }: { i: number; o: number; c?: number; w?: number }) {
  if (!i && !o) return <span className="zero">0</span>;
  const share = cachedShare(i, c);
  return (
    <span title={tokensTitle(i, o, c, w)}>
      {`${fmtCompact(i)} / ${fmtCompact(o)}`}
      {share && <span className="muted small"> · {share}</span>}
    </span>
  );
}

export function progName(r: { name: string; path: string }): string {
  return r.name || r.path.split("/").pop() || "?";
}

  /** A folder for display: a home folder as "~". */
  export function shortFolder(p: string): string {
    return p.replace(/^\/(Users|home)\/[^/]+(?=\/|$)/, "~");
}

/** What a session's folder state means. */
export const FOLDER_STATE: Record<SessionRow["folder_state"], string> = {
  checked: "Changes outside this folder are flagged",
  unknown: "Start folder not recorded (the session ran before Greywatch recorded folders)",
  wide: "Started in, or given, a home or root folder: changes are not checked",
  off: "The folder check is off (Settings)",
};

const COLS: Col<SessionRow>[] = [
  {
    id: "agent",
    label: "Agent",
    sort: "name",
    className: "prog",
    render: (r) => {
      const args = argsText(r.args);
      return (
        <div className="agent-cell" title={[r.path, args].filter(Boolean).join(" ")}>
          <div className="agent-line">
            <span className="agent-name">{r.agent_name || r.agent}</span>
            <StateBadge state={r.state} />
          </div>
          <div className="cmd-line">
            {progName(r)}
            {args && ` ${args}`}
          </div>
          {r.folder && (
            <div className="cmd-line folder-line" title={`${r.folder}\n${FOLDER_STATE[r.folder_state]}`}>
              in {shortFolder(r.folder)}
              {r.outside > 0 && <span className="amber"> · {fmtNum(r.outside)} outside</span>}
            </div>
          )}
        </div>
      );
    },
  },
  {
    id: "started",
    label: "Started",
    sort: "started",
    first: "desc",
    className: "nowrap",
    render: (r) => <span title={fmtTime(r.started)}>{fmtWhen(r.started)}</span>,
  },
  { id: "lasted", label: "Lasted", num: true, sort: "lasted", render: (r) => <Lasted row={r} /> },
  {
    id: "commands",
    label: "Commands",
    num: true,
    sort: "commands",
    title: "Commands the agent ran for you (its shell tool)",
    render: (r) => <Num n={r.commands} />,
  },
  {
    id: "processes",
    label: "Processes",
    num: true,
    sort: "processes",
    title: "Every process the agent and its children started (one per PID)",
    render: (r) => <Num n={r.processes} />,
  },
  {
    id: "changes",
    label: "Changes",
    num: true,
    sort: "changes",
    title: "Files created, written, renamed or deleted, not counting the agent's own files",
    render: (r) => (
      <span title={r.own_changes > 0 ? `Plus ${fmtNum(r.own_changes)} of the agent's own files` : undefined}>
        <Num n={r.changes} />
      </span>
    ),
  },
  {
    id: "sensitive",
    label: "Sensitive",
    num: true,
    sort: "sensitive",
    title: "Accesses to sensitive files (keys, credentials)",
    render: (r) => <Num n={r.sensitive} red />,
  },
  { id: "hosts", label: "Hosts", num: true, sort: "hosts", title: "Distinct domains (else IPs)", render: (r) => <Num n={r.hosts} /> },
  { id: "out", label: "Sent", num: true, sort: "bytes_out", render: (r) => <Bytes n={r.bytes_out} /> },
  { id: "llm", label: "LLM calls", num: true, sort: "llm_calls", render: (r) => <Num n={r.llm_calls} /> },
  {
    id: "tokens",
    label: "Tokens",
    num: true,
    sort: "tokens",
    title: "Input / output tokens",
    render: (r) => <Tokens i={r.input_tokens} o={r.output_tokens} c={r.cache_read_tokens} />,
  },
  {
    id: "flags",
    label: "Flags",
    num: true,
    sort: "flags",
    title:
      "Denied network and file operations, LLM calls with a secret in the prompt (or a flag rule), credentials sent over plain HTTP, sensitive files read by the agent or its commands, and files changed outside the folder the agent started in",
    render: (r) => <Num n={r.flags} amber />,
  },
];

type StateFilter = "all" | "running" | "ended";

/**
 * One row per agent session: an agent process and every
 * process it started. lead: the page's tabs. A row opens its drawer.
 */
export function SessionList({
  lead,
  selected,
  onOpen,
}: {
  lead?: ReactNode;
  selected?: string;
  onOpen: (r: SessionRow) => void;
}) {
  const range = useRange();
  const [q, setQ] = useState("");
  const [state, setState] = useState<StateFilter>("all");
  const [sort, setSort] = useState<Sort>({ key: "started", order: "desc" });
  const [page, setPage] = useState<{ items: SessionRow[]; next?: string; total: number; running: number; gen: number }>({
    items: [],
    total: 0,
    running: 0,
    gen: 0,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError>();
  const qq = useDebounced(q.trim(), 300);
  const live = useLiveEvery(liveEvery(range.key));
  // Only the newest request may set rows: answers can come back out of order.
  const run = useRef(0);
  const busy = useRef(false);
  // The range start of the first page: later pages use the same one.
  const from = useRef<number | undefined>(undefined);

  const load = async (after?: string) => {
    const id = ++run.current;
    busy.current = true;
    setLoading(true);
    try {
      const p = await api.get<SessionPage>("/v1/sessions", {
        from: after ? from.current : (from.current = range.from()),
        q: qq,
        state: state === "all" ? "" : state,
        sort: sort.key,
        order: sort.order,
        limit: LIMIT,
        after,
      });
      if (id !== run.current) return;
      setPage((s) => ({
        items: after ? appendUnique(s.items, p.items ?? [], (r) => r.session) : (p.items ?? []),
        gen: s.gen + 1,
        next: p.next || undefined,
        total: p.total ?? 0,
        running: p.running ?? 0,
      }));
      setError(undefined);
    } catch (e) {
      if (id === run.current) setError(asApiError(e));
    } finally {
      if (id === run.current) {
        busy.current = false;
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [range.key, qq, state, sort.key, sort.order]);

  // New rows stored: refresh only while the first page is shown and no
  // page is loading (a reload would drop a "load more" in flight).
  useOnLive(live, () => {
    if (!busy.current && page.items.length <= LIMIT) void load();
  });
  // A session started or ended: at once, not at the range's interval.
  useOnLive(useSessionLive(), () => {
    if (!busy.current && page.items.length <= LIMIT) void load();
  });

  return (
    <>
      <Toolbar
        lead={lead}
        search={q}
        onSearch={setQ}
        placeholder="Agent, command, arguments or pid"
        scope={`Agent processes and every process they started, ${range.long}`}
        count={
          <>
            {fmtNum(page.running)} running · {countText(page.total, "session", "sessions")}
          </>
        }
      >
        <Segmented
          radio
          label="Session state"
          items={[
            { key: "all", label: "All" },
            { key: "running", label: "Running" },
            { key: "ended", label: "Ended" },
          ]}
          value={state}
          onChange={setState}
        />
      </Toolbar>
      <ErrorLine error={error} />
      <div className="pane">
        <DataTable
          id="sessions"
          cols={COLS}
          rows={page.items}
          rowKey={(r) => r.session}
          sort={sort}
          onSort={setSort}
          onRow={onOpen}
          selected={selected}
          loading={loading}
          empty={
            qq || state !== "all"
              ? "No agent session matches."
              : "No agent session in this range. Agents are listed in Setup → Agents."
          }
        />
        <MoreSentinel active={!!page.next} rev={page.gen} onMore={() => !busy.current && page.next && void load(page.next)} />
      </div>
    </>
  );
}

export type DrawerTab = "overview" | "timeline";

const DRAWER_TABS: { key: DrawerTab; label: string; title: string }[] = [
  { key: "overview", label: "Overview", title: "The agent, its process tree, hosts, files, conversations and flags" },
  { key: "timeline", label: "Timeline", title: "Every LLM call and what happened until the next one" },
];

const drawerIds = (k: DrawerTab) => ({ tab: `session-tab-${k}`, panel: `session-panel-${k}` });

/**
 * One agent session. Overview: the agent's identity, its process tree,
 * hosts, file changes, sensitive accesses, conversations (opened with
 * onConversation) and flags. Timeline: the session in steps, one per LLM
 * call. row: the list's row while the detail loads (absent
 * when a link opened the drawer).
 */
export function SessionDrawer({
  session,
  row,
  onClose,
  onConversation,
  onSession,
  under,
  tab: firstTab = "overview",
  at,
}: {
  session: string;
  row?: SessionRow;
  onClose: () => void;
  onConversation: (id: string) => void;
  /** Opens another agent session (the other side of a client link). */
  onSession?: (id: string) => void;
  /** A conversation drawer is open over this one. */
  under?: boolean;
  /** The tab it opens on. */
  tab?: DrawerTab;
  /** Timeline: the ts whose step to scroll to (a deep link). */
  at?: number;
}) {
  const [tab, setTab] = useState<DrawerTab>(firstTab);
  // The timeline stays loaded once shown: switching back is instant.
  const [timelineSeen, setTimelineSeen] = useState(firstTab === "timeline");
  const showTab = (t: DrawerTab) => {
    setTab(t);
    if (t === "timeline") setTimelineSeen(true);
  };
  const range = useRange();
  const live = useLiveEvery(5000);
  const [running, setRunning] = useState(row?.state === "running");
  // A running session follows live data; an ended one is loaded once per range.
  const d = useLoad(
    () => api.get<SessionDetail>(`/v1/sessions/${encodeURIComponent(session)}`, { from: range.from() }),
    [session, range.key, running ? live : 0],
  );
  const r = d.data?.row ?? row;
  useEffect(() => setRunning(r?.state === "running"), [r?.state]);
  const sig = r as (SessionRow & SessionSignature) | undefined;
  const info = d.data?.info;
  const args = r?.args ?? [];
  return (
    <Drawer
      wide
      under={under}
      title={
        r ? (
          <>
            {r.agent_name || r.agent} <StateBadge state={r.state} />
          </>
        ) : (
          "Agent session"
        )
      }
      sub={
        r && (
          <>
            Lasted <Lasted row={r} /> · {progName(r)} · PID {r.pid}
          </>
        )
      }
      onClose={onClose}
    >
      <div className="drawer-tabs">
        <Segmented label="Agent session" items={DRAWER_TABS} value={tab} onChange={showTab} ids={drawerIds} />
      </div>
      <ErrorLine error={d.error} />
      <div
        role="tabpanel"
        id={drawerIds("overview").panel}
        aria-labelledby={drawerIds("overview").tab}
        hidden={tab !== "overview"}
      >
        {r && (
          <dl className="kv">
            <dt>Path</dt>
            <dd className="mono">{r.path || "—"}</dd>
            <dt>Arguments</dt>
            <dd className="mono">
              {args.length > 0 ? (
                argsText(args, true)
              ) : (
                <span className="muted">Not known (the process ran before capture and was not seen at start)</span>
              )}
            </dd>
            <dt>Folder</dt>
            <dd>
              {r.folder ? <span className="mono">{r.folder}</span> : <span className="muted">Not known</span>}
              <div className={r.folder_state === "checked" ? "muted small" : "amber small"}>{FOLDER_STATE[r.folder_state]}</div>
              {(d.data?.scope ?? []).length > 1 && (
                <ul className="scope-list small">
                  {(d.data?.scope ?? []).slice(1).map((f) => (
                    <li key={f.path}>
                      <span className="mono">{f.path}</span>{" "}
                      <span className="muted">{f.from === "argument" ? "added on the command line" : f.from === "git" ? "the repository's git folder" : ""}</span>
                    </li>
                  ))}
                </ul>
              )}
            </dd>
            <dt>PID</dt>
            <dd>{r.pid}</dd>
            {sig?.signature && (
              <>
                <dt>Signature</dt>
                <dd>
                  <SigBadge sig={sig.signature} />
                  {sig.signing_id && <span className="mono small"> {sig.signing_id}</span>}
                  {sig.team_id && <span className="muted small"> team {sig.team_id}</span>}
                </dd>
              </>
            )}
            {info && (
              <>
                <dt>Parent</dt>
                <dd>{info.ppid || "—"}</dd>
                <dt>User</dt>
                <dd>uid {info.uid}</dd>
              </>
            )}
            <dt>Started</dt>
            <dd>
              {fmtTime(r.started) || "—"}
              {info && !info.started && <span className="muted"> (first seen running)</span>}
            </dd>
            <dt>Ended</dt>
            <dd>
              {r.ended ? (
                <>
                  {fmtTime(r.ended)}
                  {r.ended_inferred && <span className="muted"> {INFERRED_NOTE}</span>}
                </>
              ) : r.state === "running" ? (
                <span className="green">Running</span>
              ) : (
                <span className="muted">Not known</span>
              )}
            </dd>
            {(r.models ?? []).length > 0 && (
              <>
                <dt>Models</dt>
                <dd>{(r.models ?? []).join(", ")}</dd>
              </>
            )}
            <dt>Session</dt>
            <dd className="mono small">{r.session}</dd>
          </dl>
        )}
        {d.loading && !d.data && <p className="muted">Loading…</p>}
        {d.data && r && (
          <>
            <ClientLinks d={d.data} name={r.agent_name || r.agent} onSession={onSession} />
            <ProcessTree d={d.data} running={r.state === "running"} folder={r.folder} />
            <h3>
              Hosts <span className="muted">{(d.data.hosts ?? []).length}</span>
            </h3>
            <DataTable
              id="session-hosts"
              cols={[
                { id: "h", label: "Host", render: (h) => h.host },
                { id: "f", label: "Flows", num: true, render: (h) => <Num n={h.flows} /> },
                { id: "o", label: "Sent", num: true, render: (h) => <Bytes n={h.bytes_out} /> },
                { id: "i", label: "Received", num: true, render: (h) => <Bytes n={h.bytes_in} /> },
                { id: "t", label: "Last", className: "nowrap", render: (h) => fmtTime(h.last_ts) },
              ]}
              rows={d.data.hosts ?? []}
              rowKey={(h) => h.host}
              empty="No network flows."
            />
            {r.folder_state === "checked" && <Outside rows={d.data.outside ?? []} count={d.data.row.outside} />}
            <FsList
              id="session-changes"
              title="File changes"
              count={d.data.row.changes}
              unit="files"
              rows={d.data.changes?.files ?? []}
              empty="No file changes."
            />
            {(d.data.changes?.own?.length ?? 0) > 0 && (
              <details className="own-files">
                <summary>
                  Agent's own files <span className="muted">{fmtNum(d.data.row.own_changes)} files</span>
                </summary>
                <FsList id="session-own" rows={d.data.changes.own} empty="" />
              </details>
            )}
            <FsList id="session-sensitive" title="Sensitive accesses" rows={d.data.sensitive ?? []} empty="No sensitive accesses." red />
            <Conversations rows={d.data.conversations ?? []} onOpen={onConversation} />
            <Flags rows={d.data.flags ?? []} />
          </>
        )}
      </div>
      {timelineSeen && (
        <div
          role="tabpanel"
          id={drawerIds("timeline").panel}
          aria-labelledby={drawerIds("timeline").tab}
          hidden={tab !== "timeline"}
        >
          <SessionTimeline session={session} running={r?.state === "running"} at={at} name={r?.agent_name || r?.agent} agent={r?.agent} />
        </div>
      )}
    </Drawer>
  );
}

/**
 * The client links of a session. An agent's background service (the Codex
 * daemon) sends the LLM calls of the program the user started and runs its
 * commands, but it is not in that program's process tree: the calls are
 * shown with the program's session, the rest with the service's session.
 */
function ClientLinks({ d, name, onSession }: { d: SessionDetail; name: string; onSession?: (id: string) => void }) {
  const services = d.services ?? [];
  const clients = d.clients ?? [];
  if (services.length === 0 && clients.length === 0) return null;
  const open = (l: SessionLink, label: string) =>
    l.agent_session && onSession ? (
      <button className="link" onClick={() => onSession(l.agent_session)}>
        {label}
      </button>
    ) : (
      label
    );
  return (
    <>
      {services.length > 0 && (
        <p className="note" role="note">
          A background service of {name} sent the LLM calls of this session. The commands that the service ran for this
          session's conversation are in this session, with their file changes. The service's connections, and the
          commands that Greywatch found no session for, are in the service's session:{" "}
          {services.map((l, i) => (
            <span key={l.session}>
              {i > 0 && ", "}
              {open(l, `${l.name || "process"} (pid ${l.pid})`)} <span className="muted">{fmtNum(l.calls)} calls</span>
            </span>
          ))}
          . Greywatch linked the calls by the start time of this session.
        </p>
      )}
      {clients.length > 0 && (
        <p className="note" role="note">
          This session has a background service of {name}. The LLM calls that it sent for other sessions, and the
          commands that it ran for them, are shown with those sessions:{" "}
          {clients.map((l, i) => (
            <span key={l.session}>
              {i > 0 && ", "}
              {open(l, `${l.name || "process"} (pid ${l.pid})`)} <span className="muted">{fmtNum(l.calls)} calls</span>
            </span>
          ))}
          .
        </p>
      )}
    </>
  );
}

type TreeLine = { p: SessionProc; kids: number; folded: boolean };

/**
 * The session's processes in start order, indented by depth. A process with
 * children folds (▸/▾); from FOLD_DEPTH on they start folded.
 */
function ProcessTree({ d, running, folder }: { d: SessionDetail; running: boolean; folder: string }) {
  // Sessions whose fold state differs from the default.
  const [flipped, setFlipped] = useState<ReadonlySet<string>>(new Set());
  const tree = d.tree ?? [];
  const lines = useMemo(() => {
    // Descendants of each node: the run of deeper nodes after it (pre-order).
    const kids = new Array<number>(tree.length).fill(0);
    const stack: number[] = [];
    tree.forEach((p, i) => {
      while (stack.length && tree[stack[stack.length - 1]].depth >= p.depth) stack.pop();
      for (const j of stack) kids[j]++;
      stack.push(i);
    });
    const out: TreeLine[] = [];
    let hideBelow = -1;
    tree.forEach((p, i) => {
      if (hideBelow >= 0 && p.depth > hideBelow) return;
      hideBelow = -1;
      const folded = kids[i] > 0 && (p.depth >= FOLD_DEPTH) !== flipped.has(p.session);
      if (folded) hideBelow = p.depth;
      out.push({ p, kids: kids[i], folded });
    });
    return out;
  }, [tree, flipped]);
  const toggle = (s: string) =>
    setFlipped((f) => {
      const n = new Set(f);
      if (!n.delete(s)) n.add(s);
      return n;
    });
  const more = Math.max(0, d.row.processes + 1 - tree.length);
  return (
    <>
      <h3>
        Process tree <span className="muted">{fmtNum(tree.length)}</span>
      </h3>
      <DataTable
        id="session-tree"
        cols={[
          {
            id: "p",
            label: "Process",
            className: "prog",
            render: ({ p, kids, folded }: TreeLine) => {
              const args = argsText(p.args);
              return (
                <div
                  className="tree-cell"
                  style={{ paddingLeft: p.depth * 14 }}
                  title={[[p.path, args].filter(Boolean).join(" "), p.cwd && `in ${p.cwd}`].filter(Boolean).join("\n")}
                >
                  {kids > 0 ? (
                    <button
                      type="button"
                      className={folded ? "tree-tog" : "tree-tog open"}
                      aria-expanded={!folded}
                      aria-label={`${folded ? "Show" : "Hide"} ${fmtNum(kids)} child processes`}
                      title={`${fmtNum(kids)} child ${kids === 1 ? "process" : "processes"}`}
                      onClick={() => toggle(p.session)}
                    >
                      ▸
                    </button>
                  ) : (
                    <span className="tree-tog" />
                  )}
                  <span className="prog-name">{progName(p)}</span>
                  {p.command && (
                    <span className="tag cmd" title="A command the agent ran for you">
                      command
                    </span>
                  )}
                  {folded && <span className="tag">+{fmtNum(kids)}</span>}
                  {args && <span className="prog-args">{args}</span>}
                  {p.cwd && p.cwd !== folder && (
                    <span className="prog-args" title={`Working folder: ${p.cwd}`}>
                      (in {shortFolder(p.cwd)})
                    </span>
                  )}
                </div>
              );
            },
          },
          { id: "pid", label: "PID", num: true, render: ({ p }) => <span className="pid">{p.pid}</span> },
          {
            id: "start",
            label: "Started",
            className: "nowrap",
            render: ({ p }) => <span title={fmtTime(p.started)}>{fmtWhen(p.started)}</span>,
          },
          {
            id: "end",
            label: "Ended",
            className: "nowrap",
            render: ({ p }) =>
              p.ended ? (
                <span title={fmtTime(p.ended) + (p.ended_inferred ? ` ${INFERRED_NOTE}` : "")}>
                  {p.ended_inferred && "≈ "}
                  {fmtWhen(p.ended)}
                </span>
              ) : running ? (
                <span className="green">running</span>
              ) : (
                <span className="zero">—</span>
              ),
          },
          { id: "f", label: "Flows", num: true, render: ({ p }) => <Num n={p.flows} /> },
          { id: "c", label: "Changes", num: true, title: "Files changed, not the agent's own", render: ({ p }) => <Num n={p.changes} /> },
          { id: "s", label: "Sensitive", num: true, render: ({ p }) => <Num n={p.sensitive} red /> },
          { id: "o", label: "Sent", num: true, render: ({ p }) => <Bytes n={p.bytes_out} /> },
        ]}
        rows={lines}
        rowKey={(l) => l.p.session}
        empty="No process recorded."
      />
      {d.tree_truncated && (
        <p className="muted small">
          {more > 0 ? `${fmtNum(more)} more ${more === 1 ? "process" : "processes"}` : "More processes"} not listed: the
          tree shows the first {fmtNum(tree.length)}.
        </p>
      )}
    </>
  );
}

function FsList({
  id,
  title,
  count,
  unit,
  rows,
  empty,
  red,
}: {
  id: string;
  title?: string;
  count?: number;
  unit?: string;
  rows: SessionFsItem[];
  empty: string;
  red?: boolean;
}) {
  const n = count ?? rows.length;
  return (
    <>
      {title && (
        <h3>
          {title}{" "}
          <span className={red && n > 0 ? "red" : "muted"}>
            {fmtNum(n)}
            {unit ? ` ${unit}` : ""}
          </span>
        </h3>
      )}
      <DataTable
        id={id}
        cols={[
          { id: "t", label: "Time", className: "nowrap", render: (e) => fmtTime(e.ts) },
          {
            id: "w",
            label: "Process",
            className: "nowrap",
            render: (e) => (
              <>
                {e.name} <span className="pid">{e.pid}</span>
              </>
            ),
          },
          { id: "o", label: "Op", render: (e) => e.op },
          { id: "p", label: "Path", className: "path", render: (e) => e.path },
          { id: "r", label: "Result", render: (e) => e.result },
        ]}
        rows={rows}
        rowKey={(e, i) => `${i}/${e.ts}`}
        empty={empty}
      />
    </>
  );
}

/** Files the session changed outside its folder, one per file. */
function Outside({ rows, count }: { rows: SessionFlag[]; count: number }) {
  return (
    <>
      <h3>
        Changed outside the folder <span className={count > 0 ? "amber" : "muted"}>{fmtNum(count)} files</span>
      </h3>
      <DataTable
        id="session-outside"
        cols={[
          { id: "t", label: "Last change", className: "nowrap", render: (f) => fmtTime(f.ts) },
          {
            id: "w",
            label: "Process",
            className: "nowrap",
            render: (f) => (
              <>
                {f.name} <span className="pid">{f.pid}</span>
              </>
            ),
          },
          { id: "p", label: "Path", className: "path", render: (f) => f.detail },
        ]}
        rows={rows}
        rowKey={(f) => f.detail}
        empty="No file changed outside the folder."
      />
      {count > rows.length && (
        <p className="muted small">
          The newest {fmtNum(rows.length)} of {fmtNum(count)} files.
        </p>
      )}
    </>
  );
}

function Conversations({ rows, onOpen }: { rows: ConversationSummary[]; onOpen: (id: string) => void }) {
  return (
    <>
      <h3>
        Conversations <span className="muted">{rows.length}</span>
      </h3>
      <DataTable
        id="session-convs"
        cols={[
          { id: "t", label: "Last", className: "nowrap", render: (c) => fmtTime(c.last) },
          {
            id: "m",
            label: "Model",
            render: (c) => (
              <>
                {c.provider} <span className="muted">{c.model}</span>
              </>
            ),
          },
          { id: "c", label: "Calls", num: true, render: (c) => <Num n={c.calls} /> },
          {
            id: "k",
            label: "Tokens",
            num: true,
            render: (c) => (
              <Tokens i={c.input_tokens} o={c.output_tokens} c={c.cache_read_tokens} w={c.cache_write_tokens} />
            ),
          },
          {
            id: "f",
            label: "Flag",
            render: (c) =>
              c.max_flag_level > 0 ? <Badge tone={c.max_flag_level > 1 ? "red" : "amber"}>level {c.max_flag_level}</Badge> : null,
          },
        ]}
        rows={rows}
        rowKey={(c) => c.conversation_id}
        onRow={(c) => onOpen(c.conversation_id)}
        empty="No AI conversation."
      />
    </>
  );
}

export const FLAG: Record<SessionFlag["kind"], { label: string; tone: "red" | "amber" }> = {
  net_deny: { label: "Network denied", tone: "red" },
  fs_deny: { label: "File denied", tone: "red" },
  llm_flag: { label: "LLM flag", tone: "amber" },
  sensitive_read: { label: "Sensitive read", tone: "amber" },
  plain_credentials: { label: "Credentials over plain HTTP", tone: "red" },
  not_pq: { label: "Not post-quantum", tone: "amber" },
  outside_folder: { label: "Outside folder", tone: "amber" },
};

function Flags({ rows }: { rows: SessionFlag[] }) {
  const [kex, setKex] = useState<{ ts: number; session: string; conn: string }>();
  return (
    <>

      <h3>
        Flags <span className={rows.length > 0 ? "amber" : "muted"}>{rows.length}</span>
      </h3>
      <DataTable
        id="session-flags"
        cols={[
          { id: "t", label: "Time", className: "nowrap", render: (f) => fmtTime(f.ts) },
          {
            id: "k",
            label: "Kind",
            render: (f) => {
              const k = FLAG[f.kind];
              return k ? <Badge tone={k.tone}>{k.label}</Badge> : <Badge>{f.kind}</Badge>;
            },
          },
          {
            id: "w",
            label: "Process",
            className: "nowrap",
            render: (f) => (
              <>
                {f.name} <span className="pid">{f.pid}</span>
              </>
            ),
          },
          { id: "d", label: "Detail", className: "path", render: (f) => f.detail },
          { id: "r", label: "Rule", render: (f) => <span className="muted">{f.rule}</span> },
        ]}
        rows={rows}
        rowKey={(f, i) => `${i}/${f.ts}`}
        onRow={(f) => f.kind === "not_pq" && f.conn && setKex({ ts: f.ts, session: f.session, conn: f.conn })}
        empty="No denied operation, secret in a prompt, credential over plain HTTP, sensitive read, connection without post-quantum key exchange or change outside the folder."
      />
      {kex && (
        <div className="kex-inline">
          <h3>
            Key exchange{" "}
            <button className="link" onClick={() => setKex(undefined)}>
              Close
            </button>
          </h3>
          <KexDetail {...kex} />
        </div>
      )}
    </>
  );
}
