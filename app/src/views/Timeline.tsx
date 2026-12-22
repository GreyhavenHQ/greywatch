import { createContext, memo, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError } from "../api/client";
import type { TimelineCall, TimelineFold, TimelineItem, TimelinePage, TimelineStep } from "../api/timeline";
import type { Status } from "../api/types";
import { ErrorLine, errorText } from "../components";
import { asApiError, useLiveEvery, useLoad, useLockRev, useLockToggle, useNav, useOnLive } from "../hooks";
import { Icon } from "../icons";
import { useRange } from "../range";
import { Badge, MoreSentinel } from "../ui";
import { fmtCompact, fmtDuration, fmtNum, fmtTime, tokensTitle } from "../util";
import { FLAG } from "./AgentSessions";
import { opClasses } from "./Rules";
import { TimelineBar, type LaneKey } from "./TimelineBar";

/** Steps per page; a deep link pages faster to its step. */
const LIMIT = 50;
const SEEK_LIMIT = 200;
/** A deep link stops paging after this many pages. */
const SEEK_PAGES = 25;

type Kinds = { cmd: boolean; files: boolean; net: boolean; flags: boolean };
const ALL: Kinds = { cmd: true, files: true, net: true, flags: true };

const FILTERS: { key: keyof Kinds; label: string; title: string }[] = [
  { key: "cmd", label: "Commands", title: "Processes started and their exits" },
  { key: "files", label: "Files", title: "File changes and sensitive reads" },
  { key: "net", label: "Network", title: "Connections" },
  { key: "flags", label: "Flags", title: "Denied operations, flagged LLM calls, credentials over plain HTTP and sensitive reads" },
];

function itemShown(it: TimelineItem, k: Kinds): boolean {
  switch (it.kind) {
    case "command":
    case "exit":
      return k.cmd;
    case "file":
      return k.files;
    case "sensitive":
      return k.files || k.flags;
    case "connect":
      return k.net;
    case "flag":
      return k.flags;
    default:
      return true;
  }
}

function foldShown(f: TimelineFold, k: Kinds): boolean {
  return f.kind === "connect" ? k.net : k.files;
}

/** A page as loaded: its cursor and size, so a live refresh asks for the same steps again. */
type Pg = { after?: string; limit: number; steps: TimelineStep[]; next?: string };

/**
 * A session's timeline: one step per LLM call of the tree
 * and what happened until the next. at: a ts to scroll to (a deep link).
 * Sealed fields (prompt, reply, tool calls) load only while the store is
 * unlocked. name, agent: the agent's name and id (Block this).
 */
export const SessionTimeline = memo(function SessionTimeline({
  session,
  running,
  at,
  name,
  agent,
}: {
  session: string;
  running: boolean;
  at?: number;
  name?: string;
  agent?: string;
}) {
  const range = useRange();
  const live = useLiveEvery(5000);
  const lockRev = useLockRev();
  // The lock state: on a lock change here, and on new rows (an unlock elsewhere, a lapsed one).
  const status = useLoad(() => api.get<Status>("/v1/status"), [lockRev, live]);
  const lock = useLockToggle();
  // A content load refused (locked) at this lock revision: no content until the lock changes.
  const [refused, setRefused] = useState<{ rev: number; why: string }>();
  const ready = !!status.data || !!status.error;
  const content = !!status.data && !status.data.locked && refused?.rev !== lockRev;

  const [state, setState] = useState<{ pages: Pg[]; total: number; gen: number }>({ pages: [], total: 0, gen: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError>();
  const [kinds, setKinds] = useState<Kinds>(ALL);
  const [activeOnly, setActiveOnly] = useState(false);
  // The deep link's ts until its step is found; then the step to show.
  const [seek, setSeek] = useState<number | undefined>(at);
  // The step to show; n counts the requests, so the same step scrolls again.
  const [target, setTarget] = useState<{ i: number; n: number }>();
  // The time span of the steps in view (the activity bar's marker).
  const [view, setView] = useState<{ from: number; to: number }>();
  const run = useRef(0);
  const busy = useRef(false);
  const from = useRef<number | undefined>(undefined);
  const pages = useRef<Pg[]>([]);
  pages.current = state.pages;
  const seekRef = useRef(seek);
  seekRef.current = seek;
  // Pages loaded when the current seek started (its page budget).
  const seekBase = useRef(0);
  const [seekMsg, setSeekMsg] = useState<string>();
  const box = useRef<HTMLDivElement>(null);
  useEffect(
    () => () => {
      run.current++;
    },
    [],
  );

  const load = async (mode: "first" | "more" | "refresh", withContent: boolean) => {
    const cur = pages.current;
    const last = cur[cur.length - 1];
    if (mode !== "first" && !last) return;
    if (mode === "more" && !last.next) return;
    const id = ++run.current;
    busy.current = true;
    setLoading(true);
    let after: string | undefined;
    let limit: number;
    if (mode === "first") {
      from.current = range.from();
      // Content switched on or off: the same steps again (up to one big page).
      const had = cur.reduce((n, p) => n + p.steps.length, 0);
      limit = seekRef.current !== undefined ? SEEK_LIMIT : Math.max(LIMIT, Math.min(SEEK_LIMIT, had));
    } else if (mode === "more") {
      after = last.next;
      limit = seekRef.current !== undefined ? SEEK_LIMIT : LIMIT;
    } else {
      after = last.after;
      limit = last.limit;
    }
    try {
      const p = await api.get<TimelinePage>(`/v1/sessions/${encodeURIComponent(session)}/timeline`, {
        from: from.current,
        after,
        limit,
        content: withContent ? 1 : undefined,
      });
      if (id !== run.current) return;
      // Asked for content, but the store is locked (it lapsed): no prompt
      // was shown; content stays off until the lock changes.
      if (withContent && p.sealed) setRefused({ rev: lockRev, why: "" });
      const pg: Pg = { after, limit, steps: p.steps ?? [], next: p.next || undefined };
      setState((s) => ({
        pages: mode === "first" ? [pg] : mode === "more" ? [...s.pages, pg] : [...s.pages.slice(0, -1), pg],
        total: p.total_steps ?? 0,
        gen: s.gen + 1,
      }));
      setError(undefined);
    } catch (e) {
      if (id !== run.current) return;
      const err = asApiError(e);
      if (withContent && err.locked) {
        // The unlock was refused or has lapsed: the same steps without
        // content (the reload keeps a deep link's search).
        setRefused({ rev: lockRev, why: errorText(err) });
      } else {
        setError(err);
        // A deep link that cannot page further stops here.
        setSeek(undefined);
      }
    } finally {
      if (id === run.current) {
        busy.current = false;
        setLoading(false);
      }
    }
  };

  // Content off (a lock, a lapse): the loaded prompts and replies go at
  // once, not when the reload without them returns.
  useEffect(() => {
    if (content) return;
    setState((st) => {
      if (!st.pages.some((p) => p.steps.some((x) => x.call?.prompt || x.call?.reply || x.call?.tools))) return st;
      const strip = (x: TimelineStep): TimelineStep =>
        x.call ? { ...x, call: { ...x.call, prompt: undefined, reply: undefined, tools: undefined } } : x;
      return { ...st, pages: st.pages.map((p) => ({ ...p, steps: p.steps.map(strip) })), gen: st.gen + 1 };
    });
  }, [content]);

  // First page, again when the range or the content switch changes.
  useEffect(() => {
    if (ready) void load("first", content);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session, range.key, ready, content]);

  // A running session: its last page again on new rows (not while a page loads).
  useOnLive(live, () => {
    if (!running || !ready || busy.current) return;
    void load(pages.current.length ? "refresh" : "first", content);
  });

  const steps = useMemo(() => {
    const seen = new Set<number>();
    const out: TimelineStep[] = [];
    for (const p of state.pages)
      for (const s of p.steps)
        if (!seen.has(s.index)) {
          seen.add(s.index);
          out.push(s);
        }
    return out;
  }, [state.pages]);

  const shown = useMemo(
    () =>
      activeOnly
        ? steps.filter((s) => s.items.some((i) => itemShown(i, kinds)) || s.folds.some((f) => foldShown(f, kinds)))
        : steps,
    [steps, kinds, activeOnly],
  );

  // A seek (a deep link, the activity bar): page on until the step that
  // holds ts is loaded (at most SEEK_PAGES pages for this seek), then show
  // the shown step at or before it (the filters can hide the one that
  // holds it: then the next shown one).
  useEffect(() => {
    if (seek === undefined || state.gen === 0 || busy.current) return;
    const last = steps[steps.length - 1];
    const more = state.pages[state.pages.length - 1]?.next;
    if (last && more && last.ts <= seek) {
      if (state.pages.length - seekBase.current < SEEK_PAGES) {
        void load("more", content);
        return;
      }
      setSeekMsg("That moment is further down than this view loads at once: scroll on to reach it.");
    } else {
      setSeekMsg(undefined);
    }
    let found: number | undefined;
    for (const s of shown) {
      if (found === undefined || s.ts <= seek) found = s.index;
      if (s.ts > seek) break;
    }
    setSeek(undefined);
    if (found !== undefined) setTarget((t) => ({ i: found, n: (t?.n ?? 0) + 1 }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.gen, seek, shown]);

  // Scroll to the found step once it is drawn.
  useLayoutEffect(() => {
    if (target === undefined) return;
    box.current?.querySelector(`[data-step="${target.i}"]`)?.scrollIntoView({ block: "start" });
  }, [target]);

  // The sticky head's height (the bar's legend can wrap): the steps under
  // it are not in view.
  const [headH, setHeadH] = useState(0);
  useEffect(() => {
    const head = box.current?.querySelector(".tl-bar");
    if (!head) return;
    const ro = new ResizeObserver(() => setHeadH(Math.round(head.getBoundingClientRect().height)));
    ro.observe(head);
    return () => ro.disconnect();
  }, []);

  // The steps in view, below the sticky head: the activity bar's marker. A
  // step counts when a real part of it shows (not the last pixels of the
  // one above the step a seek scrolled to).
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const root = el.closest(".drawer-body");
    const seen = new Map<number, { ts: number; end: number }>();
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          const d = (e.target as HTMLElement).dataset;
          const part = Math.min(24, e.boundingClientRect.height);
          if (e.isIntersecting && e.intersectionRect.height >= part) {
            seen.set(Number(d.step), { ts: Number(d.ts), end: Number(d.end) });
          } else seen.delete(Number(d.step));
        }
        let from = Infinity;
        let to = -Infinity;
        for (const v of seen.values()) {
          from = Math.min(from, v.ts);
          to = Math.max(to, v.end);
        }
        const next = Number.isFinite(from) ? { from, to } : undefined;
        setView((v) => (v?.from === next?.from && v?.to === next?.to ? v : next));
      },
      { root, rootMargin: `-${headH}px 0px 0px 0px`, threshold: [0, 0.1, 0.25, 0.5, 0.75, 1] },
    );
    el.querySelectorAll("[data-step]").forEach((st) => io.observe(st));
    return () => io.disconnect();
  }, [shown, headH]);

  // The lanes the kind filters hide.
  const dim = useMemo(() => {
    const d = new Set<LaneKey>();
    if (!kinds.cmd) (["commands", "processes"] as LaneKey[]).forEach((k) => d.add(k));
    if (!kinds.files) d.add("files");
    if (!kinds.files && !kinds.flags) d.add("sensitive");
    if (!kinds.net) d.add("network");
    if (!kinds.flags) d.add("flags");
    return d;
  }, [kinds]);
  const seekTo = useCallback((ts: number) => {
    seekBase.current = pages.current.length;
    setSeek(ts);
  }, []);

  // Stable for the memoized steps: the nav function changes on every app render.
  const go = useNav();
  const goRef = useRef(go);
  goRef.current = go;
  const openHttp = useCallback((c: TimelineCall) => goRef.current("activity", { http: { day: c.day, id: c.id } }), []);
  // Block this: a deny rule for the item's file operation
  // for the item's own process; for a child, the agent's card is offered
  // first (its rules cover its commands).
  const block = useCallback(
    (it: TimelineItem) => {
      const ops = itemOps(it);
      if (ops.length === 0 || !it.detail || it.pid <= 0 || !it.session) return;
      const root = Number(session.split(":").at(-2)) || 0;
      const isRoot = it.session === session;
      const who = name || "the agent";
      const own = isRoot ? who : it.name || `process ${it.pid}`;
      goRef.current("rules", {
        block: {
          paths: [it.detail],
          ops,
          name: own,
          program: { pid: it.pid, session: it.session, name: own },
          agent: isRoot ? agent : undefined,
          parent: !isRoot && root > 0 ? { name: who, agent, program: { pid: root, session, name: name || undefined } } : undefined,
          ts: it.ts,
        },
      });
    },
    [session, name, agent],
  );

  const last = state.pages[state.pages.length - 1];
  const sealWhy = refused?.rev === lockRev ? refused.why : lock.error;
  return (
    <BlockContext.Provider value={block}>
      <div className="tl" ref={box}>
        {ready && !content && (
          <div className="tl-seal">
            <Icon.lock />
            <span className="grow">
              Conversation text is sealed — Unlock to show prompts and replies.
              {sealWhy && <span className="error small"> {sealWhy}</span>}
            </span>
            <button disabled={lock.busy} onClick={() => void lock.toggle(false)}>
              {lock.busy ? "Waiting…" : "Unlock"}
            </button>
          </div>
        )}
        <div className="tl-bar">
          <TimelineBar session={session} running={running} view={view} dim={dim} onSeek={seekTo} />
          {FILTERS.map((f) => (
            <button
              key={f.key}
              type="button"
              className={kinds[f.key] ? "toggle on" : "toggle"}
              aria-pressed={kinds[f.key]}
              title={f.title}
              onClick={() => setKinds((k) => ({ ...k, [f.key]: !k[f.key] }))}
            >
              {f.label}
            </button>
          ))}
          <label className="check" title="Hide steps with nothing shown under them">
            <input type="checkbox" checked={activeOnly} onChange={(e) => setActiveOnly(e.target.checked)} /> Only steps
            with activity
          </label>
          <span className="tb-count">
            {shown.length !== steps.length && `${fmtNum(shown.length)} of `}
            {fmtNum(steps.length)}
            {state.total > steps.length && ` / ${fmtNum(state.total)}`} {state.total === 1 ? "step" : "steps"}
          </span>
        </div>
        <ErrorLine error={error} />
        {seek !== undefined && <p className="muted small">Finding the step…</p>}
        {seekMsg && seek === undefined && <p className="muted small">{seekMsg}</p>}
        {steps.length === 0 ? (
          <p className="muted pad">{loading || !ready ? "Loading…" : `No LLM call or activity, ${range.long}.`}</p>
        ) : shown.length === 0 ? (
          <p className="muted pad">No step with activity of the selected kinds is loaded.</p>
        ) : (
          <ol className="tl-steps">
            {shown.map((s) => (
              <StepView key={s.index} step={s} kinds={kinds} target={s.index === target?.i} onHttp={openHttp} />
            ))}
          </ol>
        )}
        <MoreSentinel
          active={!!last?.next && seek === undefined}
          rev={state.gen}
          onMore={() => !busy.current && void load("more", content)}
        />
      </div>
    </BlockContext.Provider>
  );
});

/**
 * The rule op classes of a file or sensitive item. A rename names its
 * source path only (the item has no target). An open whose access the item
 * does not carry (older hosts): read and write.
 */
function itemOps(it: TimelineItem): string[] {
  const access = (it as TimelineItem & { access?: string }).access;
  if (it.op === "open" && !access) return ["read", "write"];
  return opClasses(it.op ?? "", access);
}

/** The timeline's Block this action for a file item. */
const BlockContext = createContext<((it: TimelineItem) => void) | undefined>(undefined);

/** A time of day with seconds; with the date when not today. */
function clock(ms: number): string {
  const d = new Date(ms);
  if (d.toDateString() !== new Date().toDateString()) return fmtTime(ms);
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** Time since the step's start: "+0:05", "+12:40", "+1:02:03". */
function rel(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(s / 60);
  const ss = String(s % 60).padStart(2, "0");
  if (m < 60) return `+${m}:${ss}`;
  return `+${Math.floor(m / 60)}:${String(m % 60).padStart(2, "0")}:${ss}`;
}

/** Tools that run a shell command: their input names the command a process then runs. */
const SHELL_TOOL =
  /^(bash|shell|local_shell|exec_command|run_shell_command|run_terminal_cmd|execute_command|terminal)$/i;

/** The command in a shell tool's input (JSON with command or cmd), else the input itself. */
function toolCommand(input: string): string {
  try {
    const v = JSON.parse(input) as { command?: unknown; cmd?: unknown };
    const c = v?.command ?? v?.cmd;
    if (typeof c === "string") return c;
    if (Array.isArray(c)) return c.join(" ");
  } catch {
    // not JSON
  }
  return input;
}

/**
 * Pairs each shell tool call of the step with the first command item whose
 * arguments contain its command (as is, or quoted the way Claude Code's
 * `eval '…'` quotes it). Indexes into call.tools and step.items.
 */
function matchTools(step: TimelineStep): { tool: Map<number, number>; item: Set<number> } {
  const tool = new Map<number, number>();
  const item = new Set<number>();
  (step.call?.tools ?? []).forEach((t, ti) => {
    if (!SHELL_TOOL.test(t.name)) return;
    const cmd = toolCommand(t.input).trim().slice(0, 300);
    if (cmd.length < 2) return;
    const forms = [cmd, cmd.replace(/'/g, `'\\''`)];
    const hit = (it: TimelineItem, i: number) =>
      it.kind === "command" && !item.has(i) && forms.some((f) => it.detail.includes(f));
    let at = step.items.findIndex((it, i) => it.command === true && hit(it, i));
    if (at < 0) at = step.items.findIndex(hit);
    if (at >= 0) {
      tool.set(ti, at);
      item.add(at);
    }
  });
  return { tool, item };
}

const StepView = memo(function StepView({
  step,
  kinds,
  target,
  onHttp,
}: {
  step: TimelineStep;
  kinds: Kinds;
  target: boolean;
  onHttp: (c: TimelineCall) => void;
}) {
  const match = useMemo(() => matchTools(step), [step]);
  const view = useMemo(() => {
    // A sensitive read is listed once: its sensitive_read flag repeats it.
    const sens = new Set(step.items.filter((i) => i.kind === "sensitive").map((i) => `${i.session}\0${i.detail}`));
    const items: [TimelineItem, number][] = [];
    step.items.forEach((it, i) => {
      if (!itemShown(it, kinds)) return;
      if (it.kind === "flag" && it.op === "sensitive_read" && sens.has(`${it.session}\0${it.detail}`)) return;
      items.push([it, i]);
    });
    return { items, folds: step.folds.filter((f) => foldShown(f, kinds)) };
  }, [step, kinds]);
  const c = step.call;
  return (
    <li
      className={["tl-step", c ? "" : "zero", target ? "target" : ""].join(" ").trim()}
      data-step={step.index}
      data-ts={step.ts}
      data-end={step.end_ts}
    >
      <div className="tl-head">
        <span className="tl-dot" />
        {c ? (
          <>
            <span className="tl-num">#{step.index}</span>
            <span className="tl-clock" title={fmtTime(step.ts)}>
              {clock(step.ts)}
            </span>
            <span className="tl-model" title={[c.provider, c.conversation_id].filter(Boolean).join(" · ")}>
              {c.model || c.provider || "LLM call"}
            </span>
            <span
              className="tl-tokens"
              title={tokensTitle(c.input_tokens, c.output_tokens, c.cache_read_tokens, c.cache_write_tokens)}
            >
              {fmtCompact(c.input_tokens)} in
              {c.cache_read_tokens > 0 && ` (${fmtCompact(c.cache_read_tokens)} cached)`} · {fmtCompact(c.output_tokens)} out
            </span>
            {(c.tool_names ?? []).map((t, i) => (
              <span key={`${i}/${t}`} className="tag tl-tool-tag">
                {t}
              </span>
            ))}
            {c.flag_level > 0 && (
              <Badge tone={c.flag_level > 1 ? "red" : "amber"} title={`Flag level ${c.flag_level}`}>
                {c.flag_rule_label || `Flag ${c.flag_level}`}
              </Badge>
            )}
            <span className="grow" />
            {step.end_ts > step.ts && <span className="muted small tnum">{fmtDuration(step.end_ts - step.ts)}</span>}
            <button
              className="link"
              onClick={() => onHttp(c)}
              title={`${c.name} ${c.pid}: the request and reply in Activity`}
            >
              HTTP call
            </button>
          </>
        ) : (
          <>
            <span className="tl-first">Before the first LLM call</span>
            <span className="tl-clock" title={fmtTime(step.ts)}>
              {clock(step.ts)}
            </span>
          </>
        )}
      </div>
      {c && (c.prompt || c.reply || (c.tools?.length ?? 0) > 0) && (
        <CallContent call={c} match={match.tool} items={step.items} />
      )}
      {(view.items.length > 0 || view.folds.length > 0 || step.more > 0) && (
        <div className="tl-items">
          {view.items.map(([it, i]) => (
            <ItemRow key={i} it={it} base={step.ts} matched={match.item.has(i)} />
          ))}
          {view.folds.map((f, i) => (
            <FoldRow key={`f${i}`} f={f} base={step.ts} />
          ))}
          {step.more > 0 && (
            <div className="tl-more muted small">
              {fmtNum(step.more)} more {step.more === 1 ? "item" : "items"} in this step not listed
            </div>
          )}
        </div>
      )}
    </li>
  );
});

/** A long text cut to its first lines, with a toggle. */
function Clamp({ label, text, mono }: { label: ReactNode; text: string; mono?: boolean }) {
  const [open, setOpen] = useState(false);
  const long = text.length > 280 || text.split("\n", 4).length > 3;
  return (
    <>
      <div className="tl-text-head">
        <span className="tl-label">{label}</span>
        {long && (
          <button className="link" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
            {open ? "Show less" : "Show all"}
          </button>
        )}
      </div>
      <div className={[mono ? "tl-body mono" : "tl-body", open || !long ? "" : "clamp"].join(" ").trim()}>{text}</div>
    </>
  );
}

function CallContent({
  call,
  match,
  items,
}: {
  call: TimelineCall;
  match: Map<number, number>;
  items: TimelineItem[];
}) {
  return (
    <div className="tl-content">
      {call.prompt && (
        <div className="tl-text prompt">
          <Clamp label="Prompt" text={call.prompt} />
        </div>
      )}
      {call.reply && (
        <div className="tl-text">
          <Clamp label="Reply" text={call.reply} />
        </div>
      )}
      {(call.tools ?? []).map((t, i) => {
        const at = match.get(i);
        const ran = at !== undefined ? items[at] : undefined;
        const head = (
          <>
            <span className="tag tl-tool-tag">{t.name}</span>
            {ran && (
              <span className="tl-ran" title={ran.detail}>
                ran as {ran.name} <span className="pid">{ran.pid}</span>
              </span>
            )}
          </>
        );
        return (
          <div key={i} className={ran ? "tl-text tl-call matched" : "tl-text tl-call"}>
            {t.input ? <Clamp label={head} text={t.input} mono /> : <div className="tl-text-head">{head}</div>}
            {t.result && (
              <details>
                <summary>Result</summary>
                <div className="tl-body mono">{t.result}</div>
              </details>
            )}
          </div>
        );
      })}
    </div>
  );
}

const KIND: Record<TimelineItem["kind"], { icon: () => ReactNode; label: string; tone?: string }> = {
  command: { icon: Icon.command, label: "Process started" },
  exit: { icon: Icon.exit, label: "Process exited" },
  file: { icon: Icon.file, label: "File changed" },
  sensitive: { icon: Icon.key, label: "Sensitive read", tone: "red" },
  connect: { icon: Icon.connect, label: "Connection" },
  flag: { icon: Icon.flag, label: "Flag", tone: "amber" },
};

function ResultBadge({ r }: { r?: string }) {
  if (!r || r === "observe") return null;
  return <Badge tone={r === "would_deny" ? "amber" : "red"}>{r.replace(/_/g, " ")}</Badge>;
}

const ItemRow = memo(function ItemRow({ it, base, matched }: { it: TimelineItem; base: number; matched: boolean }) {
  const block = useContext(BlockContext);
  const k = KIND[it.kind] ?? { icon: Icon.fold, label: it.kind };
  const flag = it.kind === "flag" && it.op ? FLAG[it.op as keyof typeof FLAG] : undefined;
  const tone = flag?.tone ?? k.tone;
  let detail: ReactNode;
  switch (it.kind) {
    case "command":
      detail = <span className="tl-args">{it.detail}</span>;
      break;
    case "exit":
      detail = <span className="muted">exited</span>;
      break;
    case "file":
    case "sensitive":
      detail = (
        <>
          {it.op && <span className="tl-op">{it.op}</span>}
          <span className="tl-path">{it.detail}</span>
        </>
      );
      break;
    case "flag":
      detail = (
        <>
          <Badge tone={flag?.tone ?? "amber"}>{flag?.label ?? it.op ?? "Flag"}</Badge>
          <span className="tl-path">{it.detail}</span>
        </>
      );
      break;
    default:
      detail = <span className="tl-path">{it.detail}</span>;
  }
  const cls = ["tl-item", tone ? `t-${tone}` : "", matched ? "matched" : ""].join(" ").trim();
  return (
    <div className={cls} title={`${k.label} · ${fmtTime(it.ts)}\n${it.detail}`}>
      <span className="tl-icon" aria-label={k.label}>
        {k.icon()}
      </span>
      <span className="tl-rel" title={fmtTime(it.ts)}>
        {rel(it.ts - base)}
      </span>
      <span className="tl-proc">
        {it.name} <span className="pid">{it.pid}</span>
      </span>
      <span className="tl-detail">
        {detail}
        {it.command && (
          <span className="tag cmd" title="A command the agent ran for you">
            command
          </span>
        )}
        {it.own && <span className="tag">own</span>}
        <ResultBadge r={it.result} />
        {block && (it.kind === "file" || it.kind === "sensitive") && itemOps(it).length > 0 && (
          <button className="link tl-block" title="Open Rules with a draft rule that denies this (nothing is saved until Save)" onClick={() => block(it)}>
            Block this
          </button>
        )}
      </span>
    </div>
  );
});

const FOLD_UNIT: Record<TimelineFold["kind"], string> = { file: "files", own: "files", connect: "connections" };

const FoldRow = memo(function FoldRow({ f, base }: { f: TimelineFold; base: number }) {
  return (
    <div
      className="tl-item tl-fold"
      title={`${fmtNum(f.count)} ${FOLD_UNIT[f.kind]}, ${fmtTime(f.first_ts)} to ${fmtTime(f.last_ts)}`}
    >
      <span className="tl-icon" aria-hidden="true">
        {f.kind === "connect" ? <Icon.connect /> : <Icon.fold />}
      </span>
      <span className="tl-rel">{rel(f.first_ts - base)}</span>
      <span className="tl-detail tl-fold-text">
        {f.kind === "own" && <span className="tag">agent's own files</span>}
        {f.summary}
      </span>
    </div>
  );
});
