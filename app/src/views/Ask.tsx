import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { ai, api, ApiError, type AIConfig, type HistoryTurn, type RunLine } from "../api/client";
import type { AIRun, AIThread, AIThreadRuns, Page, Settings } from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, useLoad, useNav, type Focus } from "../hooks";
import { Icon } from "../icons";
import { UNLOCK_PROMPT } from "../util";
import { AICalls } from "./AICalls";
import { answerText, AssistantTurn, Spinner, UserTurn, type Live } from "./AskTurn";
import "./ask.css";

/**
 * Ask: a chat with the AI analysis, as in Claude Desktop. A
 * chat is a thread of runs; a follow-up gets the earlier answers. The AI
 * call log opens from the chat's header. focus: a run (opens its chat,
 * scrolled to it), or { tab: "calls" } for the call log.
 */
export function Ask({ focus }: { focus?: Focus }) {
  const [calls, setCalls] = useState(!!focus && "tab" in focus && focus.tab === "calls");
  // A run opened from the call log: in place, so the chat is not mounted again.
  const [openRun, setOpenRun] = useState<{ run: number; n: number }>();
  const openFromLog = (run: number) => {
    setCalls(false);
    setOpenRun((o) => ({ run, n: (o?.n ?? 0) + 1 }));
  };
  return (
    <>
      {/* The chat stays mounted under the call log: a run going on keeps its steps. */}
      <Chat
        focusRun={focus && "run" in focus ? focus.run : undefined}
        openRun={openRun}
        onCalls={() => setCalls(true)}
        hidden={calls}
      />
      {calls && (
        <section className="fill">
          <div className="tb">
            <button onClick={() => setCalls(false)}>← Back to the chat</button>
            <span className="tb-scope">AI call log: every request of the greywatch-ai helper</span>
          </div>
          <AICalls onOpenRun={openFromLog} />
        </section>
      )}
    </>
  );
}

/** One question and its answer in the open chat. */
type Turn = {
  key: string;
  /** The run, once the helper created it. */
  id?: number;
  prompt: string;
  /** The stored run (prompt, steps, result). */
  run?: AIRun;
  /** The helper is creating the run. */
  starting?: boolean;
  /** The run could not be created. */
  startError?: ApiError;
  /** The stored run could not be read (locked: the unlock was refused). */
  loadError?: ApiError;
  /** The run has content access: its answer is read only on the user's action. */
  sealed?: boolean;
  /** What the follow-up's context left out. */
  note?: string;
};

const SUGGESTIONS = [
  "Which programs sent data to new domains this week?",
  "Did any agent read my SSH keys today?",
  "What did Claude Code change in the last hour?",
  "Summarize network activity by app today",
];

/** Follow-up context budgets (the runner keeps its own). */
const HISTORY_TURNS = 10;
const HISTORY_BYTES = 24 * 1024;

const DROPPED_NOTE = "Earlier answers with content were not sent.";

const running = (status?: string) => status === "running" || status === "queued";

function stored(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function store(key: string, v: string) {
  try {
    localStorage.setItem(key, v);
  } catch {
    // Not kept: the default comes back next time.
  }
}

const turnOf = (r: AIRun): Turn => ({ key: `r${r.id}`, id: r.id, prompt: r.prompt, run: r, sealed: r.sealed });

/** s cut to n code points (never half a surrogate pair). */
function cut(s: string, n: number): string {
  if (s.length <= n) return s;
  const cps = Array.from(s);
  return cps.length <= n ? s : cps.slice(0, n).join("");
}

/** A newer first page of the chat list, merged with the pages loaded after it. */
function mergeFirst(s: { items: AIThread[]; next?: string }, p: Page<AIThread>): { items: AIThread[]; next?: string } {
  if (!p.next || p.items.length === 0) return { items: p.items, next: p.next || undefined };
  const ids = new Set(p.items.map((t) => t.id));
  const edge = p.items[p.items.length - 1].last_run;
  const rest = s.items.filter((t) => !ids.has(t.id) && t.last_run < edge);
  return { items: [...p.items, ...rest], next: rest.length > 0 ? s.next : p.next };
}

const utf8 = new TextEncoder();

/**
 * The context of a follow-up: the earlier answered turns asked in the app,
 * oldest first, the newest that fit. A run without content gets no turn of
 * a run with content; a sealed answer not opened yet is not sent either
 * (dropped counts both). The helper takes the text of a turn without
 * content from the API, not from here.
 */
function historyOf(turns: Turn[], allowContent: boolean): { history: HistoryTurn[]; dropped: number } {
  let dropped = 0;
  const all: HistoryTurn[] = [];
  for (const t of turns) {
    const r = t.run;
    if (t.id === undefined) continue;
    const sealed = r?.sealed ?? t.sealed;
    if (sealed && (!allowContent || !r?.result) && (r ? r.status === "succeeded" : !t.startError)) {
      dropped++;
      continue;
    }
    if (!r || r.status !== "succeeded" || !r.result || r.trigger !== "app") continue;
    all.push({ run_id: t.id, prompt: cut(r.prompt || t.prompt, 4000), answer: cut(answerText(r), 8000) });
  }
  const history: HistoryTurn[] = [];
  let size = 0;
  for (let i = all.length - 1; i >= 0 && history.length < HISTORY_TURNS; i--) {
    const n = utf8.encode(all[i].prompt).length + utf8.encode(all[i].answer).length;
    if (size + n > HISTORY_BYTES) break;
    size += n;
    history.unshift(all[i]);
  }
  return { history, dropped };
}

/** The chat list's day groups: Today, Yesterday, Previous 7 days, then by month. */
function groupOf(ms: number, now: Date): string {
  const day = (n: number) => new Date(now.getFullYear(), now.getMonth(), now.getDate() - n).getTime();
  if (ms >= day(0)) return "Today";
  if (ms >= day(1)) return "Yesterday";
  if (ms >= day(7)) return "Previous 7 days";
  return new Date(ms).toLocaleDateString(undefined, { month: "long", year: "numeric" });
}

function Chat({
  focusRun,
  openRun,
  onCalls,
  hidden,
}: {
  focusRun?: number;
  openRun?: { run: number; n: number };
  onCalls: () => void;
  hidden: boolean;
}) {
  const go = useNav();
  const settings = useLoad(() => api.get<Settings>("/v1/settings"), []);
  const cfg = useLoad<AIConfig>(() => ai.config(), []);
  const models = useLoad<string[] | undefined>(
    () => (cfg.data?.base_url ? ai.models() : Promise.resolve(undefined)),
    [cfg.data?.base_url],
  );
  const [model, setModel] = useState("");
  const [content, setContent] = useState(false);
  const [side, setSide] = useState(() => stored("ask.chats") !== "closed");
  const [threads, setThreads] = useState<{ items: AIThread[]; next?: string }>({ items: [] });
  const [listErr, setListErr] = useState<ApiError>();
  const [current, setCurrent] = useState<number>();
  const [turns, setTurns] = useState<Turn[]>([]);
  const [chatErr, setChatErr] = useState<ApiError>();
  const [loadingChat, setLoadingChat] = useState(false);
  const [lives, setLives] = useState<Record<number, Live>>({});
  // Titles of chats whose first run is sealed, once opened.
  const [titles, setTitles] = useState<Record<number, string>>({});
  const [draft, setDraft] = useState("");
  const [stopErr, setStopErr] = useState<ApiError>();
  const [chatNote, setChatNote] = useState("");
  // The content switch a loaded chat asks for, set once Settings are known.
  const [wantContent, setWantContent] = useState<boolean>();
  // Bumped when another chat is shown: answers for the old one are dropped.
  const view = useRef(0);
  // Helper lines arrive after this view is gone (another page): no reads then.
  const mounted = useRef(true);
  const listSeq = useRef(0);
  const moreSeq = useRef(0);
  const keySeq = useRef(0);
  const scroller = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const stick = useRef(true);
  const scrollTo = useRef<number | undefined>(undefined);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (cfg.data && !model) setModel(cfg.data.model);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cfg.data]);

  // A chat that used content goes on with content, when Settings allow it.
  useEffect(() => {
    if (wantContent === undefined || !settings.data) return;
    setContent(wantContent && settings.data.ai_content);
    setWantContent(undefined);
  }, [wantContent, settings.data]);

  /** Refreshes the first page of the chat list; pages loaded after it stay. */
  const loadThreads = useCallback(async () => {
    if (!mounted.current) return;
    const id = ++listSeq.current;
    try {
      const p = await api.get<Page<AIThread>>("/v1/ai/threads", { limit: 50 });
      if (id !== listSeq.current || !mounted.current) return;
      setThreads((s) => mergeFirst(s, p));
      setListErr(undefined);
    } catch (e) {
      if (id === listSeq.current) setListErr(asApiError(e));
    }
  }, []);

  const loadMore = async (after: string) => {
    const id = ++moreSeq.current;
    try {
      const p = await api.get<Page<AIThread>>("/v1/ai/threads", { limit: 50, after });
      if (id !== moreSeq.current || !mounted.current) return;
      setThreads((s) => {
        const ids = new Set(s.items.map((t) => t.id));
        return { items: [...s.items, ...p.items.filter((t) => !ids.has(t.id))], next: p.next || undefined };
      });
      setListErr(undefined);
    } catch (e) {
      if (id === moreSeq.current) setListErr(asApiError(e));
    }
  };

  const learnTitle = (r: AIRun) => {
    const title = r.result?.title;
    if (r.sealed && r.thread_id === r.id && title) setTitles((m) => ({ ...m, [r.id]: title }));
  };

  /** Shows a chat (a run id of it; undefined: a new chat), scrolled to scrollRun. */
  const openChat = async (id: number | undefined, scrollRun?: number) => {
    const v = ++view.current;
    setCurrent(id);
    setTurns([]);
    setChatErr(undefined);
    setStopErr(undefined);
    setChatNote("");
    setWantContent(undefined);
    stick.current = scrollRun === undefined;
    scrollTo.current = scrollRun;
    if (id === undefined) {
      setLoadingChat(false);
      setContent(false);
      input.current?.focus();
      return;
    }
    setLoadingChat(true);
    try {
      const th = await api.get<AIThreadRuns>(`/v1/ai/threads/${id}`);
      if (v !== view.current) return;
      setCurrent(th.id);
      setTurns(th.runs.map(turnOf));
      if (th.runs.length > 0) learnTitle(th.runs[0]);
      setWantContent(!!th.runs[th.runs.length - 1]?.sealed);
      if (scrollRun !== undefined && !th.runs.some((r) => r.id === scrollRun)) {
        scrollTo.current = undefined;
        stick.current = true;
        setChatNote(`Run ${scrollRun} is not among the ${th.runs.length} newest runs of this chat.`);
      }
    } catch (e) {
      if (v === view.current) setChatErr(asApiError(e));
    } finally {
      if (v === view.current) setLoadingChat(false);
    }
  };

  /**
   * Re-reads one run of the open chat (its answer, when it ended). A sealed
   * run's read can ask for the unlock: only on the user's action.
   */
  const refreshRun = useCallback(async (id: number) => {
    if (!mounted.current) return;
    const v = view.current;
    try {
      const r = await api.get<AIRun>(`/v1/ai/runs/${id}`);
      if (v !== view.current || !mounted.current) return;
      setTurns((ts) => ts.map((t) => (t.id === id ? { ...t, run: r, prompt: r.prompt || t.prompt, loadError: undefined } : t)));
      learnTitle(r);
    } catch (e) {
      if (v === view.current) setTurns((ts) => ts.map((t) => (t.id === id ? { ...t, loadError: asApiError(e) } : t)));
    }
  }, []);

  useEffect(() => {
    void loadThreads();
    if (focusRun) void openChat(focusRun, focusRun);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    if (openRun) void openChat(openRun.run, openRun.run);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openRun?.n]);

  // A run this app did not start (a terminal's greywatch-ai run) or one
  // from before the app opened: poll it, unless sealed (each read of a
  // sealed run may ask for the unlock; Reload reads it).
  useEffect(() => {
    const t = turns.find((t) => t.id !== undefined && !lives[t.id] && t.run && !t.run.sealed && running(t.run.status));
    if (!t) return;
    const h = setTimeout(() => void refreshRun(t.id!), 3000);
    return () => clearTimeout(h);
  }, [turns, lives, refreshRun]);
  useEffect(() => {
    if (!threads.items.some((t) => running(t.status))) return;
    const h = setTimeout(() => void loadThreads(), 5000);
    return () => clearTimeout(h);
  }, [threads, loadThreads]);

  // Follow the newest turn unless the user scrolled up; a run link scrolls to its turn.
  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    if (scrollTo.current !== undefined) {
      const t = el.querySelector(`[data-run="${scrollTo.current}"]`);
      if (t) {
        t.scrollIntoView({ block: "start" });
        scrollTo.current = undefined;
      }
      return;
    }
    if (stick.current) el.scrollTop = el.scrollHeight;
  }, [turns, lives]);

  const isRunning = (t: Turn) =>
    !!t.starting || (t.id !== undefined && (lives[t.id] ? !lives[t.id].done : running(t.run?.status)));
  const busy = turns.find(isRunning);
  const contentOk = !!settings.data?.ai_content;
  const allowContent = content && contentOk;

  const send = async (text: string, replace?: string) => {
    const prompt = text.trim();
    if (!prompt || !model || busy) return;
    const { history, dropped } = historyOf(
      turns.filter((t) => t.key !== replace),
      allowContent,
    );
    // Any run of the chat names it; the newest is there even when retention
    // removed the first one.
    const lastRun = [...turns].reverse().find((t) => t.id !== undefined)?.id;
    const thread = current === undefined ? undefined : (lastRun ?? current);
    const key = `n${++keySeq.current}`;
    const v = view.current;
    const sealed = allowContent;
    setTurns((ts) => [
      ...ts.filter((t) => t.key !== replace),
      { key, prompt, starting: true, sealed, note: dropped > 0 ? DROPPED_NOTE : undefined },
    ]);
    if (!replace) setDraft("");
    setStopErr(undefined);
    stick.current = true;
    let runId: number | undefined;
    const onLine = (l: RunLine) => {
      if (l.type === "run") {
        const id = l.id;
        runId = id;
        setLives((m) => ({ ...m, [id]: { steps: [] } }));
        if (view.current === v) {
          setTurns((ts) => ts.map((t) => (t.key === key ? { ...t, id, starting: false } : t)));
          if (thread === undefined) setCurrent(id);
        }
        void loadThreads();
      } else if (l.type === "step" && runId !== undefined) {
        const id = runId;
        setLives((m) => ({ ...m, [id]: { ...m[id], steps: [...(m[id]?.steps ?? []), l.event] } }));
      } else if (l.type === "done" && runId !== undefined) {
        const id = runId;
        setLives((m) => ({ ...m, [id]: { steps: m[id]?.steps ?? [], done: { status: l.status, error: l.error } } }));
        void loadThreads();
        // Only while this chat is shown; a sealed answer waits for "Show answer".
        if (mounted.current && view.current === v && !sealed) void refreshRun(id);
      }
    };
    try {
      await ai.run(prompt, model, allowContent, onLine, thread !== undefined ? { thread, history } : undefined);
    } catch (e) {
      if (mounted.current && view.current === v) {
        setTurns((ts) => ts.map((t) => (t.key === key ? { ...t, starting: false, startError: asApiError(e) } : t)));
      }
    }
  };

  const stop = async () => {
    if (busy?.id === undefined) return;
    try {
      await ai.cancel(busy.id);
      setStopErr(undefined);
      if (!lives[busy.id] && !busy.sealed) void refreshRun(busy.id);
    } catch (e) {
      setStopErr(asApiError(e));
    }
  };

  const toggleSide = () =>
    setSide((s) => {
      store("ask.chats", s ? "closed" : "open");
      return !s;
    });

  const thread = threads.items.find((t) => t.id === current);
  const first = turns[0]?.run;
  const title =
    current === undefined
      ? "New chat"
      : titles[current] ||
        thread?.title ||
        first?.result?.title ||
        turns[0]?.prompt ||
        thread?.prompt ||
        (thread?.sealed ? "Sealed chat" : "Chat");

  // In place of the composer: why there is none.
  let blocked: ReactNode;
  if (settings.error) blocked = <ErrorLine error={settings.error} />;
  else if (settings.data && !settings.data.ai_access) {
    blocked = (
      <p className="note">
        AI access is off. Turn it on in <button onClick={() => go("settings", { tab: "ai" })}>Settings</button> → AI, and set the model
        server there.
      </p>
    );
  } else if (cfg.error) blocked = <ErrorLine error={cfg.error} />;
  else if (cfg.data && !cfg.data.base_url) {
    blocked = (
      <p className="note">
        No model server yet. Set its base URL and a model in <button onClick={() => go("settings", { tab: "ai" })}>Settings</button> →
        AI.
      </p>
    );
  }
  const ready = !!settings.data && !!cfg.data;

  const composer = blocked ?? (
    <Composer
      inputRef={input}
      value={draft}
      setValue={setDraft}
      onSend={() => void send(draft)}
      onStop={() => void stop()}
      busy={!!busy}
      canStop={busy?.id !== undefined}
      disabled={!ready || loadingChat}
      model={model}
      setModel={setModel}
      models={models.data}
      modelsError={models.error}
      content={allowContent}
      setContent={setContent}
      contentOk={contentOk}
      baseURL={cfg.data?.base_url ?? ""}
      autoFocus={!focusRun}
    />
  );

  const empty = current === undefined && turns.length === 0;
  return (
    <section className="ask" hidden={hidden}>
      {side && (
        <ChatList
          threads={threads}
          error={listErr}
          current={current}
          titles={titles}
          lives={lives}
          onNew={() => void openChat(undefined)}
          onOpen={(id) => void openChat(id)}
          onMore={() => threads.next && void loadMore(threads.next)}
        />
      )}
      <div className="ask-main">
        <div className="ask-head">
          <button className="icon-btn" onClick={toggleSide} title={side ? "Hide the chats" : "Show the chats"}>
            <Icon.sidebar />
          </button>
          {!side && (
            <button className="icon-btn" onClick={() => void openChat(undefined)} title="New chat">
              <PlusIcon />
            </button>
          )}
          <span className="ask-head-title" title={typeof title === "string" ? title : undefined}>
            {title}
          </span>
          <button className="link" onClick={onCalls} title="Every request of the greywatch-ai helper">
            AI call log
          </button>
        </div>
        <div
          className="ask-scroll"
          ref={scroller}
          onScroll={(e) => {
            const el = e.currentTarget;
            stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
          }}
        >
          {empty ? (
            <div className="ask-col ask-empty">
              <h2 className="ask-hello">What do you want to know?</h2>
              {composer}
              {!blocked && (
                <div className="ask-suggest">
                  {SUGGESTIONS.map((s) => (
                    <button
                      key={s}
                      className="ask-chip"
                      onClick={() => {
                        setDraft(s);
                        input.current?.focus();
                      }}
                    >
                      {s}
                    </button>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <div className="ask-col">
              {loadingChat && (
                <p className="muted ask-loading">
                  <Spinner /> Loading the chat…
                </p>
              )}
              {chatErr && (
                <div className="ask-locked">
                  {chatErr.locked ? (
                    <p>This chat has answers that used content. To open it, confirm with {UNLOCK_PROMPT}.</p>
                  ) : (
                    <ErrorLine error={chatErr} />
                  )}
                  <button onClick={() => void openChat(current)}>{chatErr.locked ? "Open" : "Retry"}</button>
                </div>
              )}
              {chatNote && <p className="muted small ask-chat-note">{chatNote}</p>}
              {turns.map((t) => (
                <div className="ask-turn" key={t.key} data-run={t.id}>
                  <UserTurn text={t.prompt || (t.run?.sealed ? "(sealed)" : "")} note={t.note} />
                  <AssistantTurn
                    run={t.run}
                    live={t.id !== undefined ? lives[t.id] : undefined}
                    starting={t.starting}
                    startError={t.startError}
                    onRetry={busy || blocked ? undefined : () => void send(t.prompt, t.startError ? t.key : undefined)}
                    onReload={t.id !== undefined ? () => void refreshRun(t.id!) : undefined}
                    onShow={t.sealed && t.id !== undefined && !t.loadError ? () => void refreshRun(t.id!) : undefined}
                    waiting={!t.loadError}
                  />
                  {t.loadError && t.id !== undefined && (
                    <div className="ask-stopped">
                      <ErrorLine error={t.loadError} />
                      <button onClick={() => void refreshRun(t.id!)}>{t.loadError.locked ? "Unlock" : "Retry"}</button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
        {!empty && !chatErr && (
          <div className="ask-bottom">
            <div className="ask-col">
              <ErrorLine error={stopErr} />
              {composer}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

/** The chats, newest first, grouped by day; New chat on top. */
function ChatList({
  threads,
  error,
  current,
  titles,
  lives,
  onNew,
  onOpen,
  onMore,
}: {
  threads: { items: AIThread[]; next?: string };
  error?: ApiError;
  current?: number;
  titles: Record<number, string>;
  lives: Record<number, Live>;
  onNew: () => void;
  onOpen: (id: number) => void;
  onMore: () => void;
}) {
  const now = new Date();
  const groups: { label: string; items: AIThread[] }[] = [];
  for (const t of threads.items) {
    const label = groupOf(t.updated, now);
    const g = groups[groups.length - 1];
    if (g?.label === label) g.items.push(t);
    else groups.push({ label, items: [t] });
  }
  return (
    <aside className="ask-side">
      <button className="ask-new" onClick={onNew}>
        <PlusIcon /> New chat
      </button>
      <div className="ask-list">
        <ErrorLine error={error} />
        {groups.map((g) => (
          <div key={g.label}>
            <div className="ask-group">{g.label}</div>
            {g.items.map((t) => {
              const live = lives[t.last_run];
              const on = live ? !live.done : running(t.status);
              const own = titles[t.id] || t.title;
              const name = own || (t.sealed ? "Sealed chat" : t.prompt || `Chat ${t.id}`);
              return (
                <button
                  key={t.id}
                  className={t.id === current ? "ask-item on" : "ask-item"}
                  onClick={() => onOpen(t.id)}
                  title={t.sealed_runs > 0 ? `${name} (has answers with content: opening it asks for the unlock)` : name}
                >
                  <span className={own || !t.sealed ? "ask-item-title" : "ask-item-title muted"}>
                    {own || (t.sealed ? "Sealed chat" : t.prompt || `Chat ${t.id}`)}
                  </span>
                  {on && <Spinner />}
                </button>
              );
            })}
          </div>
        ))}
        {threads.items.length === 0 && !error && <p className="muted small ask-none">No chats yet.</p>}
        {threads.next && (
          <button className="link ask-more" onClick={onMore}>
            Load more
          </button>
        )}
      </div>
    </aside>
  );
}

/** The message box: Enter sends, Shift+Enter is a new line; model and content below. */
function Composer({
  inputRef,
  value,
  setValue,
  onSend,
  onStop,
  busy,
  canStop,
  disabled,
  model,
  setModel,
  models,
  modelsError,
  content,
  setContent,
  contentOk,
  baseURL,
  autoFocus,
}: {
  inputRef: RefObject<HTMLTextAreaElement | null>;
  value: string;
  setValue: (v: string) => void;
  onSend: () => void;
  onStop: () => void;
  busy: boolean;
  canStop: boolean;
  disabled: boolean;
  model: string;
  setModel: (m: string) => void;
  models?: string[];
  modelsError?: ApiError;
  content: boolean;
  setContent: (on: boolean) => void;
  contentOk: boolean;
  baseURL: string;
  autoFocus: boolean;
}) {
  // Grow with the text, up to the CSS max-height.
  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight}px`;
  }, [value, inputRef]);

  const list = [...(models ?? [])];
  if (model && !list.includes(model)) list.unshift(model);
  const canSend = !disabled && !busy && !!value.trim() && !!model;
  let host = baseURL;
  try {
    host = new URL(baseURL).host || baseURL;
  } catch {
    // Shown as set.
  }

  return (
    <form
      className="ask-composer-wrap"
      onSubmit={(e) => {
        e.preventDefault();
        if (canSend) onSend();
      }}
    >
      <div className="ask-composer">
        <textarea
          ref={inputRef}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => {
            // IME: Enter that ends a composition does not send.
            if (e.key !== "Enter" || e.shiftKey || e.nativeEvent.isComposing || e.keyCode === 229) return;
            e.preventDefault();
            if (canSend) onSend();
          }}
          placeholder="Ask about your activity…"
          rows={1}
          spellCheck
          autoFocus={autoFocus}
          aria-label="Your question"
        />
        <div className="ask-foot">
          {list.length > 0 ? (
            <select value={model} onChange={(e) => setModel(e.target.value)} title="Model" aria-label="Model">
              {list.map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          ) : (
            <input
              value={model}
              onChange={(e) => setModel(e.target.value)}
              placeholder="Model"
              aria-label="Model"
              spellCheck={false}
            />
          )}
          <button
            type="button"
            className={content ? "ask-pill on" : "ask-pill"}
            aria-pressed={content}
            disabled={!contentOk}
            onClick={() => setContent(!content)}
            title={
              contentOk
                ? "Let the model read HTTP bodies and conversation text. The answer is sealed; reads ask for " +
                  UNLOCK_PROMPT +
                  "."
                : "Turn on “Let AI read content” in Settings → AI first"
            }
          >
            Allow content
          </button>
          {modelsError && (
            <span className="muted small" title={modelsError.message}>
              Model list failed
            </span>
          )}
          {busy ? (
            <button type="button" className="ask-send stop" onClick={onStop} disabled={!canStop} title="Stop" aria-label="Stop">
              <StopIcon />
            </button>
          ) : (
            <button type="submit" className="ask-send" disabled={!canSend} title="Send (Enter)" aria-label="Send">
              <ArrowIcon />
            </button>
          )}
        </div>
      </div>
      <p className="muted ask-disclose">
        The model at {host} gets what its tools read: {content ? "metadata and content" : "metadata only"}.
      </p>
    </form>
  );
}

function PlusIcon() {
  return (
    <svg className="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true">
      <path d="M8 3v10M3 8h10" />
    </svg>
  );
}

function ArrowIcon() {
  return (
    <svg className="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M8 13V3M3.5 7.5 8 3l4.5 4.5" />
    </svg>
  );
}

function StopIcon() {
  return (
    <svg className="icon" width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <rect x="1.5" y="1.5" width="9" height="9" rx="1.5" fill="currentColor" />
    </svg>
  );
}
