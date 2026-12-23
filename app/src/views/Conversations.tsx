import { useMemo, useState, type ReactNode } from "react";
import { api, ApiError } from "../api/client";
import type { ConversationSummary } from "../api/sessions";
import type { Call, Page, SearchHit } from "../api/types";
import { ErrorLine, Pre } from "../components";
import { asApiError, useLiveEvery, useLoad } from "../hooks";
import { useRange } from "../range";
import { Badge, countText, DataTable, Drawer, Num, SearchField, type Col } from "../ui";
import { fmtNum, fmtTime, UNLOCK_PROMPT } from "../util";

function cols(onSession: (session: string) => void): Col<ConversationSummary>[] {
  return [
    { id: "last", label: "Last", className: "nowrap", render: (c) => fmtTime(c.last) },
    {
      id: "app",
      label: "Agent",
      render: (c) =>
        c.agent_session && (
          <button
            className="link"
            title="Open the agent session this conversation came from"
            onClick={(e) => {
              e.stopPropagation();
              onSession(c.agent_session);
            }}
          >
            session
          </button>
        ),
    },
    {
      id: "model",
      label: "Model",
      render: (c) => (
        <>
          {c.provider} <span className="muted">{c.model}</span>
        </>
      ),
    },
    { id: "calls", label: "Calls", num: true, render: (c) => <Num n={c.calls} /> },
    { id: "in", label: "Tokens in", num: true, render: (c) => <Num n={c.input_tokens} /> },
    {
      id: "cached",
      label: "Cached",
      num: true,
      title: "Input tokens the provider served from its prompt cache (part of Tokens in)",
      render: (c) => <Num n={c.cache_read_tokens} />,
    },
    { id: "out", label: "Tokens out", num: true, render: (c) => <Num n={c.output_tokens} /> },
    {
      id: "flag",
      label: "Flag",
      render: (c) => (c.max_flag_level > 0 ? <Badge tone={c.max_flag_level > 1 ? "red" : "amber"}>level {c.max_flag_level}</Badge> : null),
    },
  ];
}

/**
 * The AI conversations list (Agent Sessions → Conversations).
 * lead: the page's tabs; selected: the open conversation; a "session" link
 * opens the agent session a conversation came from.
 */
export function Conversations({
  lead,
  selected,
  onOpen,
  onSession,
}: {
  lead?: ReactNode;
  selected?: string;
  onOpen: (id: string) => void;
  onSession: (session: string) => void;
}) {
  const range = useRange();
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<SearchHit[]>();
  const [searchErr, setSearchErr] = useState<ApiError>();
  // The list (up to 500 rows over days of files) follows live data at most
  // every 5 s.
  const live = useLiveEvery(5000);
  const list = useLoad(
    () => api.get<Page<ConversationSummary>>("/v1/conversations", { from: range.from(), limit: 500 }),
    [range.key, live],
  );
  const columns = useMemo(() => cols(onSession), [onSession]);
  const search = async () => {
    if (!q.trim()) {
      setHits(undefined);
      return;
    }
    try {
      const p = await api.get<Page<SearchHit>>("/v1/search", { q, from: range.from(), limit: 200 });
      setHits(p.items);
      setSearchErr(undefined);
    } catch (e) {
      setSearchErr(asApiError(e));
    }
  };
  const items = list.data?.items ?? [];
  return (
    <>
      <div className="tb">
        {lead}
        <SearchField
          value={q}
          onChange={(v) => {
            setQ(v);
            if (!v) setHits(undefined);
          }}
          placeholder="Search conversation text (Enter)"
          width={260}
          onEnter={search}
        />
        <span className="tb-scope">AI conversations, {range.long}</span>
        <span className="tb-count">{countText(items.length, "conversation", "conversations", !!list.data?.next)}</span>
      </div>
      {searchErr && (
        <p className="error">
          {searchErr.code === "search_off"
            ? "Conversation text search is off. Turn it on in Settings."
            : searchErr.message}
        </p>
      )}
      <ErrorLine error={list.error} />
      <div className="pane">
        {hits && (
          <>
            <h3>
              Text matches <span className="muted">{fmtNum(hits.length)}</span>{" "}
              <button className="link" onClick={() => setHits(undefined)}>
                Clear
              </button>
            </h3>
            <DataTable
              cols={[
                { id: "t", label: "Time", className: "nowrap", render: (h: SearchHit) => fmtTime(h.ts) },
                { id: "c", label: "Conversation", className: "mono", render: (h: SearchHit) => h.conversation_id },
              ]}
              rows={hits}
              rowKey={(h) => `${h.day}/${h.id}`}
              onRow={(h) => onOpen(h.conversation_id)}
              empty="No match."
            />
            <h3>All conversations</h3>
          </>
        )}
        <DataTable
          cols={columns}
          rows={items}
          rowKey={(c) => c.conversation_id}
          onRow={(c) => onOpen(c.conversation_id)}
          selected={selected}
          loading={list.loading}
          empty="No AI conversation in this range."
        />
      </div>
    </>
  );
}

/** One conversation's calls. "Show content" unseals turns and system prompts. sub: a line under the title (the way back to a session). */
export function Conversation({ id, onClose, sub }: { id: string; onClose: () => void; sub?: ReactNode }) {
  const [open, setOpen] = useState(false);
  const calls = useLoad(
    () => api.get<Page<Call>>(`/v1/conversations/${encodeURIComponent(id)}`, { open, limit: 1000 }),
    [id, open],
  );
  // Not per render: the parent renders again on each list refresh.
  const shown = useMemo(() => mergeCalls(calls.data?.items ?? []), [calls.data]);
  const hidden = (calls.data?.items.length ?? 0) - shown.length;
  return (
    <Drawer wide title={<span className="mono">{id}</span>} sub={sub} onClose={onClose}>
      {!open && (
        <p>
          <button onClick={() => setOpen(true)}>Show content</button>{" "}
          <span className="muted small">Asks for {UNLOCK_PROMPT} when the store is locked.</span>
        </p>
      )}
      {open && calls.loading && <p className="muted">Waiting for {UNLOCK_PROMPT}…</p>}
      <ErrorLine error={calls.error} />
      {calls.error?.locked && <button onClick={calls.reload}>Unlock</button>}
      {hidden > 0 && (
        <p className="muted">
          {hidden} {hidden === 1 ? "call adds" : "calls add"} no new turn (an app re-subscribing, or the rest of a reply
          shown above) and {hidden === 1 ? "is" : "are"} not listed.
        </p>
      )}
      {shown.map((c) => (
        <div key={`${c.day}/${c.id}`} className="call">
          <div className="muted">
            {fmtTime(c.ts)} · {c.provider} {c.model} · {fmtNum(c.input_tokens)} in
            {c.cache_read_tokens > 0 && ` (${fmtNum(c.cache_read_tokens)} cached)`} / {fmtNum(c.output_tokens)} out
            {c.tool_names && ` · tools: ${c.tool_names}`}
            {c.has_error && " · error"}
            {c.flag_level > 0 && ` · flag ${c.flag_level} ${c.flag_rule_label}`}
          </div>
          {c.system_text && (
            <details>
              <summary>System prompt</summary>
              <Pre>{c.system_text}</Pre>
            </details>
          )}
          {c.turns !== undefined && c.turns !== null && <Turns turns={c.turns} />}
        </div>
      ))}
    </Drawer>
  );
}

// The dissector's turns (internal/greyproxy/convo Turn shape). Anything else is shown
// as JSON. id is the provider's message id when it is stable across calls.
type Tool = { name?: string; input?: string; result?: string; is_error?: boolean };
type Turn = { id?: string; role?: string; text?: string; thinking?: string; tools?: Tool[] };

/**
 * One message can span calls: claude.ai ends a stream mid-reply and the app
 * resumes it in a new call. Turns with the same id merge into the first
 * (as greyproxy convo.MergeByID does): a grown copy of the text replaces it,
 * other text is appended, new tools are added. Calls left with no turn, and
 * calls with no message at all (an app re-subscribing), are left out.
 */
function mergeCalls(calls: Call[]): Call[] {
  const byId = new Map<string, Turn>();
  const out: Call[] = [];
  for (const c of calls) {
    if (!Array.isArray(c.turns)) {
      if (c.message_count > 0 || c.has_error || c.flag_level > 0) out.push(c);
      continue;
    }
    const own: Turn[] = [];
    for (const t of c.turns as Turn[]) {
      const first = t.id ? byId.get(t.id) : undefined;
      if (first) {
        mergeTurn(first, t);
      } else {
        const copy: Turn = { ...t, tools: t.tools ? [...t.tools] : t.tools };
        if (t.id) byId.set(t.id, copy);
        own.push(copy);
      }
    }
    if (own.length > 0 || c.has_error || c.flag_level > 0 || c.system_text) out.push({ ...c, turns: own });
  }
  return out;
}

function mergeTurn(a: Turn, b: Turn) {
  a.text = mergeText(a.text, b.text);
  a.thinking = mergeText(a.thinking, b.thinking);
  for (const tb of b.tools ?? []) {
    const dup = (a.tools ?? []).some((ta) => ta.name === tb.name && ta.input === tb.input && ta.result === tb.result);
    if (!dup) a.tools = [...(a.tools ?? []), tb];
  }
}

function mergeText(a = "", b = ""): string {
  if (!b || a.startsWith(b)) return a;
  if (!a || b.startsWith(a)) return b;
  return `${a}\n${b}`;
}

function Turns({ turns }: { turns: unknown }) {
  if (!Array.isArray(turns)) return <Pre>{JSON.stringify(turns, null, 2)}</Pre>;
  return (
    <div className="turns">
      {(turns as Turn[]).map((t, i) => (
        <div key={i} className={`turn ${t.role ?? ""}`}>
          <div className="role">{t.role ?? "turn"}</div>
          {t.thinking && (
            <details>
              <summary>Thinking</summary>
              <Pre>{t.thinking}</Pre>
            </details>
          )}
          {t.text && <Pre>{t.text}</Pre>}
          {t.tools?.map((tool, j) => (
            <details key={j}>
              <summary>
                Tool {tool.name}
                {tool.is_error ? " (error)" : ""}
              </summary>
              {tool.input && <Pre>{tool.input}</Pre>}
              {tool.result && <Pre>{tool.result}</Pre>}
            </details>
          ))}
          {!t.text && !t.thinking && !t.tools?.length && <Pre>{JSON.stringify(t, null, 2)}</Pre>}
        </div>
      ))}
    </div>
  );
}
