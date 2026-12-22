import { useState } from "react";
import type { ApiError } from "../api/client";
import type { AIChart, AIEvent, AIEvidence, AIFinding, AIRun, AITable } from "../api/types";
import { copyText, errorText, Table } from "../components";
import { useNav } from "../hooks";
import { Markdown } from "../markdown";
import { fmtNum, fmtTime } from "../util";

/** A run's steps as the helper sends them while it runs; done when it ended. */
export type Live = { steps: AIEvent[]; done?: { status: string; error?: string } };

export function Spinner() {
  return <span className="ask-spin" aria-hidden="true" />;
}

/** The user's question: a bubble on the right. note: what was left out of the context. */
export function UserTurn({ text, note }: { text: string; note?: string }) {
  return (
    <div className="ask-user">
      <div className="ask-bubble">{text}</div>
      {note && <div className="muted small ask-user-note">{note}</div>}
    </div>
  );
}

const STOPPED: Record<string, string> = {
  failed: "The run failed",
  budget_exceeded: "The run used up its budget",
  cancelled: "Stopped",
};

/**
 * The answer to one question, not in a bubble: tool use as one line, then
 * the summary, findings, tables and coverage. While the run goes on: what it
 * does now. A run that ended without an answer: its error and Retry.
 */
export function AssistantTurn({
  run,
  live,
  starting,
  startError,
  onRetry,
  onReload,
  onShow,
  waiting = true,
}: {
  run?: AIRun;
  live?: Live;
  /** The helper is creating the run. */
  starting?: boolean;
  /** The run could not be created. */
  startError?: ApiError;
  onRetry?: () => void;
  /** Re-read the run (one this app did not start, or a sealed one). */
  onReload?: () => void;
  /** Read the answer of a sealed run (the read may ask for the unlock). */
  onShow?: () => void;
  /** The answer is being read (false: the read failed, the caller says why). */
  waiting?: boolean;
}) {
  const liveRunning = !!live && !live.done;
  const status = live?.done && (!run || run.status === "running") ? live.done.status : (run?.status ?? (live ? "running" : ""));
  const running = starting || liveRunning || status === "running" || status === "queued";
  const steps = live && (liveRunning || !run || run.status === "running") ? live.steps : (run?.steps ?? []);
  const res = run?.result ?? undefined;
  const error = run?.error || live?.done?.error;

  if (startError) {
    return (
      <div className="ask-answer">
        <p className="error">{errorText(startError)}</p>
        {onRetry && <button onClick={onRetry}>Retry</button>}
      </div>
    );
  }
  return (
    <div className="ask-answer">
      <ToolUse steps={steps} running={running} />
      {running && (
        <div className="ask-now muted">
          <Spinner /> {starting ? "Starting…" : nowText(steps)}
          {!live && onReload && (
            <button className="link" onClick={onReload}>
              Reload
            </button>
          )}
        </div>
      )}
      {res && (
        <>
          <Markdown text={res.summary_md} />
          {(res.findings ?? []).length > 0 && (
            <div className="ask-findings">
              {(res.findings ?? []).map((f, i) => (
                <Finding key={i} f={f} />
              ))}
            </div>
          )}
          {(res.tables ?? []).map((t, i) => (
            <ResultTable key={`t${i}`} t={t} />
          ))}
          {(res.charts ?? []).map((c, i) => (
            <ResultTable key={`c${i}`} t={chartTable(c)} note="Chart data (charts are shown as tables)." />
          ))}
        </>
      )}
      {!running && !res && status === "succeeded" && onShow && (
        <div className="ask-stopped">
          <button onClick={onShow}>Show answer</button>
          <span className="muted small">This answer used content: showing it asks for the unlock.</span>
        </div>
      )}
      {!running && !res && status === "succeeded" && !onShow && waiting && (
        <div className="ask-now muted">
          <Spinner /> Loading the answer…
        </div>
      )}
      {!running && !res && status && status !== "succeeded" && (
        <div className="ask-stopped">
          <span className={status === "cancelled" ? "muted" : "error"}>
            {STOPPED[status] ?? status}
            {error && error !== "the run was cancelled" ? `: ${error}` : "."}
          </span>
          {onRetry && <button onClick={onRetry}>Retry</button>}
        </div>
      )}
      {!running && run && (
        <div className="ask-meta muted small">
          {res?.summary_md && <CopyAnswer text={res.summary_md} />}
          <span>{coverageText(run)}</span>
        </div>
      )}
    </div>
  );
}

/** "Thinking…" or the tool the run reads with now. */
function nowText(steps: AIEvent[]): string {
  const last = steps[steps.length - 1];
  if (last?.type === "tool_call") return "Reading data…";
  if (last?.type === "status" && last.text?.startsWith("model request failed")) return last.text;
  return "Thinking…";
}

/** Tool use as one line ("Used 7 tools ›"), open while the run goes on. */
function ToolUse({ steps, running }: { steps: AIEvent[]; running: boolean }) {
  const [open, setOpen] = useState<boolean>();
  const shown = steps.filter((s) => !(s.type === "status" && s.text?.startsWith("asking the model")));
  const tools = steps.filter((s) => s.type === "tool_call").length;
  if (shown.length === 0) return null;
  const isOpen = open ?? running;
  return (
    <div className="ask-tools">
      <button className="ask-tools-line" onClick={() => setOpen(!isOpen)} aria-expanded={isOpen}>
        {tools === 0 ? "Steps" : `Used ${fmtNum(tools)} ${tools === 1 ? "tool" : "tools"}`}
        <span className={isOpen ? "ask-caret open" : "ask-caret"}>›</span>
      </button>
      {isOpen && (
        <ol className="ask-steps">
          {shown.map((s, i) => (
            <Step key={i} s={s} />
          ))}
        </ol>
      )}
    </div>
  );
}

function Step({ s }: { s: AIEvent }) {
  if (s.type === "tool_call") {
    return (
      <li>
        <span className="mono">{s.tool}</span> <span className="muted mono">{s.args}</span>
        <span className={s.status && s.status >= 400 ? "error" : "muted"}>
          {" "}
          → {s.status || "?"}
          {s.bytes ? `, ${fmtNum(s.bytes)} bytes` : ""}
        </span>
      </li>
    );
  }
  if (s.type === "status") return <li className="muted">{s.text}</li>;
  return (
    <li>
      <span className="step-text">{s.text}</span>
    </li>
  );
}

function CopyAnswer({ text }: { text: string }) {
  const [state, setState] = useState("");
  return (
    <button
      className="link"
      onClick={async () => {
        setState((await copyText(text)) ? "Copied" : "Copy failed");
        setTimeout(() => setState(""), 2000);
      }}
      title="Copy the answer (Markdown)"
    >
      {state || "Copy"}
    </button>
  );
}

function coverageText(r: AIRun): string {
  const parts = [fmtTime(r.created), r.model];
  const c = r.result?.coverage;
  if (c) {
    parts.push(`${fmtNum(c.tool_calls)} tool calls`);
    if (c.sealed_items) parts.push(`${fmtNum(c.sealed_items)} sealed items not read`);
    if (c.truncated_results) parts.push("some results were cut");
    if (c.dropped_evidence) parts.push(`${fmtNum(c.dropped_evidence)} unverified evidence dropped`);
  }
  parts.push(r.sealed ? "content allowed" : "metadata only");
  parts.push(`${fmtNum(r.input_tokens)} in / ${fmtNum(r.output_tokens)} out tokens`);
  if (r.trigger !== "app") parts.push(`from ${r.trigger}`);
  return parts.join(" · ");
}

function Finding({ f }: { f: AIFinding }) {
  return (
    <div className="ask-finding">
      <div className="ask-finding-head">
        <span className={`sev sev-${f.severity}`}>{f.severity}</span> <strong>{f.title}</strong>
      </div>
      <Markdown text={f.detail_md} />
      {(f.evidence ?? []).length > 0 && (
        <div className="evidence">
          {(f.evidence ?? []).map((e, i) => (
            <Evidence key={i} e={e} />
          ))}
        </div>
      )}
    </div>
  );
}

const KIND: Record<string, string> = {
  network_event: "network",
  http_event: "HTTP",
  file_event: "file",
  conversation: "conversation",
  file_read: "read",
};

/**
 * An evidence link opens the item where the app can show one: an HTTP
 * event's content, a conversation, who read a file. Network and file events
 * have no single-event view: their id (<day>/<id>) is shown.
 */
function Evidence({ e }: { e: AIEvidence }) {
  const go = useNav();
  const label = `${KIND[e.kind] ?? e.kind} ${e.id}`;
  let open: (() => void) | undefined;
  if (e.kind === "http_event") {
    const m = /^(\d{4}-\d{2}-\d{2})\/(\d+)$/.exec(e.id);
    if (m) open = () => go("activity", { http: { day: m[1], id: Number(m[2]) } });
  } else if (e.kind === "conversation" && e.id) {
    open = () => go("sessions", { conversation: e.id });
  } else if (e.kind === "file_read" && e.id) {
    open = () => go("activity", { path: e.id });
  }
  return open ? (
    <button className="chip" onClick={open} title="Open">
      {label}
    </button>
  ) : (
    <span className="chip mono" title="No single-event view in this app: find it in Activity by its day and id">
      {label}
    </span>
  );
}

function cell(v: unknown): string {
  if (v === null || v === undefined) return "";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

function ResultTable({ t, note }: { t: AITable; note?: string }) {
  const cols = t.columns ?? [];
  return (
    <div className="ask-table">
      <h3>{t.title || "Table"}</h3>
      {note && <p className="muted small">{note}</p>}
      <div className="ask-table-scroll">
        <Table head={cols} empty={(t.rows ?? []).length === 0}>
          {(t.rows ?? []).map((row, i) => (
            <tr key={i}>
              {cols.map((_, j) => (
                <td key={j}>{cell(Array.isArray(row) ? row[j] : undefined)}</td>
              ))}
            </tr>
          ))}
        </Table>
      </div>
    </div>
  );
}

/** A chart's data as a table: x, then one column per series. */
function chartTable(c: AIChart): AITable {
  const series = c.series ?? [];
  const xs: string[] = [];
  for (const s of series) for (const p of s.points ?? []) if (!xs.includes(p.x)) xs.push(p.x);
  return {
    title: c.title,
    columns: [c.x || "x", ...series.map((s) => s.name)],
    rows: xs.map((x) => [x, ...series.map((s) => (s.points ?? []).find((p) => p.x === x)?.y ?? "")]),
  };
}

/** A finished answer as text for a follow-up's context: the summary and the finding titles. */
export function answerText(r: AIRun): string {
  const res = r.result;
  if (!res) return "";
  const out = [res.summary_md || res.title || ""];
  const fs = res.findings ?? [];
  if (fs.length > 0) out.push("Findings:\n" + fs.map((f) => `- [${f.severity}] ${f.title}`).join("\n"));
  return out.filter(Boolean).join("\n\n");
}
