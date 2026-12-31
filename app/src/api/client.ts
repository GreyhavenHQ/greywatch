// The UI's only way to the host: the shell's `api` command.
import { Channel, invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { AIEvent, Change, Error as ApiErrorBody, Notice } from "./types";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
  /** Sealed content needs the user's confirmation (UNLOCK_PROMPT), and it was refused. */
  get locked() {
    return this.code === "locked";
  }
}

type Reply = { status: number; body: string };

export type Params = Record<string, string | number | boolean | undefined | null>;

export function path(base: string, params: Params = {}): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    q.set(k, v === true ? "1" : String(v));
  }
  const s = q.toString();
  return s ? `${base}?${s}` : base;
}

async function call(method: string, p: string, body?: unknown): Promise<Reply> {
  try {
    return await invoke<Reply>("api", {
      method,
      path: p,
      body: body === undefined ? null : JSON.stringify(body),
    });
  } catch (e) {
    throw new ApiError(0, "unreachable", String(e));
  }
}

function parse<T>(r: Reply): T {
  if (r.status >= 200 && r.status < 300) {
    return (r.body ? JSON.parse(r.body) : undefined) as T;
  }
  let err: ApiErrorBody = { error: r.body || `HTTP ${r.status}` };
  try {
    err = JSON.parse(r.body);
  } catch {
    // not JSON: keep the raw text
  }
  throw new ApiError(r.status, err.code ?? "", err.error);
}

export const api = {
  get: async <T>(p: string, params?: Params) => parse<T>(await call("GET", path(p, params))),
  put: async <T>(p: string, body: unknown) => parse<T>(await call("PUT", p, body)),
  post: async <T>(p: string, body?: unknown) => parse<T>(await call("POST", p, body)),
  /** DELETE: the shell allows it on /v1/rules/programs/{id} only. */
  del: async <T = void>(p: string) => parse<T>(await call("DELETE", p)),
  /** Saves the matching HTTP requests with their bodies as <name>.har in Downloads; resolves to the file. */
  saveTrafficExport: (params: Params, name: string) =>
    invoke<string>("save_traffic_export", { query: path("", params).replace(/^\?/, ""), name }),
  saveAuditExport: (day: string) => invoke<string>("save_audit_export", { day }),
};

/** A shell command's error: the AI commands reject with {error, code}. */
function shellError(e: unknown): ApiError {
  if (e && typeof e === "object" && "error" in e) {
    const b = e as { error: unknown; code?: unknown };
    return new ApiError(0, typeof b.code === "string" ? b.code : "", String(b.error));
  }
  return new ApiError(0, "", String(e));
}

async function shell<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw shellError(e);
  }
}

/** One line of a run started by this app (greywatch-ai run's NDJSON). */
export type RunLine =
  | { type: "run"; id: number }
  | { type: "step"; event: AIEvent }
  | { type: "done"; status: string; error?: string }
  | { type: "error"; error: string; code?: string };

export type AIConfig = { base_url: string; model: string };
/** An earlier turn of an Ask chat, sent with a follow-up (the helper checks its run). */
export type HistoryTurn = { run_id: number; prompt: string; answer: string };
/** A follow-up in an Ask chat: a run id of the chat and its earlier turns, oldest first. */
export type FollowUp = { thread: number; history: HistoryTurn[] };
export type MCPCommand = { path: string; claude_code: string; json: string };

/**
 * The AI helper, through the shell: runs, the model settings
 * (kept by the shell, not the store) and the API key (OS credential store;
 * the UI only learns whether one is set).
 */
export const ai = {
  /** Starts a run (a follow-up with followUp); resolves to its id. Every helper line goes to onLine. */
  run: (prompt: string, model: string, allowContent: boolean, onLine: (l: RunLine) => void, followUp?: FollowUp) => {
    const ch = new Channel<RunLine>();
    ch.onmessage = onLine;
    return shell<number>("ai_run", {
      prompt,
      model,
      allowContent,
      thread: followUp?.thread ?? null,
      history: followUp?.history ?? null,
      onEvent: ch,
    });
  },
  cancel: (runId: number) => shell<string>("ai_cancel", { runId }),
  models: () => shell<string[]>("ai_models"),
  config: () => shell<AIConfig>("ai_config_get"),
  setConfig: (c: AIConfig) => shell<AIConfig>("ai_config_set", { baseUrl: c.base_url, model: c.model }),
  keyPresent: () => shell<boolean>("ai_key_present"),
  setKey: (key: string) => shell<void>("ai_key_set", { key }),
  clearKey: () => shell<void>("ai_key_clear"),
  mcpCommand: () => shell<MCPCommand>("ai_mcp_command"),
};

export function onChange(fn: (c: Change) => void): Promise<UnlistenFn> {
  return listen<Change>("api-change", (e) => fn(e.payload));
}

export function onNotice(fn: (n: Notice) => void): Promise<UnlistenFn> {
  return listen<Notice>("api-notice", (e) => fn(e.payload));
}

/**
 * The host link state: "connecting", "up" or "down: <reason>". The shell's
 * stream usually connects before this listener exists, so the state it
 * already has is read once too (an event that came first wins).
 */
export async function onState(fn: (s: string) => void): Promise<UnlistenFn> {
  let heard = false;
  const un = await listen<string>("api-state", (e) => {
    heard = true;
    fn(e.payload);
  });
  try {
    const now = await invoke<string>("api_state");
    if (!heard) fn(now);
  } catch {
    // an older shell without api_state: wait for the next event
  }
  return un;
}
