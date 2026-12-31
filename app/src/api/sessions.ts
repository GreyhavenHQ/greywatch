// Agent sessions: the shapes are the generated types.ts
// (internal/local/api/tsgen.go); this file keeps the names the views use.

import type { SessionRow } from "./types";

export type {
  AgentDef as Def,
  Agents,
  AgentsPut,
  ConversationSummary,
  SessionDetail,
  SessionFlag,
  SessionFsItem,
  SessionLink,
  SessionPage,
  SessionProc,
  SessionRow,
  Summary as SummaryV2,
} from "./types";

export type SessionState = SessionRow["state"];

/** The root's signature fields (now part of SessionRow). */
export type SessionSignature = Pick<SessionRow, "signature" | "signing_id" | "team_id">;

/** Sort keys of GET /v1/sessions. */
export type SessionSort =
  | "started"
  | "lasted"
  | "commands"
  | "changes"
  | "sensitive"
  | "hosts"
  | "bytes_out"
  | "llm_calls"
  | "tokens"
  | "flags"
  | "name";
