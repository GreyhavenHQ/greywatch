// Layout v2 routes: the shapes are the generated types.ts
// (internal/local/api/tsgen.go); this file keeps the names the views use.

import type { Page } from "./types";

export type {
  DestinationRow,
  ProcessDetail,
  ProcessHost,
  ProcessRow,
  Summary,
  ProcessFsItem as ProcessFsEvent,
  ProcessHTTPItem as ProcessHTTP,
  ProcessIdentity as ProcessInfo,
} from "./types";

/** A list page with the total row count for the header. */
export type CountedPage<T> = Page<T> & { total: number };

/** Sort keys of GET /v1/processes. */
export type ProcessSort =
  | "sensitive"
  | "flows"
  | "hosts"
  | "bytes_out"
  | "bytes_in"
  | "changes"
  | "name"
  | "pid"
  | "last_ts";
