import { Fragment, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { AICall, Page } from "../api/types";
import { ErrorLine, Table } from "../components";
import { asApiError, useDebounced, useNav } from "../hooks";
import { useRange } from "../range";
import { countText, MoreSentinel, SearchField } from "../ui";
import { fmtBytes, fmtTime } from "../util";

/**
 * The AI call log: every request of greywatch-ai, refused ones
 * too. onOpenRun opens a run's chat in place (Ask); without it a link does.
 */
export function AICalls({ onOpenRun }: { onOpenRun?: (run: number) => void } = {}) {
  const go = useNav();
  const range = useRange();
  const [client, setClient] = useState("");
  const [rows, setRows] = useState<{ items: AICall[]; next?: string }>({ items: [] });
  const [error, setError] = useState<ApiError>();
  const [open, setOpen] = useState<number>();
  const [clients, setClients] = useState<string[]>([]);
  const qClient = useDebounced(client.trim(), 300);
  const seq = useRef(0);

  const load = async (after?: string) => {
    const id = ++seq.current;
    try {
      const p = await api.get<Page<AICall>>("/v1/ai/calls", {
        from: range.from(),
        client: qClient,
        limit: 200,
        after,
      });
      if (id !== seq.current) return;
      setRows((s) => ({ items: after ? [...s.items, ...p.items] : p.items, next: p.next || undefined }));
      // The clients seen so far, for the filter's suggestions.
      setClients((c) => [...new Set([...c, ...p.items.map((x) => x.client).filter(Boolean)])].sort());
      setError(undefined);
    } catch (e) {
      if (id === seq.current) setError(asApiError(e));
    }
  };
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [range.key, qClient]);

  return (
    <>
      <div className="tb">
        <SearchField value={client} onChange={setClient} placeholder="Client" width={200} list="ai-clients" />
        <datalist id="ai-clients">
          {clients.map((c) => (
            <option key={c} value={c} />
          ))}
        </datalist>
        <button onClick={() => load()}>Reload</button>
        <span className="tb-scope">
          Every request of the greywatch-ai helper (built-in runs and outside agents over MCP), refused ones too. Results
          are not kept.
        </span>
        <span className="tb-count">{countText(rows.items.length, "call", "calls", !!rows.next)}</span>
      </div>
      <ErrorLine error={error} />
      <div className="pane">
        <Table
          head={["Time", "Client", "Tool", "Route", "Status", "Bytes", "Duration"]}
          num={["Status", "Bytes", "Duration"]}
          empty={rows.items.length === 0}
        >
          {rows.items.map((c) => (
            <Fragment key={c.id}>
              <tr
                className={c.id === open ? "click sel" : "click"}
                title="Show model, task and reason"
                onClick={() => setOpen(c.id === open ? undefined : c.id)}
              >
                <td className="nowrap">{fmtTime(c.ts)}</td>
                <td>{c.client || <span className="muted">unknown</span>}</td>
                <td className="mono">{c.tool}</td>
                <td className="path">{c.route}</td>
                <td className={c.status >= 400 ? "num error" : "num"}>{c.status === 0 ? "running" : c.status}</td>
                <td className="num">{fmtBytes(c.bytes)}</td>
                <td className="num">{c.duration_ms} ms</td>
              </tr>
              {c.id === open && (
                <tr className="sel">
                  <td colSpan={7}>
                    <dl className="kv">
                      <dt>Model</dt>
                      <dd>{c.model || "—"}</dd>
                      <dt>Session</dt>
                      <dd className="mono">{c.session_id || "—"}</dd>
                      <dt>Task</dt>
                      <dd>{c.task || "—"}</dd>
                      <dt>Reason</dt>
                      <dd>{c.reason || "—"}</dd>
                      <dt>Query</dt>
                      <dd className="mono">{c.query || "—"}</dd>
                      {c.run_id ? (
                        <>
                          <dt>Run</dt>
                          <dd>
                            <button onClick={() => (onOpenRun ? onOpenRun(c.run_id!) : go("ask", { run: c.run_id! }))}>
                              Open run {c.run_id}
                            </button>
                          </dd>
                        </>
                      ) : null}
                    </dl>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </Table>
        <MoreSentinel active={!!rows.next} rev={rows.items.length} onMore={() => rows.next && void load(rows.next)} />
      </div>
    </>
  );
}
