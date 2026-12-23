import { useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { Agents as AgentsT, Def } from "../api/sessions";
import type { Settings } from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, useLoad } from "../hooks";
import { DataTable } from "../ui";

/** The host's limits (internal/local/agents): defs and patterns per def. */
const MAX_DEFS = 64;
const MAX_PATTERNS = 16;

/** A custom agent's id: "custom:<slug of the name>", unique among the others. */
function customId(name: string, taken: Set<string>): string {
  const slug =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40) || "agent";
  let id = `custom:${slug}`;
  for (let n = 2; taken.has(id); n++) id = `custom:${slug}-${n}`;
  return id;
}

function Patterns({ match, none }: { match?: string[]; none?: string }) {
  const m = match ?? [];
  if (m.length === 0) return <span className="muted">{none ?? "—"}</span>;
  return <span className="pattern">{m.join(", ")}</span>;
}

type Edit = { index: number; name: string; match: string; commands: string; own: string; scope: string };

/** The non-empty, distinct lines of a textarea. */
const lines = (s: string) => [...new Set(s.split("\n").map((m) => m.trim()).filter(Boolean))];

/** The pattern columns of both tables. */
const patternCols = [
  { id: "m", label: "Matches", render: (d: Def) => <Patterns match={d.match} /> },
  {
    id: "c",
    label: "Commands",
    title: "Arguments that mark a command the agent ran for you",
    render: (d: Def) => <Patterns match={d.commands} none="shells it starts" />,
  },
  {
    id: "o",
    label: "Own files",
    title: "The agent's own state: not counted as changes",
    render: (d: Def) => <Patterns match={d.own} />,
  },
  {
    id: "s",
    label: "Folder flags",
    title: "Command-line flags that add folders to the agent's scope",
    render: (d: Def) => <Patterns match={d.scope_args} />,
  },
];

/**
 * Setup → Agents: the built-in agents (read only) and the
 * user's own. A change re-tags the stored sessions in the background.
 */
export function Agents() {
  const list = useLoad(() => api.get<AgentsT>("/v1/agents"), []);
  const [saved, setSaved] = useState<AgentsT>();
  const [edit, setEdit] = useState<Edit>();
  const [confirm, setConfirm] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [note, setNote] = useState<string>();
  const data = saved ?? list.data;
  const custom = data?.custom ?? [];

  const put = async (next: Def[]) => {
    setBusy(true);
    setNote(undefined);
    try {
      const r = await api.put<AgentsT>("/v1/agents", { custom: next });
      setSaved(r);
      setError(undefined);
      setEdit(undefined);
      setConfirm(undefined);
      setNote("Saved. Stored sessions are re-tagged in the background.");
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };

  const submit = () => {
    if (!edit) return;
    const name = edit.name.trim();
    const match = lines(edit.match);
    const commands = lines(edit.commands);
    const own = lines(edit.own);
    const scope = lines(edit.scope);
    const bad = !name
      ? "Give the agent a name."
      : match.length === 0
        ? "Add at least one match pattern."
        : Math.max(match.length, commands.length, own.length, scope.length) > MAX_PATTERNS
          ? `At most ${MAX_PATTERNS} patterns per list.`
          : edit.index < 0 && custom.length >= MAX_DEFS
            ? `At most ${MAX_DEFS} agents of your own.`
            : scope.some((f) => !/^--?[^-=\s][^=\s]*$/.test(f))
              ? "A folder flag is -x or --name."
              : "";
    if (bad) {
      setError(new ApiError(0, "invalid", bad));
      return;
    }
    const next = custom.slice();
    if (edit.index >= 0) {
      next[edit.index] = { ...next[edit.index], name, match, commands, own, scope_args: scope };
    } else {
      const taken = new Set([...custom, ...(data?.builtin ?? [])].map((d) => d.id));
      next.push({ id: customId(name, taken), name, match, commands, own, scope_args: scope, builtin: false });
    }
    void put(next);
  };

  const remove = (d: Def) => {
    if (confirm !== d.id) {
      setConfirm(d.id);
      return;
    }
    void put(custom.filter((x) => x.id !== d.id));
  };

  return (
    <>
      <ErrorLine error={list.error} />
      <div className="pane settings">
        <p className="muted agents-help">
          An agent process and every process it starts make an agent session. A match is a program name (
          <span className="pattern">claude</span>; for scripts, the script node or python runs), a path pattern with a
          slash (<span className="pattern">*/claude/versions/*</span>),{" "}
          <span className="pattern">script:&lt;name&gt;</span> (only a script that node or python runs), or{" "}
          <span className="pattern">signing:&lt;id&gt;</span>.
        </p>
        <h2>
          Your agents
          {!edit && (
            <button
              onClick={() => {
                setConfirm(undefined);
                setNote(undefined);
                setError(undefined);
                setEdit({ index: -1, name: "", match: "", commands: "", own: "", scope: "" });
              }}
              disabled={busy || !data}
            >
              Add agent
            </button>
          )}
        </h2>
        {(custom.length > 0 || !edit) && (
          <DataTable
            id="agents-custom"
            cols={[
              { id: "n", label: "Name", className: "nowrap", render: (d: Def) => d.name },
              ...patternCols,
              {
                id: "a",
                label: "",
                render: (d: Def) => (
                  <span className="row-actions">
                    <button
                      className="link"
                      disabled={busy}
                      onClick={() => {
                        setConfirm(undefined);
                        setError(undefined);
                        setEdit({
                          index: custom.indexOf(d),
                          name: d.name,
                          match: (d.match ?? []).join("\n"),
                          commands: (d.commands ?? []).join("\n"),
                          own: (d.own ?? []).join("\n"),
                          scope: (d.scope_args ?? []).join("\n"),
                        });
                      }}
                    >
                      Edit
                    </button>
                    <button className="link" disabled={busy} onClick={() => remove(d)}>
                      {confirm === d.id ? "Confirm remove" : "Remove"}
                    </button>
                  </span>
                ),
              },
            ]}
            rows={custom}
            rowKey={(d) => d.id}
            loading={list.loading && !data}
            empty="None yet. Add one when an agent you use is not in the built-in list."
          />
        )}
        {edit && (
          <form
            className="agent-form"
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <label htmlFor="agent-name">Name</label>
            <input
              id="agent-name"
              value={edit.name}
              onChange={(e) => setEdit({ ...edit, name: e.target.value })}
              placeholder="My agent"
              spellCheck={false}
              autoFocus
            />
            <label htmlFor="agent-match">Matches</label>
            <textarea
              id="agent-match"
              value={edit.match}
              onChange={(e) => setEdit({ ...edit, match: e.target.value })}
              placeholder={"my-agent\n*/my-agent/bin/*"}
              spellCheck={false}
              aria-describedby="agent-match-help"
            />
            <span />
            <span id="agent-match-help" className="muted small">
              One per line, up to {MAX_PATTERNS}.
            </span>
            <label htmlFor="agent-commands">Commands</label>
            <textarea
              id="agent-commands"
              value={edit.commands}
              onChange={(e) => setEdit({ ...edit, commands: e.target.value })}
              placeholder={"run-tool *"}
              spellCheck={false}
              aria-describedby="agent-commands-help"
            />
            <span />
            <span id="agent-commands-help" className="muted small">
              Optional. An argument pattern that marks a command the agent ran for you. Empty: the shells (
              <span className="pattern">sh -c</span>
              ) the agent starts.
            </span>
            <label htmlFor="agent-own">Own files</label>
            <textarea
              id="agent-own"
              value={edit.own}
              onChange={(e) => setEdit({ ...edit, own: e.target.value })}
              placeholder={"*/.my-agent/*"}
              spellCheck={false}
              aria-describedby="agent-own-help"
            />
            <span />
            <span id="agent-own-help" className="muted small">
              Optional. Path patterns of the agent's own state (settings, transcripts, caches). Their changes are not
              counted.
            </span>
            <label htmlFor="agent-scope">Folder flags</label>
            <textarea
              id="agent-scope"
              value={edit.scope}
              onChange={(e) => setEdit({ ...edit, scope: e.target.value })}
              placeholder={"--add-dir"}
              spellCheck={false}
              aria-describedby="agent-scope-help"
            />
            <span />
            <span id="agent-scope-help" className="muted small">
              Optional. Command-line flags whose values are more folders the agent may change, besides the folder it
              starts in (<span className="pattern">--add-dir</span>).
            </span>
            <div className="actions">
              <button type="submit" disabled={busy}>
                {edit.index < 0 ? "Add" : "Save"}
              </button>
              <button
                type="button"
                onClick={() => {
                  setEdit(undefined);
                  setError(undefined);
                }}
              >
                Cancel
              </button>
            </div>
          </form>
        )}
        <ErrorLine error={error} />
        {note && <p className="muted">{note}</p>}
        <FolderCheck />
        <h2>Built-in agents</h2>
        <DataTable
          id="agents-builtin"
          cols={[
            { id: "n", label: "Name", className: "nowrap", render: (d: Def) => d.name },
            ...patternCols,
          ]}
          rows={data?.builtin ?? []}
          rowKey={(d) => d.id}
          loading={list.loading}
          empty="No built-in agent."
        />
      </div>
    </>
  );
}

/**
 * The folder check: files an agent session changes outside
 * the folder it started in are flags. The switch and the allowed patterns
 * are settings (a change asks for your confirmation).
 */
function FolderCheck() {
  const st = useLoad(() => api.get<Settings>("/v1/settings"), []);
  const [form, setForm] = useState<{ on: boolean; allowed: string }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [note, setNote] = useState<string>();
  useEffect(() => {
    if (st.data) setForm({ on: st.data.scope_check, allowed: (st.data.scope_allowed ?? []).join("\n") });
  }, [st.data]);
  const save = async () => {
    if (!form) return;
    setBusy(true);
    setNote(undefined);
    try {
      // The settings as they are now: another page may have changed them.
      const now = await api.get<Settings>("/v1/settings");
      const r = await api.put<Settings>("/v1/settings", { ...now, scope_check: form.on, scope_allowed: lines(form.allowed) });
      setForm({ on: r.scope_check, allowed: (r.scope_allowed ?? []).join("\n") });
      setError(undefined);
      setNote("Saved. It applies to stored sessions too.");
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <h2>Folder check</h2>
      <ErrorLine error={st.error} />
      {form && (
        <form
          className="agent-form"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <span />
          <label className="check">
            <input type="checkbox" checked={form.on} onChange={(e) => setForm({ ...form, on: e.target.checked })} /> Flag
            files an agent session changes outside the folder it started in
          </label>
          <label htmlFor="scope-allowed">Allowed outside</label>
          <textarea
            id="scope-allowed"
            value={form.allowed}
            onChange={(e) => setForm({ ...form, allowed: e.target.value })}
            spellCheck={false}
            rows={8}
            aria-describedby="scope-allowed-help"
          />
          <span />
          <span id="scope-allowed-help" className="muted small">
            Path patterns a session may change outside its folder, one per line (tool caches). The agent's own files and
            the temp folders are always allowed. A session started in a home folder is not checked.
          </span>
          <div className="actions">
            <button type="submit" disabled={busy}>
              Save
            </button>
          </div>
        </form>
      )}
      <ErrorLine error={error} />
      {note && <p className="muted">{note}</p>}
    </>
  );
}
