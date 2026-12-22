import { useEffect, useState } from "react";
import { ai, ApiError, type AIConfig } from "../api/client";
import type { Settings } from "../api/types";
import { CopyButton, ErrorLine, Pre } from "../components";
import { asApiError, useLoad } from "../hooks";
import { saveOnLeave } from "../ui";
import { UNLOCK_PROMPT } from "../util";

/**
 * Settings → AI, the store's part: the two switches and the
 * monthly token cap. Each change saves at once (commit); set holds the cap
 * while the user types it. The change asks for the confirmation.
 */
export function AISwitches({
  form,
  set,
  commit,
}: {
  form: Settings;
  set: (p: Partial<Settings>) => void;
  commit: (p?: Partial<Settings>) => void;
}) {
  return (
    <>
      <h2>AI analysis and MCP</h2>
      <label className="check">
        <input
          type="checkbox"
          checked={form.ai_access}
          onChange={(e) => commit(e.target.checked ? { ai_access: true } : { ai_access: false, ai_content: false })}
        />{" "}
        Allow AI access
      </label>
      <p className="muted">
        Lets the greywatch-ai helper read this computer's activity metadata: domains, paths, program names, HTTP request
        lines, conversation titles. Runs you start here send it to the model server you set below. Agents you connect
        over MCP (Claude Code, Claude Desktop, Cursor) get the same tools and send what they read to their own model.
        Every request is logged (AI calls).
      </p>
      <label className="check">
        <input
          type="checkbox"
          checked={form.ai_content}
          disabled={!form.ai_access}
          onChange={(e) => commit({ ai_content: e.target.checked })}
        />{" "}
        Let AI read content
      </label>
      <p className="muted">
        Also HTTP bodies, conversation text and conversation search. Content then goes to the model too. Each content
        read still needs {UNLOCK_PROMPT}.
      </p>
      <p className="muted">Turning either switch on asks for {UNLOCK_PROMPT}.</p>
      <div className="form">
        <label>
          <span>Monthly token cap</span>
          <input
            type="number"
            min={0}
            step={10000}
            style={{ width: 140 }}
            value={form.ai_monthly_token_cap}
            onChange={(e) => set({ ai_monthly_token_cap: Math.max(0, Math.floor(Number(e.target.value) || 0)) })}
            {...saveOnLeave(() => commit())}
          />{" "}
          tokens per month for analysis runs (0 = no cap; MCP agents use their own model)
        </label>
      </div>
    </>
  );
}

/**
 * Settings → AI, the app's part: the model server (kept by this app, not in
 * the store), the API key (in the OS credential store; this page only learns
 * whether one is set) and the MCP setup for outside agents.
 */
export function AIModel() {
  const cfg = useLoad(() => ai.config(), []);
  const keySet = useLoad(() => ai.keyPresent(), []);
  const mcp = useLoad(() => ai.mcpCommand(), []);
  const [form, setForm] = useState<AIConfig>({ base_url: "", model: "" });
  const [saved, setSaved] = useState<AIConfig>();
  const [models, setModels] = useState<string[]>();
  const [key, setKey] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<ApiError>();
  useEffect(() => {
    if (cfg.data) {
      setForm(cfg.data);
      setSaved(cfg.data);
    }
  }, [cfg.data]);
  const dirty = !saved || form.base_url.trim().replace(/\/+$/, "") !== saved.base_url || form.model.trim() !== saved.model;

  const act = async (fn: () => Promise<string | void>) => {
    try {
      const msg = await fn();
      setNote(msg || "");
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
      setNote("");
    }
  };
  const save = () =>
    act(async () => {
      const c = await ai.setConfig(form);
      setForm(c);
      setSaved(c);
      return "Model settings saved.";
    });
  const refresh = () =>
    act(async () => {
      setModels(undefined);
      const list = await ai.models();
      setModels(list);
      return `${list.length} models.`;
    });
  const storeKey = () =>
    act(async () => {
      await ai.setKey(key);
      setKey("");
      keySet.reload();
      return "API key saved in the credential store.";
    });
  const clearKey = () =>
    act(async () => {
      await ai.clearKey();
      keySet.reload();
      return "API key removed.";
    });

  const list = [...(models ?? [])];
  if (form.model && !list.includes(form.model)) list.unshift(form.model);
  return (
    <>
      <h3>Model server</h3>
      <p className="muted">
        Any OpenAI-compatible server: LiteLLM, OpenAI, OpenRouter, or a local one (Ollama, LM Studio). What the AI tools
        read leaves this computer when the server is not local.
      </p>
      <ErrorLine error={cfg.error} />
      <div className="form">
        <label>
          <span>Base URL</span>
          <input
            value={form.base_url}
            onChange={(e) => setForm({ ...form, base_url: e.target.value })}
            placeholder="http://127.0.0.1:11434"
            style={{ width: 360 }}
            spellCheck={false}
          />
        </label>
        <label>
          <span>Default model</span>
          {list.length > 0 ? (
            <select value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })}>
              {!form.model && <option value="">(pick one)</option>}
              {list.map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          ) : (
            <input
              value={form.model}
              onChange={(e) => setForm({ ...form, model: e.target.value })}
              style={{ width: 240 }}
              spellCheck={false}
            />
          )}{" "}
          <button
            type="button"
            onClick={refresh}
            disabled={!saved?.base_url || dirty}
            title={dirty ? "Save the base URL first" : "Ask the server for its models"}
          >
            Refresh list
          </button>
        </label>
        <label>
          <span>API key</span>
          <input
            type="password"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder={keySet.data ? "set (type to replace)" : "not set"}
            autoComplete="off"
            style={{ width: 240 }}
            spellCheck={false}
          />{" "}
          <button type="button" onClick={storeKey} disabled={!key.trim()}>
            Save key
          </button>{" "}
          <button type="button" onClick={clearKey} disabled={!keySet.data}>
            Clear key
          </button>{" "}
          <span className="muted">{keySet.data === undefined ? "" : keySet.data ? "set" : "not set"}</span>
        </label>
      </div>
      <p className="muted small">
        The key stays in the {/Linux/.test(navigator.userAgent) ? "Secret Service keyring" : "macOS Keychain"};
        only the helper gets it, for the model server. Local servers need none.
      </p>
      <ErrorLine error={keySet.error} />
      <div className="actions">
        <button type="button" onClick={save} disabled={!dirty}>
          Save model settings
        </button>{" "}
        {note && <span className="muted">{note}</span>}
      </div>
      <ErrorLine error={error} />

      <h3>Connect an agent (MCP)</h3>
      <p className="muted">
        Outside agents start the helper as a local MCP server (stdio: no port, no token). It answers only while AI access
        is on.
      </p>
      <ErrorLine error={mcp.error} />
      {mcp.data && (
        <>
          <p>
            Claude Code: <CopyButton text={mcp.data.claude_code} />
          </p>
          <Pre>{mcp.data.claude_code}</Pre>
          <p>
            Claude Desktop, Cursor (mcpServers in the client's JSON config): <CopyButton text={mcp.data.json} />
          </p>
          <Pre>{mcp.data.json}</Pre>
        </>
      )}
    </>
  );
}
