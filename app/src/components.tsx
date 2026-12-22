import { useState, type ReactNode } from "react";
import { useColWidths } from "./colwidths";
import type { ApiError } from "./api/client";
import { UNLOCK_PROMPT } from "./util";

/** The AI error codes in the user's terms. */
const AI_ERRORS: Record<string, string> = {
  ai_off: "AI access is off. Turn it on in Settings → AI.",
  ai_content_off: "AI content access is off. Turn on “Let AI read content” in Settings → AI.",
  ai_forbidden: "This request is not open to AI tools.",
  ai_only: "Only the greywatch-ai helper does this.",
  ai_token_cap: "The monthly AI token cap is reached. Raise it in Settings → AI, or wait for next month.",
  run_finished: "The run has already finished.",
};

export function errorText(error: ApiError): string {
  if (error.locked) return `Locked: confirm with ${UNLOCK_PROMPT} to see this content.`;
  // A change was not confirmed.
  if (error.code === "not_confirmed" || error.code === "confirm_needed")
    return `Not changed: a change asks for ${UNLOCK_PROMPT} first.`;
  const ai = AI_ERRORS[error.code];
  if (!ai) return error.message;
  return error.code === "ai_token_cap" && error.message ? `${ai} (${error.message})` : ai;
}

export function ErrorLine({ error }: { error?: ApiError }) {
  if (!error) return null;
  return <p className="error">{errorText(error)}</p>;
}

/** A plain table in the v2 look (see ui.tsx DataTable for sortable ones). num: the right-aligned columns. */
export function Table({ head, children, empty, num, id }: { head: string[]; children: ReactNode; empty?: boolean; num?: string[]; id?: string }) {
  const cw = useColWidths(id ?? head.join(","), head.length);
  return (
    <div className="dt table-wrap">
      <table {...cw.tableProps}>
        {cw.colgroup}
        <thead>
          <tr>
            {head.map((h, i) => (
              <th key={`${i}/${h}`} className={num?.includes(h) ? "num" : undefined}>
                {h}
                {cw.grip(i)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
      {empty && <p className="muted pad">No rows.</p>}
    </div>
  );
}

export function Text({ label, value, onChange, width, list }: { label: string; value: string; onChange: (v: string) => void; width?: number; list?: string }) {
  return (
    <label>
      {label}{" "}
      <input value={value} onChange={(e) => onChange(e.target.value)} style={{ width: width ?? 140 }} spellCheck={false} list={list} />
    </label>
  );
}

export function Pre({ children }: { children: string }) {
  return <pre className="pre">{children}</pre>;
}

/** Copies text; the Clipboard API, else a selected textarea (older WebKitGTK). */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const t = document.createElement("textarea");
    t.value = text;
    t.style.position = "fixed";
    t.style.opacity = "0";
    document.body.appendChild(t);
    t.select();
    try {
      return document.execCommand("copy");
    } catch {
      return false;
    } finally {
      t.remove();
    }
  }
}

export function CopyButton({ text }: { text: string }) {
  const [state, setState] = useState("");
  return (
    <button
      type="button"
      onClick={async () => {
        setState((await copyText(text)) ? "Copied" : "Copy failed: select the text");
        setTimeout(() => setState(""), 2000);
      }}
    >
      {state || "Copy"}
    </button>
  );
}
