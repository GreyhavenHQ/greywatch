import { useState } from "react";
import audit from "../docs/audit.md?raw";
import traffic from "../docs/export.md?raw";
import mcp from "../docs/mcp.md?raw";
import profiles from "../docs/profiles.md?raw";
import { Markdown } from "../markdown";
import type { Focus } from "../hooks";
import { Segmented } from "../ui";

/** The guides, built into the app (Markdown in src/docs). */
const PAGES = [
  { key: "profiles", label: "Profiles", text: profiles },
  { key: "mcp", label: "AI agents (MCP)", text: mcp },
  { key: "export", label: "Traffic export", text: traffic },
  { key: "audit", label: "Capture audit", text: audit },
] as const;
type Page = (typeof PAGES)[number]["key"];

/** Docs: how to use the app's advanced settings. focus: a page ({ tab }). */
export function Docs({ focus }: { focus?: Focus }) {
  const want = focus && "tab" in focus ? focus.tab : undefined;
  const [page, setPage] = useState<Page>(PAGES.find((p) => p.key === want)?.key ?? PAGES[0].key);
  const cur = PAGES.find((p) => p.key === page) ?? PAGES[0];
  return (
    <section className="fill">
      {PAGES.length > 1 && (
        <div className="tb">
          <Segmented items={PAGES.map((p) => ({ key: p.key, label: p.label }))} value={page} onChange={setPage} label="Docs" />
        </div>
      )}
      <div className="pane docs">
        <Markdown text={cur.text.replace(/<!--[\s\S]*?-->\n?/g, "")} />
      </div>
    </section>
  );
}
