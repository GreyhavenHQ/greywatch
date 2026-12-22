import { useState } from "react";
import type { Focus } from "../hooks";
import { Segmented } from "../ui";
import { Agents } from "./Agents";
import { Audit } from "./Audit";
import { Health } from "./Health";
import { Profiles } from "./Profiles";

type Tab = "health" | "audit" | "profiles" | "agents";

const TABS: Tab[] = ["health", "audit", "profiles", "agents"];

/** Capture health, the capture audit, the local profiles and the agents. focus: a tab. */
export function Setup({ focus }: { focus?: Focus }) {
  const first = focus && "tab" in focus && (TABS as string[]).includes(focus.tab ?? "") ? (focus.tab as Tab) : "health";
  const [tab, setTab] = useState<Tab>(first);
  return (
    <section className="fill">
      <div className="tb">
        <Segmented
          items={[
            { key: "health", label: "Capture health" },
            { key: "audit", label: "Capture audit", title: "What was not captured, and why" },
            { key: "profiles", label: "Profiles", title: "Advanced: the profiles file as JSON" },
            { key: "agents", label: "Agents", title: "The programs that start an agent session" },
          ]}
          label="Setup"
          value={tab}
          onChange={setTab}
        />
      </div>
      {tab === "health" && <Health />}
      {tab === "audit" && <Audit />}
      {tab === "profiles" && <Profiles />}
      {tab === "agents" && <Agents />}
    </section>
  );
}
