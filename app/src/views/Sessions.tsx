import { useCallback, useState } from "react";
import type { SessionRow } from "../api/sessions";
import type { Focus } from "../hooks";
import { Segmented } from "../ui";
import { SessionDrawer, SessionList, type DrawerTab } from "./AgentSessions";
import { Conversation, Conversations } from "./Conversations";

type Tab = "sessions" | "conversations";

const TABS: { key: Tab; label: string; title: string }[] = [
  { key: "sessions", label: "Sessions", title: "Agent processes and every process they started" },
  { key: "conversations", label: "Conversations", title: "AI conversations" },
];

const ids = (k: Tab) => ({ tab: `agent-tab-${k}`, panel: `agent-panel-${k}` });

/**
 * Agent Sessions: the Sessions tab (default) and the
 * Conversations tab. focus: a tab ({tab: "conversations"}), a conversation
 * (an AI evidence link) or a session ({session}, optionally on its Timeline
 * tab at a ts) to open.
 */
export function Sessions({ focus }: { focus?: Focus }) {
  const [tab, setTab] = useState<Tab>(() =>
    focus && (("conversation" in focus) || ("tab" in focus && focus.tab === "conversations")) ? "conversations" : "sessions",
  );
  // The open drawers: a conversation opened from a session opens over it.
  // A link (Home) can open the drawer on its Timeline tab at a ts.
  const [session, setSession] = useState<{ id: string; row?: SessionRow; tab?: DrawerTab; at?: number } | undefined>(() =>
    focus && "session" in focus ? { id: focus.session, tab: focus.tab, at: focus.ts } : undefined,
  );
  const [conv, setConv] = useState<string | undefined>(() => (focus && "conversation" in focus ? focus.conversation : undefined));

  const switchTab = (t: Tab) => {
    setTab(t);
    setSession(undefined);
    setConv(undefined);
  };
  const openSession = useCallback((id: string) => {
    setConv(undefined);
    setSession({ id });
  }, []);
  const closeSession = useCallback(() => setSession(undefined), []);
  const closeConv = useCallback(() => setConv(undefined), []);

  const lead = <Segmented label="Agent Sessions" items={TABS} value={tab} onChange={switchTab} ids={ids} />;
  return (
    <section className="fill" role="tabpanel" id={ids(tab).panel} aria-labelledby={ids(tab).tab}>
      {tab === "sessions" ? (
        <SessionList
          lead={lead}
          selected={session?.id}
          onOpen={(r) => {
            // Another session: a conversation of the previous one closes.
            setConv(undefined);
            setSession({ id: r.session, row: r });
          }}
        />
      ) : (
        <Conversations
          lead={lead}
          selected={conv}
          onOpen={(id) => {
            setSession(undefined);
            setConv(id);
          }}
          onSession={openSession}
        />
      )}
      {/* A conversation opened from a session opens over it; closing it shows the session again. */}
      {session && (
        <SessionDrawer
          key={session.id}
          session={session.id}
          row={session.row}
          tab={session.tab}
          at={session.at}
          onClose={closeSession}
          onConversation={setConv}
          onSession={openSession}
          under={!!conv}
        />
      )}
      {conv && (
        <Conversation
          key={conv}
          id={conv}
          onClose={closeConv}
          sub={
            session && (
              <button className="link" onClick={closeConv}>
                ← Back to the agent session
              </button>
            )
          }
        />
      )}
    </section>
  );
}
