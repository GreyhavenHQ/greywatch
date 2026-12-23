import { useCallback, useContext, useEffect, useRef, useState, useSyncExternalStore, createContext } from "react";
import { api, ApiError } from "./api/client";

/** What a view opens with, when another view links to one item. */
export type Focus =
  | { http: { day: string; id: number } }
  | { conversation: string }
  /**
   * An agent session's drawer (Agent Sessions), on a tab; on
   * the Timeline tab, ts scrolls to the step that holds it.
   */
  | { session: string; tab?: "overview" | "timeline"; ts?: number }
  /** A host's drawer on Destinations. */
  | { destination: string }
  | { path: string }
  | { run: number }
  /** A sub-tab of a page (Ask: "calls"; Setup: "audit", "profiles", "agents"; Agent Sessions: "conversations"; Settings: "ai", "decryption", …). */
  | { tab: string }
  /** Activity with filters set (Rule hits; a destination's events). */
  | { activity: { kind?: "net" | "fs" | "http"; host?: string; hits?: boolean } }
  /** Processes with a search typed in. */
  | { search: string }
  /** Rules: a draft deny rule for one file operation ("Block this"). */
  | { block: BlockThis };

/** A program for POST /v1/rules/programs: a process (pid, session) or a stored identity. */
export type BlockProgram = { pid?: number; session?: string; signing_id?: string; team_id?: string; path?: string; name?: string };

/**
 * "Block this" from a Files row or a timeline item: deny ops on paths for
 * the row's program. The Rules page picks the card: the
 * row's stored user profile, else a card of the agent that runs it
 * (offered), else a new card that Save adds. Nothing is written before Save.
 */
export type BlockThis = {
  /** The stored paths (absolute): the path, and a rename's other side. */
  paths: string[];
  /** The rule op classes (opClasses). */
  ops: string[];
  /** The process. */
  program: BlockProgram;
  /** Used when the process has no stored identity. */
  fallback?: BlockProgram;
  /** The program's name for the text. */
  name: string;
  /** Files: the row's stored profile and executable (or signing id). */
  profile?: string;
  exe?: string;
  /** The timeline: the process is this agent's root process. */
  agent?: string;
  /** The timeline: the agent that runs the process (its card is offered first). */
  parent?: { name: string; agent?: string; program: BlockProgram };
  /** When the row or item happened (the identity lookup of its process). */
  ts?: number;
};

// A view with unsaved edits (Rules) holds navigation: the guard gets the
// navigation to run, and answers true when it holds it (it asks the user
// and runs it on yes).
let leaveGuard: ((proceed: () => void) => boolean) | undefined;

/** Sets (or clears, with undefined) the page's leave guard. */
export function setLeaveGuard(g: ((proceed: () => void) => boolean) | undefined): void {
  leaveGuard = g;
}

/** True when the page holds the navigation (it runs proceed later, on yes). */
export function leaveHeld(proceed: () => void): boolean {
  return !!leaveGuard && leaveGuard(proceed);
}

/** Opens a view, optionally on one item (evidence links, run links). */
export const NavContext = createContext<(view: string, focus?: Focus) => void>(() => {});

export function useNav() {
  return useContext(NavContext);
}

/** Bumped on every live-stream change; views that follow live data re-query. */
export const LiveContext = createContext(0);

export function useLive(): number {
  return useContext(LiveContext);
}

/**
 * Bumped when a live change started or ended agent sessions (Change.sessions):
 * the pages that list sessions reload at once, not at their range's interval.
 */
export const SessionLiveContext = createContext(0);

export function useSessionLive(): number {
  return useContext(SessionLiveContext);
}

/** A counter that moves every ms while the window is visible (cheap polls). */
export function useTick(ms: number): number {
  const [n, setN] = useState(0);
  useEffect(() => {
    const t = setInterval(() => {
      if (!document.hidden) setN((x) => x + 1);
    }, ms);
    return () => clearInterval(t);
  }, [ms]);
  return n;
}

export type Load<T> = { data?: T; error?: ApiError; loading: boolean; reload: () => void };

/**
 * Runs fn when deps change (and on reload). One call at a time: a change
 * while a call runs starts one more call (with the latest fn) when it ends.
 * Without this, a query slower than the live reloads piled up calls in the
 * service (each kept its memory until it ended, design note in
 * internal/local/api/heavy.go). The answer of a call that ends while a newer one waits
 * is still shown (the view keeps loading = true until the newer one ends).
 */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[]): Load<T> {
  const [state, setState] = useState<{ data?: T; error?: ApiError; loading: boolean }>({ loading: true });
  const [n, setN] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const busy = useRef(false);
  const again = useRef(false);
  const mounted = useRef(true);
  const start = useCallback(() => {
    if (busy.current) {
      again.current = true;
      return;
    }
    busy.current = true;
    setState((s) => ({ ...s, loading: true }));
    const done = (next: (s: { data?: T; error?: ApiError; loading: boolean }) => { data?: T; error?: ApiError; loading: boolean }) => {
      busy.current = false;
      if (!mounted.current) return;
      const more = again.current;
      again.current = false;
      setState((s) => ({ ...next(s), loading: more }));
      if (more) start();
    };
    fnRef.current().then(
      (data) => done(() => ({ data, loading: false })),
      (e) => done((s) => ({ data: s.data, error: asApiError(e), loading: false })),
    );
  }, []);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  useEffect(() => {
    start();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, n]);
  const reload = useCallback(() => setN((x) => x + 1), []);
  return { ...state, reload };
}

/** value, but only after it has not changed for ms (typed filters). */
export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

/** useLive, but changed at most once per ms (heavy queries). The last change always comes through. */
export function useLiveEvery(ms: number): number {
  const live = useLive();
  const [v, setV] = useState(live);
  const last = useRef(0);
  useEffect(() => {
    if (live === v) return;
    const fire = () => {
      last.current = Date.now();
      setV(live);
    };
    const wait = last.current + ms - Date.now();
    if (wait <= 0) {
      fire();
      return;
    }
    const t = setTimeout(fire, wait);
    return () => clearTimeout(t);
  }, [live, v, ms]);
  return v;
}

/**
 * Runs fn when live changes after mount (new rows stored), not on mount: the
 * page's own first load already ran.
 */
export function useOnLive(live: number, fn: () => void): void {
  const first = useRef(live);
  const cb = useRef(fn);
  cb.current = fn;
  useEffect(() => {
    if (live !== first.current) cb.current();
  }, [live]);
}

export function asApiError(e: unknown): ApiError {
  return e instanceof ApiError ? e : new ApiError(0, "", String(e));
}

// One shared one-second clock for live durations (a running session's
// Lasted): only the cells that read it re-render, and the timer runs only
// while one does.
let clockNow = Date.now();
let clockTimer: ReturnType<typeof setInterval> | undefined;
const clockSubs = new Set<() => void>();

function clockSubscribe(cb: () => void) {
  clockSubs.add(cb);
  if (!clockTimer) {
    clockNow = Date.now();
    clockTimer = setInterval(() => {
      clockNow = Date.now();
      clockSubs.forEach((f) => f());
    }, 1000);
  }
  return () => {
    clockSubs.delete(cb);
    if (clockSubs.size === 0 && clockTimer) {
      clearInterval(clockTimer);
      clockTimer = undefined;
    }
  };
}

const noSubscribe = () => () => {};

/** The time now, updated once a second while on; 0 when off. */
export function useNow(on: boolean): number {
  return useSyncExternalStore(on ? clockSubscribe : noSubscribe, () => (on ? clockNow : 0));
}

// The lock state changed here (Settings or the sidebar): the other reads
// the status again at once.
const lockListeners = new Set<() => void>();

/** Tell the views that the store was locked or unlocked. */
export function lockChanged(): void {
  lockListeners.forEach((f) => f());
}

/**
 * Locks or unlocks the store (POST /v1/lock, /v1/open: the unlock asks the
 * user to confirm, see UNLOCK_PROMPT), then tells the views. toggle resolves
 * to whether it worked; error holds why not.
 */
export function useLockToggle() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const toggle = useCallback(async (lock: boolean): Promise<boolean> => {
    setBusy(true);
    setError(undefined);
    try {
      await api.post(lock ? "/v1/lock" : "/v1/open");
      return true;
    } catch (e) {
      setError(asApiError(e).message);
      return false;
    } finally {
      setBusy(false);
      lockChanged();
    }
  }, []);
  return { busy, error, toggle };
}

/** A counter that changes when lockChanged is called (a useLoad dep). */
export function useLockRev(): number {
  const [n, setN] = useState(0);
  useEffect(() => {
    const f = () => setN((x) => x + 1);
    lockListeners.add(f);
    return () => {
      lockListeners.delete(f);
    };
  }, []);
  return n;
}
