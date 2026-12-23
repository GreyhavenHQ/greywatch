import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError } from "../api/client";
import type {
  CompiledFsRule,
  FsRule,
  MatchRule,
  ProcessDetail,
  ProcessRow,
  RuleCard,
  RuleCardPut,
  RuleCheck,
  RulePreset,
  RulesCapabilities,
  RulesPage,
  RulesPreviewItem,
  RulesPreviewResult,
  RulesProgramAdd,
} from "../api/types";
import { ErrorLine, errorText } from "../components";
import { homeDir, loadHome, tildePath, useHome } from "../home";
import { asApiError, setLeaveGuard, useDebounced, useNav, useNow, type BlockThis, type Focus } from "../hooks";
import { Badge, countText, DataTable, Drawer, SearchField, Segmented, type Col } from "../ui";
import { fmtNum, fmtTime } from "../util";

// The Rules page: file rules as forms. One card for all
// programs, one per user profile. Edits stay a draft until Save; a
// preview runs the draft over the stored events. Writes go through the
// app's client only (the AI cannot write rules). Nothing is written before
// Save: a program without a card gets a new card here, and Save adds it
// (POST /v1/rules/programs, then PUT).

type Mode = RuleCardPut["mode"];

/** GET /v1/rules; home: the host's home folder (sent by newer hosts). */
type Page = RulesPage & { home?: string };

/** The op classes of the engine (internal/greyproxy/engine FsOpClass), in UI words. */
const OPS: { id: string; label: string }[] = [
  { id: "read", label: "read" },
  { id: "write", label: "write" },
  { id: "create", label: "create" },
  { id: "delete", label: "delete" },
  { id: "rename", label: "rename" },
  { id: "setattr", label: "attributes" },
  { id: "exec", label: "run" },
];

const OP_LABEL: Record<string, string> = Object.fromEntries(OPS.map((o) => [o.id, o.label]));

/**
 * The rule op classes of a stored file operation (engine FsOpClass); []
 * for an op no rule class covers.
 */
export function opClasses(op: string, access?: string): string[] {
  switch (op) {
    case "open":
      return access === "write" ? ["write"] : access === "readwrite" ? ["read", "write"] : ["read"];
    case "write":
    case "truncate":
      return ["write"];
    case "create":
    case "mkdir":
    case "symlink":
    case "link":
      return ["create"];
    case "unlink":
      return ["delete"];
    case "rename":
      return ["rename"];
    case "setattr":
      return ["setattr"];
    case "exec":
      return ["exec"];
    default:
      return [];
  }
}

/** The process of a "<boot>:<pid>:<version>" session, or 0. */
function pidOf(session: string): number {
  const p = session.split(":");
  return p.length >= 3 ? Number(p[p.length - 2]) || 0 : 0;
}

/**
 * The "Block this" focus of a stored file operation: the program of the
 * process (an identity when the session has no stored one). A rename:
 * both sides (either can be the file to protect).
 */
export function blockThis(
  r: { ts: number; session: string; pid?: number; exe: string; path: string; target_path?: string; op: string; access?: string; profile?: string },
  name: string,
): BlockThis | undefined {
  const ops = opClasses(r.op, r.access);
  if (ops.length === 0 || !r.path) return undefined;
  const paths = r.op === "rename" && r.target_path && r.target_path !== r.path ? [r.path, r.target_path] : [r.path];
  const pid = r.pid || pidOf(r.session);
  const ident = r.exe.startsWith("/") ? { path: r.exe } : r.exe ? { signing_id: r.exe } : undefined;
  const base = { paths, ops, name, profile: r.profile || undefined, exe: r.exe || undefined, ts: r.ts };
  if (pid > 0 && r.session) return { ...base, program: { pid, session: r.session, name }, fallback: ident && { ...ident, name } };
  if (!ident) return undefined;
  return { ...base, program: { ...ident, name } };
}

/**
 * A literal path as a rule path: with a glob character (engine
 * isGlobPattern: * ? [ {) the path is a pattern, so \ * ? [ ] { } are
 * escaped; without one it stays as it is (a lone \ is literal there).
 */
export function globLiteral(p: string): string {
  return /[*?[{]/.test(p) ? p.replace(/[\\*?[\]{}]/g, "\\$&") : p;
}

/**
 * A stored path as a rule path: home as "~", glob characters escaped. The
 * home folder itself stays absolute ("~" is no rule path; the checks then
 * say that a deny on the whole home is refused).
 */
function rulePath(p: string, home?: string): string {
  const t = tildePath(p, home);
  return globLiteral(t === "~" ? p : t);
}

function putOf(c: RuleCard): RuleCardPut {
  return { mode: c.mode, presets: [...c.presets], preset_folders: [...c.preset_folders], rules: c.rules.map(cloneRule) };
}

function cloneRule(r: FsRule): FsRule {
  const o: FsRule = { action: r.action, paths: [...r.paths], ops: [...r.ops] };
  if (r.except && r.except.length > 0) o.except = r.except.map((m) => ({ ...m }));
  return o;
}

/** Same content (key order of the API's answers is stable). */
function samePut(a: RuleCardPut, b: RuleCardPut): boolean {
  const norm = (p: RuleCardPut) =>
    JSON.stringify({ ...p, rules: p.rules.map((r) => ({ ...r, except: r.except && r.except.length ? r.except : undefined })) });
  return norm(a) === norm(b);
}

/** Same rule (action, paths, ops; except ignored: Block this sets none). */
function sameRule(a: FsRule, b: FsRule): boolean {
  return a.action === b.action && a.paths.join("\n") === b.paths.join("\n") && [...a.ops].sort().join() === [...b.ops].sort().join();
}

const EMPTY_PUT: RuleCardPut = { mode: "off", presets: [], preset_folders: [], rules: [] };

/** The card as saved has exactly the draft's mode, presets and rules (not only as many). */
function cardHas(c: RuleCard, d: RuleCardPut): boolean {
  const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
  return (
    c.mode === d.mode &&
    sameSet(c.presets, d.presets) &&
    c.rules.length === d.rules.length &&
    d.rules.every((r) => c.rules.some((x) => sameRule(x, r)))
  );
}

function matchText(m?: { signing_id?: string; team_id?: string; path?: string }): string {
  if (!m) return "";
  return [m.signing_id && `signing id ${m.signing_id}`, m.team_id && `team ${m.team_id}`, m.path && m.path].filter(Boolean).join(" · ");
}

function exceptText(m: MatchRule): string {
  return [m.path, m.signing_id && `signing id ${m.signing_id}`, m.signing_id_prefix && `signing id ${m.signing_id_prefix}*`, m.team_id && `team ${m.team_id}`, m.cdhash && `cdhash ${m.cdhash}`, m.script_glob && `script ${m.script_glob}`]
    .filter(Boolean)
    .join(" · ");
}

/** An except by path only: a copy of a program at that path passes too. */
function pathOnly(m: MatchRule): boolean {
  return !!m.path && !m.team_id && !m.signing_id && !m.signing_id_prefix && !m.cdhash;
}

/** A glob pattern with its escapes undone; undefined when it has a real glob character. */
function literalOf(p: string): string | undefined {
  let out = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "\\" && i + 1 < p.length) out += p[++i];
    else if ("*?[{".includes(c)) return undefined;
    else out += c;
  }
  return out;
}

/** A stored identity; an undefined field is "not known" ("": known to be none). */
type Ident = { path?: string; signing_id?: string; team_id?: string };

/**
 * Whether the card's program is this identity (by the card's first match
 * rule, as the card shows it); undefined when the identity does not tell.
 * An approximation for picking a card: Save asks the host.
 */
function owns(c: RuleCard, id: Ident): boolean | undefined {
  const m = c.match;
  if (!m) return undefined;
  if (m.signing_id) {
    if (id.signing_id === undefined) return undefined;
    return m.signing_id === id.signing_id && (!m.team_id || id.team_id === undefined || m.team_id === id.team_id);
  }
  if (m.team_id) return id.team_id === undefined ? undefined : m.team_id === id.team_id;
  if (!m.path || id.path === undefined) return undefined;
  const lit = literalOf(m.path);
  if (lit === undefined) return undefined;
  return lit === id.path;
}

/**
 * The identity of a process: its stored identity (GET
 * /v1/processes/{session} around ts), else its stored exe.
 */
async function identityOf(session?: string, ts?: number, exe?: string): Promise<Ident | undefined> {
  if (session && ts) {
    try {
      const d = await api.get<ProcessDetail>(`/v1/processes/${encodeURIComponent(session)}`, { from: ts - 1, to: ts + 1 });
      if (d.info) return { path: d.row.path, signing_id: d.row.signing_id, team_id: d.row.team_id };
    } catch {
      // no identity stored: the exe
    }
  }
  return identOfExe(exe);
}

/** A stored exe (a path, or a signing id without a path) as an identity. */
function identOfExe(exe?: string): Ident | undefined {
  if (!exe) return undefined;
  return exe.startsWith("/") ? { path: exe } : { signing_id: exe };
}

function opsText(ops: string[]): string {
  return ops.length === 0 ? "all operations" : ops.map((o) => OP_LABEL[o] ?? o).join(", ");
}

/** The label of a compiled rule: "Rule 2", the preset's label, or "Built in". */
function originLabel(origin: string, index: number, presets: RulePreset[]): string {
  if (origin === "custom") return `Rule ${index + 1}`;
  if (origin === "builtin") return "Built in";
  return presets.find((p) => p.id === origin)?.label ?? origin;
}

const BUILTIN_TITLE =
  "Built in: only Greywatch may change the folder of the rules file, move or remove the folder that holds it, or read the store of recorded data. It cannot be removed.";

const MODES: { key: Mode; label: string; title: string }[] = [
  { key: "off", label: "Off", title: "The rules do nothing" },
  { key: "watch", label: "Watch", title: "Report what the rules match; block nothing" },
  { key: "block", label: "Block", title: "Deny rules stop the operation" },
];

/** A draft check result for a card (POST /v1/rules/preview, checks_only). */
type DraftCheck = { key: string; compiled?: CompiledFsRule[]; checks?: RuleCheck[]; error?: ApiError };

/**
 * The "Block this" rule on a card: index is its place in the card's draft
 * rules (-1: not in the draft; a card that cannot be edited). modeWas: the
 * mode before Block this turned an Off card on.
 */
type Prefill = { id: string; index: number; rule: FsRule; name: string; modeWas?: Mode };

/** A card that Save adds (POST /v1/rules/programs, then PUT): nothing is written before. */
type Pending = { card: RuleCard; target: RulesProgramAdd };

/** Where a "Block this" rule goes, when the agent that runs the program has a card (or can have one). */
type Offer = {
  rule: FsRule;
  name: string;
  parent: { name: string; card?: RuleCard; target?: RulesProgramAdd };
  own: { target: RulesProgramAdd; fallback?: RulesProgramAdd };
};

/**
 * The target of a process for the preview and for Save: the process, or
 * its stored identity (fallback) when the host has none for the process.
 */
async function resolveTarget(t: RulesProgramAdd, fallback?: RulesProgramAdd): Promise<RulesProgramAdd> {
  if (!fallback) return t;
  try {
    await api.post<RulesPreviewResult>("/v1/rules/preview", { target: t, card: EMPTY_PUT, checks_only: true });
    return t;
  } catch (e) {
    return asApiError(e).status === 404 ? fallback : t;
  }
}

/**
 * The Rules page. focus.block: a draft deny rule from "Block this" (Files,
 * the session timeline), on the card of its program.
 */
export function Rules({ focus }: { focus?: Focus }) {
  const go = useNav();
  const [page, setPage] = useState<Page>();
  const [loadError, setLoadError] = useState<ApiError>();
  const [drafts, setDrafts] = useState<Record<string, RuleCardPut>>({});
  const [pending, setPending] = useState<Pending[]>([]);
  const [prefill, setPrefill] = useState<Prefill>();
  const [offer, setOffer] = useState<Offer>();
  const [blockError, setBlockError] = useState<ApiError>();
  const [note, setNote] = useState<string>();
  const [adding, setAdding] = useState(false);
  const [ask, setAsk] = useState<{ text: ReactNode; yes: string; danger?: boolean; run: () => void }>();
  const [flash, setFlash] = useState<string>();
  const pendingN = useRef(0);

  // Answers of an older load (or one that started before a save) are dropped.
  const seq = useRef(0);
  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const p = await api.get<Page>("/v1/rules");
      if (id === seq.current) {
        setPage(p);
        setLoadError(undefined);
      }
      return p;
    } catch (e) {
      if (id === seq.current) setLoadError(asApiError(e));
      return undefined;
    }
  }, []);

  const invalid = page?.file_state === "invalid";
  const cards = useMemo(
    () => (page && page.file_state !== "invalid" ? [page.all_programs, ...pending.map((p) => p.card), ...page.programs] : []),
    [page, pending],
  );
  const dirtyIds = cards.filter((c) => drafts[c.id] && !samePut(drafts[c.id], putOf(c))).map((c) => c.id);
  const dirty = dirtyIds.length > 0;

  // Leaving with unsaved drafts asks first.
  useEffect(() => {
    if (!dirty) {
      setLeaveGuard(undefined);
      return;
    }
    setLeaveGuard((proceed) => {
      setAsk({
        text: `${countText(dirtyIds.length, "card has", "cards have")} unsaved changes. Leave and lose them?`,
        yes: "Leave",
        danger: true,
        run: () => {
          setLeaveGuard(undefined);
          proceed();
        },
      });
      return true;
    });
    return () => setLeaveGuard(undefined);
  }, [dirty, dirtyIds.length]);

  const setDraft = (id: string, d: RuleCardPut | undefined) =>
    setDrafts((x) => {
      const n = { ...x };
      if (d) n[id] = d;
      else delete n[id];
      return n;
    });

  /** The mode an Off card gets from Block this: Block where this OS can block, else Watch. */
  const onMode = (all: boolean, caps: RulesCapabilities): Mode => ((all ? caps.block_all : caps.block_programs) ? "block" : "watch");

  /** Puts rule on card c's draft (once: an equal rule is pointed at), and focuses it. */
  const place = (c: RuleCard, rule: FsRule, name: string, base: Record<string, RuleCardPut>, caps: RulesCapabilities) => {
    if (!c.editable) {
      setPrefill({ id: c.id, index: -1, rule, name });
      return;
    }
    const d = base[c.id] ?? putOf(c);
    let index = d.rules.findIndex((r) => sameRule(r, rule));
    const rules = index >= 0 ? d.rules : [...d.rules, rule];
    if (index < 0) index = rules.length - 1;
    const modeWas = d.mode === "off" ? d.mode : undefined;
    setDraft(c.id, { ...d, rules, mode: modeWas ? onMode(c.id === "all", caps) : d.mode });
    setPrefill({ id: c.id, index, rule, name, modeWas });
  };

  /** A new card for a program (Save adds it); with rule, the Block this draft. */
  const addPending = (target: RulesProgramAdd, name: string, caps: RulesCapabilities, rule?: FsRule) => {
    const id = `new:${++pendingN.current}`;
    const card: RuleCard = {
      id,
      name,
      created: true,
      editable: true,
      mode: "off",
      presets: [],
      preset_folders: [],
      rules: [],
      compiled: [],
      warnings: [],
      other_fields: false,
    };
    setPending((l) => [...l, { card, target }]);
    if (rule) {
      setDraft(id, { mode: onMode(false, caps), presets: [], preset_folders: [], rules: [rule] });
      setPrefill({ id, index: 0, rule, name, modeWas: "off" });
    } else setFlash(id);
    return id;
  };

  const dropPending = (id: string) => {
    setPending((l) => l.filter((p) => p.card.id !== id));
    setDraft(id, undefined);
  };

  // First load, then a "Block this" draft (nothing is written).
  const block = focus && "block" in focus ? focus.block : undefined;
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void (async () => {
      const [p] = await Promise.all([load(), loadHome()]);
      if (!block || !p || p.file_state === "invalid") return;
      try {
        await startBlock(p, block);
      } catch (e) {
        setBlockError(asApiError(e));
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /**
   * Picks the card of a Block this rule: the row's stored user profile
   * (an inherited one: its agent is offered first, as a card of its own
   * takes the program out of it); the timeline: the agent's card, offered
   * first when the item is a child; else a new card for the program.
   */
  const startBlock = async (p: Page, b: BlockThis) => {
    const home = p.home || homeDir();
    const rule: FsRule = { action: "deny", paths: b.paths.map((x) => rulePath(x, home)), ops: b.ops };
    const caps = p.capabilities;
    const own = { target: b.program, fallback: b.fallback };
    const newOwn = async () => addPending(await resolveTarget(b.program, b.fallback), b.name, caps, rule);
    const id = await identityOf(b.program.session, b.ts, b.exe);
    const stored = b.profile ? p.programs.find((c) => c.id === b.profile) : undefined;
    if (stored) {
      // Its own card, or one it may have from its parent: open it. One it has from its parent for sure: offer it.
      if (!id || owns(stored, id) !== false) return place(stored, rule, b.name, {}, caps);
      setOffer({ rule, name: b.name, parent: { name: stored.name, card: stored }, own });
      return;
    }
    if (b.agent) {
      const c = p.programs.find((x) => x.agent === b.agent);
      if (c) return place(c, rule, b.name, {}, caps);
    }
    // A card the program has now (the row's profile may be older): by its identity.
    const mine = id && p.programs.find((c) => owns(c, id) === true);
    if (mine) return place(mine, rule, b.name, {}, caps);
    if (b.parent) {
      const parent = b.parent;
      let pc = parent.agent ? p.programs.find((x) => x.agent === parent.agent) : undefined;
      if (!pc) {
        const pid = await identityOf(parent.program.session, b.ts);
        pc = pid && p.programs.find((c) => owns(c, pid) === true);
      }
      setOffer({ rule, name: b.name, parent: { name: pc?.name ?? b.parent.name, card: pc, target: b.parent.program }, own });
      return;
    }
    await newOwn();
  };

  const choose = async (to: "parent" | "own") => {
    const o = offer;
    if (!o || !page) return;
    setOffer(undefined);
    try {
      if (to === "parent" && o.parent.card) place(o.parent.card, o.rule, o.name, drafts, page.capabilities);
      else if (to === "parent" && o.parent.target) addPending(o.parent.target, o.parent.name, page.capabilities, o.rule);
      else addPending(await resolveTarget(o.own.target, o.own.fallback), o.name, page.capabilities, o.rule);
    } catch (e) {
      setBlockError(asApiError(e));
    }
  };

  const replaceCard = (c: RuleCard) => {
    seq.current++; // a load that started before this save is older than it
    setPage((p) => p && (c.id === "all" ? { ...p, all_programs: c } : { ...p, programs: p.programs.map((x) => (x.id === c.id ? c : x)) }));
  };

  /**
   * Save of a new card: the checks, then one POST /v1/rules/programs with
   * the draft (one change, one confirmation). When the
   * program has a card already (added since), the host keeps that card as
   * it is and the draft's rules go to its draft instead. A refused save
   * adds nothing, and the draft stays new.
   */
  const savePending = async (pc: Pending, d: RuleCardPut) => {
    if (!page) return;
    const pre = await api.post<RulesPreviewResult>("/v1/rules/preview", { target: pc.target, card: d, checks_only: true });
    const bad = pre.checks.find((c) => c.level === "error");
    if (bad) throw new ApiError(422, "unsafe_rules", bad.message);
    const before = new Set(((await load()) ?? page).programs.map((c) => c.id));
    let c: RuleCard;
    try {
      c = await api.post<RuleCard>("/v1/rules/programs", { ...pc.target, card: d });
    } catch (e) {
      void load();
      throw e;
    }
    const moveTo = (to: RuleCard, base: RuleCardPut) => {
      const cur = { ...base, rules: [...base.rules] };
      for (const r of d.rules) if (!cur.rules.some((x) => sameRule(x, r))) cur.rules.push(r);
      if (cur.mode === "off") cur.mode = d.mode;
      setDraft(to.id, cur);
      if (prefill?.id === pc.card.id) {
        const index = cur.rules.findIndex((r) => sameRule(r, prefill.rule));
        setPrefill({ ...prefill, id: to.id, index, modeWas: base.mode === "off" ? "off" : undefined });
      }
    };
    // A card added since the load is kept as it is too: the reply then
    // does not carry the draft.
    const applied = cardHas(c, d);
    if (before.has(c.id) || !applied) {
      dropPending(pc.card.id);
      const fresh = (await load())?.programs.find((x) => x.id === c.id) ?? c;
      moveTo(fresh, drafts[fresh.id] ?? putOf(fresh));
      setNote(`${fresh.name} has a card already. The rules are in its draft: check them and press Save.`);
      setFlash(fresh.id);
      return;
    }
    dropPending(pc.card.id);
    seq.current++;
    setPage((p) => p && { ...p, programs: [...p.programs.filter((x) => x.id !== c.id), c] });
    if (prefill?.id === pc.card.id) setPrefill(undefined);
    setNote(`Saved: ${c.name} has its own card now. The capture uses it now.`);
    setFlash(c.id);
    void load();
  };

  // "Put it on All programs instead": the rule moves to the all card's
  // draft; the program card gets its mode back, and a new card with
  // nothing else goes.
  const moveToAll = () => {
    if (!page || !prefill) return;
    const all = page.all_programs;
    const from = cards.find((c) => c.id === prefill.id);
    const cur = drafts[prefill.id];
    let rule = prefill.rule;
    if (from && cur) {
      const rules = [...cur.rules];
      if (prefill.index >= 0 && prefill.index < rules.length) [rule] = rules.splice(prefill.index, 1);
      const mode = prefill.modeWas && cur.mode === onMode(false, page.capabilities) ? prefill.modeWas : cur.mode;
      const left = { ...cur, rules, mode };
      const isNew = pending.some((p) => p.card.id === from.id);
      if (isNew && rules.length === 0 && left.presets.length === 0) dropPending(from.id);
      else setDraft(from.id, samePut(left, putOf(from)) ? undefined : left);
    }
    const d = drafts.all ?? putOf(all);
    place(all, rule, prefill.name, { ...drafts, all: d }, page.capabilities);
  };

  const onPick = async (r: ProcessRow) => {
    if (!page) return;
    setAdding(false);
    const mine = page.programs.find((c) => owns(c, { path: r.path, signing_id: r.signing_id, team_id: r.team_id }) === true);
    if (mine) {
      setFlash(mine.id);
      return;
    }
    const id = r.path ? { path: r.path } : r.signing_id ? { signing_id: r.signing_id, team_id: r.team_id || undefined } : undefined;
    const t = await resolveTarget({ pid: r.pid, session: r.session, name: r.name }, id && { ...id, name: r.name });
    addPending(t, r.name, page.capabilities);
  };

  const remove = (c: RuleCard) =>
    setAsk({
      text: (
        <>
          Remove the file rules of <strong>{c.name}</strong>? Its mode, presets and rules go.
          {c.created && !c.other_fields
            ? " The profile goes too: the Rules page added it, and it holds only what the page put in it (the capture settings it copied from the default profile)."
            : ""}
        </>
      ),
      yes: "Remove",
      danger: true,
      run: async () => {
        try {
          await api.del(`/v1/rules/programs/${encodeURIComponent(c.id)}`);
          setDraft(c.id, undefined);
          if (prefill?.id === c.id) setPrefill(undefined);
          await load();
        } catch (e) {
          setLoadError(asApiError(e));
        }
      },
    });

  const discard = (c: RuleCard) => {
    if (pending.some((p) => p.card.id === c.id)) dropPending(c.id);
    else setDraft(c.id, undefined);
    if (prefill?.id === c.id) setPrefill(undefined);
  };

  return (
    <section className="fill">
      <div className="tb">
        <button onClick={() => setAdding(true)} disabled={!page || invalid}>
          Add program
        </button>
        <span className="tb-scope">
          File rules for each program and for all programs. Changes apply when you save.
        </span>
        <button className="link" onClick={() => go("setup", { tab: "profiles" })}>
          Advanced: Setup → Profiles
        </button>
      </div>
      <ErrorLine error={loadError} />
      {blockError && (
        <p className="error">
          Block this could not open the program&apos;s card: {errorText(blockError)}
          {blockError.code === "edit_in_profiles" && (
            <>
              {" "}
              <button className="link" onClick={() => go("setup", { tab: "profiles" })}>
                Setup → Profiles
              </button>
            </>
          )}
        </p>
      )}
      {invalid && (
        <div className="note r-invalid" role="alert">
          <strong>The profiles file is not valid.</strong> The capture does not use it, and this page cannot edit it
          until it is fixed. Why: <span className="mono">{page?.invalid_error || "unknown"}</span>{" "}
          <button className="link" onClick={() => go("setup", { tab: "profiles" })}>
            Fix it in Setup → Profiles
          </button>
          {block && <div className="small">Block this needs a valid file: fix it, then use Block this again.</div>}
        </div>
      )}
      {note && (
        <p className="note r-pagenote" role="status">
          {note}{" "}
          <button className="link" onClick={() => setNote(undefined)}>
            Dismiss
          </button>
        </p>
      )}
      {offer && (
        <div className="r-offer" role="group" aria-label="Where the rule goes">
          <span>
            <strong>{offer.parent.name}</strong> runs <strong>{offer.name}</strong>. Put the rule on {offer.parent.name}
            {offer.parent.card ? "'s card" : " (a new card)"}? It then covers {offer.name} and the other programs{" "}
            {offer.parent.name} starts. A card of its own takes {offer.name} out of {offer.parent.name}&apos;s rules.
            Nothing is saved until you press Save.
          </span>
          <span className="r-offer-actions">
            <button className="primary" onClick={() => void choose("parent")}>
              Put it on {offer.parent.name}
            </button>
            <button onClick={() => void choose("own")}>Give {offer.name} its own card</button>
          </span>
        </div>
      )}
      <div className="pane">
        {!page && !loadError && <p className="muted pad">Loading…</p>}
        {page && !invalid && (
          <div className="r-cards">
            {cards.map((c) => {
              const pc = pending.find((p) => p.card.id === c.id);
              return (
                <CardView
                  key={c.id}
                  card={c}
                  target={pc ? pc.target : c.id}
                  isNew={!!pc}
                  presets={page.presets}
                  caps={page.capabilities}
                  draft={drafts[c.id]}
                  setDraft={(d) => setDraft(c.id, d)}
                  onSave={pc ? (d) => savePending(pc, d) : undefined}
                  onSaved={(n) => {
                    replaceCard(n);
                    setDraft(c.id, undefined);
                    if (prefill?.id === c.id) setPrefill(undefined);
                  }}
                  onDiscard={() => discard(c)}
                  onRemove={c.id === "all" || pc ? undefined : () => remove(c)}
                  prefill={prefill?.id === c.id ? prefill : undefined}
                  onPrefillIndex={(index) => setPrefill((x) => x && { ...x, index })}
                  onMoveToAll={prefill?.id === c.id && c.id !== "all" ? moveToAll : undefined}
                  flash={flash === c.id}
                />
              );
            })}
          </div>
        )}
      </div>
      {adding && <AddProgram onClose={() => setAdding(false)} onPick={(r) => void onPick(r)} />}
      {ask && (
        <Confirm
          text={ask.text}
          yes={ask.yes}
          danger={ask.danger}
          onNo={() => setAsk(undefined)}
          onYes={() => {
            const run = ask.run;
            setAsk(undefined);
            run();
          }}
        />
      )}
    </section>
  );
}

function CardView({
  card,
  target,
  isNew,
  presets,
  caps,
  draft,
  setDraft,
  onSave,
  onSaved,
  onDiscard,
  onRemove,
  prefill,
  onPrefillIndex,
  onMoveToAll,
  flash,
}: {
  card: RuleCard;
  /** The preview and check target: the card's id, or a new card's program. */
  target: string | RulesProgramAdd;
  /** A card that Save adds. */
  isNew: boolean;
  presets: RulePreset[];
  caps: RulesCapabilities;
  draft?: RuleCardPut;
  setDraft: (d: RuleCardPut | undefined) => void;
  /** Save of a new card (instead of the PUT). */
  onSave?: (d: RuleCardPut) => Promise<void>;
  onSaved: (c: RuleCard) => void;
  onDiscard: () => void;
  onRemove?: () => void;
  prefill?: Prefill;
  onPrefillIndex: (i: number) => void;
  onMoveToAll?: () => void;
  flash: boolean;
}) {
  const go = useNav();
  const all = card.id === "all";
  const stored = useMemo(() => putOf(card), [card]);
  const cur = draft ?? stored;
  const dirty = !!draft && !samePut(draft, stored);
  const ref = useRef<HTMLElement>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<ApiError>();
  const [saved, setSaved] = useState(false);
  const edit = (fn: (d: RuleCardPut) => RuleCardPut) => {
    setSaved(false);
    setDraft(fn({ ...cur, presets: [...cur.presets], preset_folders: [...cur.preset_folders], rules: cur.rules.map(cloneRule) }));
  };
  // A stable key per rule (its editor keeps typed text): moves and removes carry the keys.
  const keyN = useRef(0);
  const keys = useRef<number[]>([]);
  while (keys.current.length < cur.rules.length) keys.current.push(++keyN.current);
  if (keys.current.length > cur.rules.length) keys.current.length = cur.rules.length;

  // The draft's chain and checks, a moment after each edit (retry: again).
  const key = JSON.stringify(cur);
  const dkey = useDebounced(key, 350);
  const [check, setCheck] = useState<DraftCheck>();
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!dirty || dkey !== key) return;
    let alive = true;
    api
      .post<RulesPreviewResult>("/v1/rules/preview", { target, card: cur, checks_only: true })
      .then(
        (r) => alive && setCheck({ key, compiled: r.compiled, checks: r.checks }),
        (e) => alive && setCheck({ key, error: asApiError(e) }),
      );
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dkey, dirty, retry]);
  const fresh = dirty && check?.key === key ? check : undefined;
  // A refused draft (400, 422) cannot be saved; a failed check (the host
  // busy, gone, 5xx) can: the PUT checks it again.
  const refused = fresh?.error && (fresh.error.status === 400 || fresh.error.status === 422) ? fresh.error : undefined;
  const checkFailed = fresh?.error && !refused ? fresh.error : undefined;
  const compiled = dirty ? (fresh?.compiled ?? (fresh?.error ? [] : undefined)) : card.compiled;
  const checks = dirty ? fresh?.checks : card.warnings;
  const errors = (checks ?? []).filter((c) => c.level === "error");
  const checking = dirty && !fresh;

  useEffect(() => {
    if ((prefill || flash) && ref.current) ref.current.scrollIntoView({ block: "start" });
  }, [prefill, flash]);

  const save = async () => {
    setSaving(true);
    setSaveError(undefined);
    try {
      if (onSave) {
        await onSave(cur);
        return;
      }
      const path = all ? "/v1/rules/all" : `/v1/rules/programs/${encodeURIComponent(card.id)}`;
      const n = await api.put<RuleCard>(path, cur);
      onSaved(n);
      setSaved(true);
    } catch (e) {
      setSaveError(asApiError(e));
    } finally {
      setSaving(false);
    }
  };

  const discard = () => {
    keys.current = [];
    onDiscard();
  };

  // A card with nothing in it starts folded (not a new one).
  const [open, setOpen] = useState(all || isNew || !!prefill || cur.mode !== "off" || cur.presets.length > 0 || cur.rules.length > 0);
  useEffect(() => {
    if (prefill || flash || dirty) setOpen(true);
  }, [prefill, flash, dirty]);

  const blockAllOff = all && !caps.block_all;
  const blockOff = !all && !caps.block_programs;
  const ro = !card.editable;

  const move = (i: number, by: number) => {
    const k = keys.current;
    [k[i], k[i + by]] = [k[i + by], k[i]];
    if (prefill?.index === i) onPrefillIndex(i + by);
    else if (prefill?.index === i + by) onPrefillIndex(i);
    edit((d) => {
      const rules = [...d.rules];
      const [x] = rules.splice(i, 1);
      rules.splice(i + by, 0, x);
      return { ...d, rules };
    });
  };
  const removeRule = (i: number) => {
    keys.current.splice(i, 1);
    if (prefill && prefill.index >= i) onPrefillIndex(prefill.index === i ? -1 : prefill.index - 1);
    edit((d) => ({ ...d, rules: d.rules.filter((_, j) => j !== i) }));
  };

  return (
    <article
      ref={ref}
      className={["r-card", dirty ? "dirty" : "", prefill || flash ? "focus" : ""].join(" ").trim()}
      aria-label={card.name}
    >
      <div className="r-head">
        <div className="r-title">
          <button
            type="button"
            className={open ? "tree-tog open" : "tree-tog"}
            aria-expanded={open}
            aria-label={open ? `Fold ${card.name}` : `Show ${card.name}`}
            onClick={() => setOpen((o) => !o)}
          >
            ▸
          </button>
          <h2>{card.name}</h2>
          {!all && card.match && <span className="muted r-match mono">{matchText(card.match)}</span>}
          {all && <span className="muted r-match">Every program, the ones with their own card too.</span>}
          {isNew ? (
            <Badge tone="blue" title="Save adds this card (a profile for the program)">
              new card
            </Badge>
          ) : (
            card.created && <Badge title="The Rules page added this profile">added here</Badge>
          )}
          {dirty && <Badge tone="blue">unsaved</Badge>}
          {card.demoted && (
            <Badge tone="amber" title="A rule fails a safety check: the card runs as Watch">
              runs as Watch
            </Badge>
          )}
        </div>
        <fieldset className="r-fs" disabled={ro}>
          <Segmented radio label={`Mode for ${card.name}`} items={MODES} value={cur.mode} onChange={(m) => edit((d) => ({ ...d, mode: m }))} />
        </fieldset>
        {onRemove && (
          <button className="link r-remove" onClick={onRemove} disabled={ro} title="Remove this card's file rules">
            Remove
          </button>
        )}
      </div>
      {!open && (
        <p className="muted r-modeline">
          {MODES.find((m) => m.key === cur.mode)?.label} · {countText(cur.presets.length, "preset", "presets")} ·{" "}
          {countText(cur.rules.length, "rule", "rules")} of your own
        </p>
      )}
      {open && (
        <>
          <p className="muted r-modeline">
            {cur.mode === "off" && "Off: the rules do nothing."}
            {cur.mode === "watch" && "Watch: what a deny rule matches is reported, not blocked."}
            {cur.mode === "block" && "Block: a deny rule stops the operation."}
            {!all && " The rules apply to this program and the programs it starts."}
            {isNew && " This card is new: Save adds it."}
          </p>
          {blockAllOff && (
            <p className={cur.mode === "block" ? "note r-note" : "muted small r-note"}>
              Block for all programs is not available on this OS yet; rules run as Watch.
            </p>
          )}
          {blockOff && (
            <p className={cur.mode === "block" ? "note r-note" : "muted small r-note"}>
              Block is not available on this OS yet; rules run as Watch.
            </p>
          )}
          {card.demoted && (
            <p className="note r-note" role="status">
              This card runs as Watch, not Block: a rule fails a safety check ({card.demoted}). Change the rule, or set
              Watch, and Save.
            </p>
          )}
          {ro && (
            <p className="note r-note">
              This card cannot be edited here: {card.not_editable_reason || "the profile is managed elsewhere"}.{" "}
              <button className="link" onClick={() => go("setup", { tab: "profiles" })}>
                Setup → Profiles
              </button>
            </p>
          )}
          {card.other_fields && (
            <p className="muted small r-note">
              This profile has other settings (capture, network, …) that this page does not show. See{" "}
              <button className="link" onClick={() => go("setup", { tab: "profiles" })}>
                Setup → Profiles
              </button>
              .
            </p>
          )}
          {prefill && (
            <div className="r-prefill">
              <span>
                Draft from Block this: deny {opsText(prefill.rule.ops)} of <span className="mono">{prefill.rule.paths.join(", ")}</span>
                {all ? " for all programs" : ` for ${card.name}`}
                {isNew ? " (a new card)" : ""}. Nothing is saved until you press Save.
                {cur.mode === "watch" && " The card is in Watch: it reports, it does not block."}
                {cur.mode === "watch" && (all ? caps.block_all : caps.block_programs) && " Choose Block to block."}
                {cur.mode === "off" && " The card is Off: choose Block or Watch."}
                {ro && " This card cannot be edited here: put the rule on All programs, or edit the profile in Setup → Profiles."}
              </span>
              {onMoveToAll && <button onClick={onMoveToAll}>Put it on All programs instead</button>}
            </div>
          )}

          <fieldset className="r-fs" disabled={ro}>
            <h3>Presets</h3>
            <div className="r-presets">
              {presets.map((p) => (
                <PresetRow
                  key={p.id}
                  preset={p}
                  on={cur.presets.includes(p.id)}
                  onToggle={(on) =>
                    edit((d) => ({
                      ...d,
                      // Keep the API's preset order.
                      presets: presets.map((x) => x.id).filter((id) => (id === p.id ? on : d.presets.includes(id))),
                    }))
                  }
                  folders={p.needs_folders ? cur.preset_folders : undefined}
                  onFolders={(f) => edit((d) => ({ ...d, preset_folders: f }))}
                />
              ))}
            </div>

            <h3>
              Your rules <span className="muted">{cur.rules.length > 0 ? "checked first, in this order; the first match decides" : ""}</span>
            </h3>
            {cur.rules.length === 0 && <p className="muted small r-empty">No rules of your own.</p>}
            {cur.rules.map((r, i) => (
              <RuleEditor
                key={keys.current[i]}
                n={i}
                rule={r}
                all={all}
                last={i === cur.rules.length - 1}
                bad={(checks ?? []).some((c) => c.level === "error" && c.rule === i)}
                onChange={(nr) => edit((d) => ({ ...d, rules: d.rules.map((x, j) => (j === i ? nr : x)) }))}
                onMove={(by) => move(i, by)}
                onRemove={() => removeRule(i)}
              />
            ))}
            <button className="r-addrule" onClick={() => edit((d) => ({ ...d, rules: [...d.rules, { action: "deny", paths: [], ops: [] }] }))}>
              Add rule
            </button>
          </fieldset>

          <Checks checks={checks?.filter((c) => !(blockAllOff && c.code === "block_all_unavailable"))} invalid={refused} checking={checking} />
          {checkFailed && (
            <p className="note r-note">
              The draft could not be checked ({errorText(checkFailed)}). Save checks it again.{" "}
              <button className="link" onClick={() => setRetry((n) => n + 1)}>
                Check again
              </button>
            </p>
          )}

          <Chain compiled={compiled} presets={presets} all={all} />

          <div className="r-actions">
            <button className="primary" onClick={() => void save()} disabled={ro || !dirty || saving || !!refused || errors.length > 0}>
              {saving ? "Saving…" : "Save"}
            </button>
            <button onClick={discard} disabled={!dirty || saving}>
              Discard
            </button>
            {errors.length > 0 && <span className="error small">Fix the errors to save.</span>}
            {saved && !dirty && <span className="muted small">Saved. The capture uses it now.</span>}
          </div>
          {saveError && <p className="error">{errorText(saveError)}</p>}

          <Preview target={target} draft={cur} presets={presets} auto={!!prefill} disabled={!!refused} isAll={all} />
        </>
      )}
    </article>
  );
}

/** A switch (role switch, aria-checked). */
function Switch({ on, onChange, label }: { on: boolean; onChange: (on: boolean) => void; label: string }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label} className={on ? "switch on" : "switch"} onClick={() => onChange(!on)}>
      <span className="knob" />
    </button>
  );
}

function PresetRow({
  preset,
  on,
  onToggle,
  folders,
  onFolders,
}: {
  preset: RulePreset;
  on: boolean;
  onToggle: (on: boolean) => void;
  folders?: string[];
  onFolders: (f: string[]) => void;
}) {
  return (
    <div className={on ? "r-preset on" : "r-preset"}>
      <Switch on={on} onChange={onToggle} label={preset.label} />
      <div className="r-preset-body">
        <div className="r-preset-label">{preset.label}</div>
        <div className="muted small">{preset.description}</div>
        {on && folders && (
          <div className="r-folders">
            <span className="small">Deletes stay allowed in these folders:</span>
            <ChipInput
              items={folders}
              onChange={onFolders}
              label="Folders where deletes are allowed"
              placeholder="Type a folder, e.g. ~/src, and press Enter"
            />
            {folders.length === 0 && <span className="error small">Add at least one folder.</span>}
          </div>
        )}
        <details className="r-what">
          <summary>What this blocks</summary>
          <ul className="r-rulelist">
            {preset.rules.map((r, i) => (
              <li key={i}>
                <Badge tone={r.action === "deny" ? "red" : undefined}>{r.action}</Badge> <span className="muted">{opsText(r.ops)}:</span>{" "}
                <span className="mono">{r.paths.join(", ")}</span>
                {r.except && r.except.length > 0 && (
                  <div className="muted small r-except-line" title={r.except.map(exceptText).join("\n")}>
                    Not for: {r.except.map(exceptText).join("; ")}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </details>
      </div>
    </div>
  );
}

/** A list of strings as chips; type and press Enter (or leave the field) to add. */
function ChipInput({
  items,
  onChange,
  label,
  placeholder,
}: {
  items: string[];
  onChange: (v: string[]) => void;
  label: string;
  placeholder: string;
}) {
  const [text, setText] = useState("");
  const add = () => {
    const v = text.trim();
    setText("");
    if (v && !items.includes(v)) onChange([...items, v]);
  };
  return (
    <div className="r-chips" role="group" aria-label={label}>
      {items.map((p) => (
        <span className="r-chip" key={p}>
          <span className="mono">{p}</span>
          <button type="button" aria-label={`Remove ${p}`} title="Remove" onClick={() => onChange(items.filter((x) => x !== p))}>
            ×
          </button>
        </span>
      ))}
      <input
        value={text}
        aria-label={label}
        placeholder={placeholder}
        spellCheck={false}
        onChange={(e) => setText(e.target.value)}
        onBlur={add}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            add();
          }
        }}
      />
    </div>
  );
}

const IMITABLE = "A path can be imitated: a copy of a program at that path passes too. A team id is safer.";

function RuleEditor({
  n,
  rule,
  all,
  last,
  bad,
  onChange,
  onMove,
  onRemove,
}: {
  n: number;
  rule: FsRule;
  all: boolean;
  last: boolean;
  bad: boolean;
  onChange: (r: FsRule) => void;
  onMove: (by: number) => void;
  onRemove: () => void;
}) {
  const [kind, setKind] = useState<"path" | "signing_id" | "team_id">("path");
  const [who, setWho] = useState("");
  const addExcept = () => {
    const v = who.trim();
    if (!v) return;
    setWho("");
    onChange({ ...rule, except: [...(rule.except ?? []), { [kind]: v }] });
  };
  const label = `Rule ${n + 1}`;
  return (
    <div className={bad ? "r-rule bad" : "r-rule"} role="group" aria-label={label}>
      <div className="r-rule-head">
        <strong className="r-rule-n">{label}</strong>
        <Segmented
          radio
          label={`${label} action`}
          items={[
            { key: "deny", label: "Deny" },
            { key: "allow", label: "Allow" },
          ]}
          value={rule.action}
          onChange={(a) => onChange({ ...rule, action: a })}
        />
        <div className="r-ops" role="group" aria-label={`${label} operations`}>
          {OPS.map((o) => (
            <label key={o.id} className="check">
              <input
                type="checkbox"
                checked={rule.ops.includes(o.id)}
                onChange={(e) =>
                  onChange({ ...rule, ops: OPS.map((x) => x.id).filter((id) => (id === o.id ? e.target.checked : rule.ops.includes(id))) })
                }
              />
              {o.label}
            </label>
          ))}
        </div>
        <span className="grow" />
        <button className="icon-btn" onClick={() => onMove(-1)} disabled={n === 0} aria-label={`Move ${label} up`} title="Move up">
          ↑
        </button>
        <button className="icon-btn" onClick={() => onMove(1)} disabled={last} aria-label={`Move ${label} down`} title="Move down">
          ↓
        </button>
        <button className="link" onClick={onRemove} aria-label={`Remove ${label}`}>
          Remove
        </button>
      </div>
      {rule.ops.length === 0 && <div className="muted small">No operation checked: the rule covers all operations.</div>}
      <ChipInput
        items={rule.paths}
        onChange={(p) => onChange({ ...rule, paths: p })}
        label={`${label} paths`}
        placeholder="Add a path: ~/Documents, /etc/hosts, /**/*.pem"
      />
      {rule.paths.length === 0 && <div className="error small">Add at least one path.</div>}
      {all && (
        <div className="r-except">
          <span className="small muted">Not for these programs:</span>
          {(rule.except ?? []).map((m, i) => (
            <span className={pathOnly(m) ? "r-chip r-chip-warn" : "r-chip"} key={i} title={pathOnly(m) ? IMITABLE : undefined}>
              <span className="mono">{exceptText(m)}</span>
              <button
                type="button"
                aria-label={`Remove ${exceptText(m)}`}
                title="Remove"
                onClick={() => onChange({ ...rule, except: (rule.except ?? []).filter((_, j) => j !== i) })}
              >
                ×
              </button>
            </span>
          ))}
          <select value={kind} onChange={(e) => setKind(e.target.value as typeof kind)} aria-label={`${label}: kind of program to leave out`}>
            <option value="path">path</option>
            <option value="signing_id">signing id</option>
            <option value="team_id">team id</option>
          </select>
          <input
            value={who}
            onChange={(e) => setWho(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addExcept();
              }
            }}
            placeholder={kind === "path" ? "/usr/bin/ssh" : kind === "team_id" ? "EQHXZ8M8AV" : "com.example.app"}
            aria-label={`${label}: program to leave out`}
            spellCheck={false}
          />
          <button onClick={addExcept} disabled={!who.trim()}>
            Add
          </button>
          {((kind === "path" && who.trim() !== "") || (rule.except ?? []).some(pathOnly)) && <span className="amber small r-except-warn">{IMITABLE}</span>}
        </div>
      )}
    </div>
  );
}

function Checks({ checks, invalid, checking }: { checks?: RuleCheck[]; invalid?: ApiError; checking: boolean }) {
  if (invalid) {
    return (
      <ul className="r-checks" aria-live="polite">
        <li className="r-check error">
          <Badge tone="red">error</Badge> {errorText(invalid)}
        </li>
      </ul>
    );
  }
  if (!checks || checks.length === 0) {
    return checking ? <p className="muted small r-checking">Checking…</p> : null;
  }
  const sorted = [...checks].sort((a, b) => (a.level === b.level ? 0 : a.level === "error" ? -1 : 1));
  return (
    <ul className="r-checks" aria-live="polite">
      {sorted.map((c, i) => (
        <li key={i} className={`r-check ${c.level}`}>
          <Badge tone={c.level === "error" ? "red" : "amber"}>{c.level}</Badge> {c.message}
        </li>
      ))}
    </ul>
  );
}

/** The compiled chain: your rules, then the presets' rules, each with its origin. */
function Chain({ compiled, presets, all }: { compiled?: CompiledFsRule[]; presets: RulePreset[]; all: boolean }) {
  if (!compiled) return <p className="muted small">Rule chain: checking…</p>;
  if (compiled.length === 0) return null;
  return (
    <details className="r-chain">
      <summary>
        Rule chain: {countText(compiled.length, "rule", "rules")}, the first match decides
      </summary>
      <table className="r-chain-table">
        <thead>
          <tr>
            <th className="num">#</th>
            <th>From</th>
            <th>Action</th>
            <th>Operations</th>
            <th>Paths</th>
            {all && <th>Not for</th>}
          </tr>
        </thead>
        <tbody>
          {compiled.map((r, i) => (
            <tr key={i} className={r.origin === "builtin" ? "r-builtin" : undefined}>
              <td className="num muted">{i + 1}</td>
              <td className="nowrap" title={r.origin === "builtin" ? BUILTIN_TITLE : undefined}>
                {originLabel(r.origin, r.index, presets)}
              </td>
              <td>
                <Badge tone={r.action === "deny" ? "red" : undefined}>{r.action}</Badge>
              </td>
              <td>{opsText(r.ops)}</td>
              <td className="mono">
                {r.paths.join(", ")}
                {r.enforceable_all === false && <div className="amber small r-watchonly">only watches: no folder prefix</div>}
              </td>
              {all && (
                <td className="small muted nowrap" title={(r.except ?? []).map(exceptText).join("\n")}>
                  {(r.except ?? []).length > 0 ? countText(r.except!.length, "program", "programs") : ""}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

const RANGES: { key: string; label: string; days: number }[] = [
  { key: "1", label: "24 hours", days: 1 },
  { key: "7", label: "7 days", days: 7 },
  { key: "30", label: "30 days", days: 30 },
];

/** One preview request: the draft and range of a run (Load more pages it). */
type PreviewBody = { target: string | RulesProgramAdd; card: RuleCardPut; from: number; to: number };

type PreviewState = {
  running: boolean;
  started: number;
  result?: RulesPreviewResult;
  items: RulesPreviewItem[];
  error?: ApiError;
  canceled?: boolean;
  /** The draft and range it ran on (key: as text). */
  key: string;
  body: PreviewBody;
  more?: boolean;
};

/** The preview: what the draft would have done to the stored events. */
function Preview({
  target,
  draft,
  presets,
  auto,
  disabled,
  isAll,
}: {
  target: string | RulesProgramAdd;
  draft: RuleCardPut;
  presets: RulePreset[];
  auto: boolean;
  disabled: boolean;
  isAll: boolean;
}) {
  const [days, setDays] = useState("7");
  const [st, setSt] = useState<PreviewState>();
  const run = useRef(0);
  const now = useNow(!!st?.running);
  const home = useHome();
  const key = JSON.stringify(draft) + "/" + days;

  // A new run takes the draft and range now; Load more (after) pages the
  // run it continues, with that run's draft and range.
  const start = async (after?: string) => {
    if (after && !st) return;
    const id = ++run.current;
    const to = Date.now();
    const body: PreviewBody = after && st ? st.body : { target, card: draft, from: to - Number(days) * 86400000, to };
    const k = after && st ? st.key : key;
    setSt((s) => ({ running: true, started: Date.now(), key: k, body, items: after && s ? s.items : [], result: after ? s?.result : undefined, more: !!after }));
    try {
      const r = await api.post<RulesPreviewResult>("/v1/rules/preview", { ...body, limit: 100, after });
      if (id !== run.current || !alive.current) return;
      setSt((s) => ({ running: false, started: 0, key: k, body, result: r, items: after && s ? [...s.items, ...r.items] : r.items }));
    } catch (e) {
      if (id !== run.current || !alive.current) return;
      setSt((s) => ({ running: false, started: 0, key: k, body, items: s?.items ?? [], result: s?.result, error: asApiError(e) }));
    }
  };
  const cancel = () => {
    run.current++;
    setSt((s) => s && { ...s, running: false, canceled: true });
  };
  // A Block this draft runs at once.
  const autoRan = useRef(false);
  useEffect(() => {
    if (auto && !autoRan.current && !disabled) {
      autoRan.current = true;
      void start();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [auto, disabled]);
  // Answers after the card is gone are dropped.
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const r = st?.result;
  const stale = !!st && !st.running && st.key !== key;
  const compiled = r?.compiled ?? [];
  const label = (i: number) => (compiled[i] ? originLabel(compiled[i].origin, compiled[i].index, presets) : `#${i + 1}`);
  const range = RANGES.find((x) => x.key === days)?.label ?? `${days} days`;
  const cols: Col<RulesPreviewItem>[] = [
    { id: "t", label: "Time", className: "nowrap", render: (it) => fmtTime(it.ts) },
    {
      id: "p",
      label: "Program",
      render: (it) => (
        <span className="prog-cell" title={it.program}>
          <span className="prog-name">{it.program.split("/").pop()}</span> <span className="pid">{it.pid}</span>
        </span>
      ),
    },
    { id: "o", label: "Did", className: "nowrap", render: (it) => opsText(opClasses(it.op, it.access)) },
    {
      id: "path",
      label: "Path",
      className: "prog",
      render: (it) => (
        <div className="files-path" title={it.target_path ? `${it.path}\n→ ${it.target_path}` : it.path}>
          <span className="files-path-head">{tildePath(it.path, home)}</span>
          {it.target_path && <span className="files-path-head files-path-more muted">→ {tildePath(it.target_path, home)}</span>}
        </div>
      ),
    },
    { id: "r", label: "Rule", className: "nowrap", render: (it) => label(it.chain_index) },
    { id: "x", label: "Result", render: (it) => <Badge tone={it.result === "deny" ? "red" : undefined}>{it.result === "deny" ? "would deny" : "allowed"}</Badge> },
  ];
  const verb = draft.mode === "block" ? "would have blocked" : draft.mode === "watch" ? "would have reported" : "would have matched (mode is Off)";

  return (
    <div className="r-preview">
      <div className="r-preview-bar">
        <h3>Preview</h3>
        <Segmented radio label="Preview range" items={RANGES.map((x) => ({ key: x.key, label: x.label }))} value={days} onChange={setDays} />
        {st?.running ? (
          <>
            <span className="muted small" role="status">
              Checking the stored events… {Math.max(0, Math.round((now - st.started) / 1000))} s (it can take about 10 s)
            </span>
            <button onClick={cancel}>Cancel</button>
          </>
        ) : (
          <button onClick={() => void start()} disabled={disabled}>
            {r ? "Run again" : "Run preview"}
          </button>
        )}
        {!st && <span className="muted small">What these rules would have done to the stored file events.</span>}
      </div>
      {st?.canceled && !st.running && <p className="muted small">Canceled.</p>}
      {st?.error && <p className="error">{errorText(st.error)}</p>}
      {r && (
        <>
          {stale && <p className="note r-note">The rules or the range changed after this preview. Run it again.</p>}
          <p className="r-summary">
            In the last {range} these rules {verb}{" "}
            <strong className={r.would_block > 0 ? "red" : undefined}>{countText(r.would_block, "operation", "operations")}</strong>
            {r.would_allow_by_rule > 0 && <> and allowed {countText(r.would_allow_by_rule, "operation", "operations")} by an allow rule</>}. They
            checked {countText(r.total_ops_checked, "stored operation", "stored operations")}
            {!isAll && <> of {countText(r.programs, "process", "processes")}</>}
            {r.took_ms >= 100 && ` in ${(r.took_ms / 1000).toFixed(1)} s`}.
          </p>
          {r.partial && (
            <p className="note r-note">The scan stopped at its time limit: the counts cover only part of the range (the newest days).</p>
          )}
          {r.by_rule.length > 0 && (
            <ul className="r-byrule">
              {r.by_rule.map((b) => (
                <li key={b.chain_index}>
                  <Badge tone={compiled[b.chain_index]?.action === "deny" ? "red" : undefined}>{compiled[b.chain_index]?.action ?? "?"}</Badge>{" "}
                  {label(b.chain_index)} <span className="muted">#{b.chain_index + 1}</span> <strong>{fmtNum(b.n)}</strong>
                </li>
              ))}
            </ul>
          )}
          <Checks checks={r.checks.filter((c) => c.code === "essential_hits")} checking={false} />
          {st.items.length > 0 && (
            <div className="r-items">
              <DataTable id="rules-preview" cols={cols} rows={st.items} rowKey={(it) => `${it.day}/${it.id}`} />
              {r.next && (
                <button
                  className="more"
                  onClick={() => void start(r.next)}
                  disabled={st.running || stale}
                  title={stale ? "The rules or the range changed: run the preview again" : undefined}
                >
                  {st.running && st.more ? "Loading…" : "Load more"}
                </button>
              )}
            </div>
          )}
          <p className="muted small">{r.coverage.note}</p>
        </>
      )}
    </div>
  );
}

/**
 * A yes/no question over the page: Cancel has the focus at first, Tab
 * stays in the box, Escape is Cancel; the focus goes back after.
 */
function Confirm({ text, yes, danger, onYes, onNo }: { text: ReactNode; yes: string; danger?: boolean; onYes: () => void; onNo: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const no = useRef(onNo);
  no.current = onNo;
  const textId = useId();
  useEffect(() => {
    const back = document.activeElement instanceof HTMLElement ? document.activeElement : undefined;
    cancel.current?.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        no.current();
        return;
      }
      if (e.key !== "Tab" || !box.current) return;
      const b = [...box.current.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
      if (b.length === 0) return;
      const i = b.indexOf(document.activeElement as HTMLButtonElement);
      const n = e.shiftKey ? (i <= 0 ? b.length - 1 : i - 1) : i < 0 || i === b.length - 1 ? 0 : i + 1;
      e.preventDefault();
      b[n].focus();
    };
    window.addEventListener("keydown", key);
    return () => {
      window.removeEventListener("keydown", key);
      back?.focus();
    };
  }, []);
  return (
    <div className="modal-back" onClick={onNo}>
      <div ref={box} className="modal" role="alertdialog" aria-modal="true" aria-label="Confirm" aria-describedby={textId} onClick={(e) => e.stopPropagation()}>
        <p id={textId}>{text}</p>
        <div className="modal-actions">
          <button ref={cancel} onClick={onNo}>
            Cancel
          </button>
          <button className={danger ? "danger" : "primary"} onClick={onYes}>
            {yes}
          </button>
        </div>
      </div>
    </div>
  );
}

/** A program seen in the stored data (GET /v1/processes), one per identity. */
type Seen = { key: string; row: ProcessRow };

function identityKey(r: ProcessRow): string {
  return r.team_id || r.signing_id ? `${r.team_id}/${r.signing_id}` : r.path || r.exe;
}

/**
 * Add a program: the programs of the stored processes (last 7 days, GET
 * /v1/processes), one per identity; pick one to open its card (its own, or
 * a new one that Save adds).
 */
function AddProgram({ onClose, onPick }: { onClose: () => void; onPick: (r: ProcessRow) => void }) {
  const [q, setQ] = useState("");
  const qq = useDebounced(q.trim(), 300);
  const [rows, setRows] = useState<Seen[]>();
  const [error, setError] = useState<ApiError>();
  useEffect(() => {
    let alive = true;
    api.get<{ items: ProcessRow[] }>("/v1/processes", { from: Date.now() - 7 * 86400000, q: qq, limit: 1000 }).then(
      (p) => {
        if (!alive) return;
        const seen = new Map<string, Seen>();
        for (const r of p.items ?? []) {
          const k = identityKey(r);
          const old = seen.get(k);
          if (k && (!old || r.last_ts > old.row.last_ts)) seen.set(k, { key: k, row: r });
        }
        setRows([...seen.values()].sort((a, b) => b.row.last_ts - a.row.last_ts));
        setError(undefined);
      },
      (e) => alive && setError(asApiError(e)),
    );
    return () => {
      alive = false;
    };
  }, [qq]);
  const cols: Col<Seen>[] = [
    { id: "n", label: "Program", render: (s) => <span className="prog-name">{s.row.name}</span> },
    { id: "i", label: "Identity", className: "prog", render: (s) => <span className="mono small">{matchText({ signing_id: s.row.signing_id, team_id: s.row.team_id }) || s.row.path}</span> },
    { id: "l", label: "Last seen", className: "nowrap", render: (s) => fmtTime(s.row.last_ts) },
  ];
  return (
    <Drawer title="Add a program" sub="Programs seen in the last 7 days. Pick one to open its card." onClose={onClose}>
      <SearchField value={q} onChange={setQ} placeholder="Name or path" width={320} />
      <ErrorLine error={error} />
      <DataTable
        id="rules-add"
        cols={cols}
        rows={rows ?? []}
        rowKey={(s) => s.key}
        onRow={(s) => onPick(s.row)}
        loading={!rows}
        empty={qq ? "No program matches." : "No programs in the last 7 days."}
      />
    </Drawer>
  );
}
