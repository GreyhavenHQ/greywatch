package store

// AI analysis runs and the AI tool-call log, in meta.db.
//
// A sealed run (one that had content access) keeps its prompt, steps and
// result sealed with the store keyring, as HTTP bodies are. Steps are
// appended while the run goes on: each append is its own row in
// ai_run_steps, so appending never needs to open (unlock) earlier steps.

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AI run statuses.
const (
	AIQueued         = "queued"
	AIRunning        = "running"
	AISucceeded      = "succeeded"
	AIFailed         = "failed"
	AIBudgetExceeded = "budget_exceeded"
	AICancelled      = "cancelled"
)

// AITerminal reports whether a run status is final.
func AITerminal(status string) bool {
	switch status {
	case AISucceeded, AIFailed, AIBudgetExceeded, AICancelled:
		return true
	}
	return false
}

// ErrRunFinished: the run is already in a terminal status.
var ErrRunFinished = errors.New("store: run already finished")

// ErrNotRunOwner: the update does not carry the token of the helper that
// created the run.
var ErrNotRunOwner = errors.New("store: only the helper that created the run may update it")

const (
	// aiStaleAfter: a run still running this long after it was created was
	// cut short (the helper or the host stopped); runs last at most 5 min.
	aiStaleAfter = 10 * time.Minute
	// aiCallRetention is how long the tool-call log is kept.
	aiCallRetention = 90 * 24 * time.Hour
)

const aiSchema = `
CREATE TABLE IF NOT EXISTS ai_runs (
  id INTEGER PRIMARY KEY,
  created INTEGER NOT NULL, finished INTEGER,
  status TEXT NOT NULL, trigger TEXT NOT NULL, client TEXT NOT NULL, model TEXT NOT NULL,
  sealed INTEGER NOT NULL,
  prompt_key TEXT NOT NULL DEFAULT '', prompt BLOB,
  result_key TEXT NOT NULL DEFAULT '', result BLOB,
  title TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
  input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
  thread_id INTEGER, owner_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ai_runs_created ON ai_runs(created);
CREATE INDEX IF NOT EXISTS ai_runs_status ON ai_runs(status);
CREATE TABLE IF NOT EXISTS ai_run_steps (
  run_id INTEGER NOT NULL, seq INTEGER NOT NULL,
  key_id TEXT NOT NULL, blob BLOB NOT NULL,
  PRIMARY KEY (run_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ai_tool_calls (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  client TEXT NOT NULL, model TEXT NOT NULL, session_id TEXT NOT NULL,
  task TEXT NOT NULL, reason TEXT NOT NULL, tool TEXT NOT NULL,
  route TEXT NOT NULL, query TEXT NOT NULL,
  status INTEGER NOT NULL, bytes INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
  run_id INTEGER
);
CREATE INDEX IF NOT EXISTS ai_tool_calls_ts ON ai_tool_calls(ts);
`

// AIRunSummary is one run in the run list (no prompt, steps or result).
type AIRunSummary struct {
	ID int64 `json:"id"`
	// ThreadID is the chat the run belongs to: the id of its first run
	// (a run that is not a follow-up is its own thread).
	ThreadID int64  `json:"thread_id"`
	Created  int64  `json:"created"`
	Finished *int64 `json:"finished"`
	Status   string `json:"status"`
	Trigger  string `json:"trigger"`
	Client   string `json:"client"`
	Model    string `json:"model"`
	Sealed   bool   `json:"sealed"`
	// Title is the result's title; empty for a sealed run (it is content).
	Title        string `json:"title"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
}

// AIRunData is a whole run; Steps and Result are the runner's JSON as the
// helper sent it.
type AIRunData struct {
	AIRunSummary
	Prompt string
	Steps  []json.RawMessage
	Result json.RawMessage
	Error  string
}

// NewAIRun creates a run.
type NewAIRun struct {
	Created                time.Time
	Trigger, Client, Model string
	Prompt                 string
	Sealed                 bool
	// OwnerHash is RunTokenHash of the token the API gave the helper that
	// creates the run; every update must carry that token.
	OwnerHash string
}

// AIRunUpdate changes a running run. Zero fields are left as they are.
type AIRunUpdate struct {
	// OwnerHash is RunTokenHash of the token the update carries; it must
	// be the run's (ErrNotRunOwner).
	OwnerHash string
	// AppendSteps are runner events, appended in order.
	AppendSteps []json.RawMessage
	Status      string
	Result      json.RawMessage
	Error       *string
	// Tokens are the run's totals so far (they replace the stored values).
	InputTokens, OutputTokens *int64
}

func aiAAD(field string, id int64) []byte { return aad("meta", "ai", field, id) }

// sealOrClear seals raw JSON for a sealed run, or keeps it as is.
func (s *Store) sealOrClear(sealed bool, raw json.RawMessage, ad []byte) (string, []byte, error) {
	if !sealed {
		return "", raw, nil
	}
	return s.sealJSON(raw, ad)
}

func (s *Store) openOrClear(keyID string, blob, ad []byte) (json.RawMessage, error) {
	if keyID == "" {
		return blob, nil
	}
	var raw json.RawMessage
	err := s.openJSON(keyID, blob, ad, &raw)
	return raw, err
}

// CreateAIRun stores a new running run.
func (s *Store) CreateAIRun(n NewAIRun) (AIRunSummary, error) {
	s.aiMu.Lock()
	defer s.aiMu.Unlock()
	sum := AIRunSummary{
		Created: n.Created.UnixMilli(), Status: AIRunning, Trigger: n.Trigger,
		Client: n.Client, Model: n.Model, Sealed: n.Sealed,
	}
	tx, err := s.meta.Begin()
	if err != nil {
		return sum, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`INSERT INTO ai_runs(created,status,trigger,client,model,sealed,owner_hash) VALUES(?,?,?,?,?,?,?)`,
		sum.Created, sum.Status, sum.Trigger, sum.Client, sum.Model, n.Sealed, n.OwnerHash)
	if err != nil {
		return sum, err
	}
	if sum.ID, err = res.LastInsertId(); err != nil {
		return sum, err
	}
	// A new run is its own chat; AttachAIRun makes it a follow-up.
	sum.ThreadID = sum.ID
	raw, _ := json.Marshal(n.Prompt)
	key, blob, err := s.sealOrClear(n.Sealed, raw, aiAAD("ai_runs.prompt", sum.ID))
	if err != nil {
		return sum, err
	}
	if _, err := tx.Exec(`UPDATE ai_runs SET prompt_key=?, prompt=?, thread_id=? WHERE id=?`, key, blob, sum.ThreadID, sum.ID); err != nil {
		return sum, err
	}
	return sum, tx.Commit()
}

// UpdateAIRun appends steps and sets the status, result, error and tokens
// of a run that is not finished. A terminal status sets finished. It
// returns the new status, or ErrRunFinished (the run was cancelled or
// finished before) or ErrNotFound.
func (s *Store) UpdateAIRun(id int64, u AIRunUpdate, now time.Time) (string, error) {
	s.aiMu.Lock()
	defer s.aiMu.Unlock()
	tx, err := s.meta.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var status, owner string
	var sealed bool
	err = tx.QueryRow(`SELECT status, sealed, owner_hash FROM ai_runs WHERE id=?`, id).Scan(&status, &sealed, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	// Only the helper that created the run (any AI
	// caller could finish another's run with its own result). A run from
	// before owner_hash has none and cannot be updated: it is stale.
	if owner == "" || subtle.ConstantTimeCompare([]byte(owner), []byte(u.OwnerHash)) != 1 {
		return status, ErrNotRunOwner
	}
	if AITerminal(status) {
		return status, ErrRunFinished
	}
	if len(u.AppendSteps) > 0 {
		var seq int64
		if err := tx.QueryRow(`SELECT IFNULL(MAX(seq),0)+1 FROM ai_run_steps WHERE run_id=?`, id).Scan(&seq); err != nil {
			return "", err
		}
		raw, err := json.Marshal(u.AppendSteps)
		if err != nil {
			return "", err
		}
		key, blob, err := s.sealOrClear(sealed, raw, aiAAD(fmt.Sprintf("ai_run_steps.%d", id), seq))
		if err != nil {
			return "", err
		}
		if _, err := tx.Exec(`INSERT INTO ai_run_steps(run_id,seq,key_id,blob) VALUES(?,?,?,?)`, id, seq, key, blob); err != nil {
			return "", err
		}
	}
	if len(u.Result) > 0 && string(u.Result) != "null" {
		key, blob, err := s.sealOrClear(sealed, u.Result, aiAAD("ai_runs.result", id))
		if err != nil {
			return "", err
		}
		title := ""
		if !sealed {
			var t struct {
				Title string `json:"title"`
			}
			_ = json.Unmarshal(u.Result, &t)
			title = t.Title
		}
		if _, err := tx.Exec(`UPDATE ai_runs SET result_key=?, result=?, title=? WHERE id=?`, key, blob, title, id); err != nil {
			return "", err
		}
	}
	if u.Error != nil {
		if _, err := tx.Exec(`UPDATE ai_runs SET error=? WHERE id=?`, *u.Error, id); err != nil {
			return "", err
		}
	}
	if u.InputTokens != nil {
		if _, err := tx.Exec(`UPDATE ai_runs SET input_tokens=? WHERE id=?`, *u.InputTokens, id); err != nil {
			return "", err
		}
	}
	if u.OutputTokens != nil {
		if _, err := tx.Exec(`UPDATE ai_runs SET output_tokens=? WHERE id=?`, *u.OutputTokens, id); err != nil {
			return "", err
		}
	}
	if u.Status != "" && u.Status != status {
		status = u.Status
		var fin any
		if AITerminal(status) {
			fin = now.UnixMilli()
		}
		if _, err := tx.Exec(`UPDATE ai_runs SET status=?, finished=? WHERE id=?`, status, fin, id); err != nil {
			return "", err
		}
	}
	return status, tx.Commit()
}

// ErrNotAttachable: the run cannot join a chat (AttachAIRun).
var ErrNotAttachable = errors.New("store: run cannot join this chat")

// AttachMaxAge bounds how old a run may be when it joins a chat: the app
// attaches the run its helper just created.
const AttachMaxAge = 2 * time.Minute

// AttachAIRun makes run a follow-up in the chat that holds run chat (any
// run of it) and returns the chat's id. Only a run that the app started
// (trigger "app"), created at most AttachMaxAge before now, that is still
// its own chat with no other run in it may join (ErrNotAttachable); joining
// the chat it is in already is a no-op. ErrNotFound when either run is not
// stored.
func (s *Store) AttachAIRun(chat, run int64, now time.Time) (int64, error) {
	s.aiMu.Lock()
	defer s.aiMu.Unlock()
	tx, err := s.meta.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var thread int64
	err = tx.QueryRow(`SELECT COALESCE(thread_id,id) FROM ai_runs WHERE id=?`, chat).Scan(&thread)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var created, own int64
	var trigger string
	err = tx.QueryRow(`SELECT created, trigger, COALESCE(thread_id,id) FROM ai_runs WHERE id=?`, run).Scan(&created, &trigger, &own)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if own == thread {
		return thread, nil
	}
	var others int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM ai_runs WHERE thread_id=? AND id<>?`, run, run).Scan(&others); err != nil {
		return 0, err
	}
	switch {
	case own != run || others > 0:
		return 0, fmt.Errorf("%w: run %d is in another chat", ErrNotAttachable, run)
	case trigger != "app":
		return 0, fmt.Errorf("%w: run %d was not started by the app", ErrNotAttachable, run)
	case created < now.Add(-AttachMaxAge).UnixMilli():
		return 0, fmt.Errorf("%w: run %d is older than %s", ErrNotAttachable, run, AttachMaxAge)
	}
	if _, err := tx.Exec(`UPDATE ai_runs SET thread_id=? WHERE id=?`, thread, run); err != nil {
		return 0, err
	}
	return thread, tx.Commit()
}

// CancelAIRun marks a run cancelled unless it is already finished; it
// returns the run's status afterwards.
func (s *Store) CancelAIRun(id int64, now time.Time) (string, error) {
	s.aiMu.Lock()
	defer s.aiMu.Unlock()
	var status string
	err := s.meta.QueryRow(`SELECT status FROM ai_runs WHERE id=?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil || AITerminal(status) {
		return status, err
	}
	_, err = s.meta.Exec(`UPDATE ai_runs SET status=?, finished=? WHERE id=?`, AICancelled, now.UnixMilli(), id)
	return AICancelled, err
}

const aiSummaryCols = `id, COALESCE(thread_id,id), created, finished, status, trigger, client, model, sealed, title, input_tokens, output_tokens`

func scanAISummary(sc interface{ Scan(...any) error }, r *AIRunSummary, extra ...any) error {
	var fin sql.NullInt64
	dst := append([]any{&r.ID, &r.ThreadID, &r.Created, &fin, &r.Status, &r.Trigger, &r.Client, &r.Model, &r.Sealed, &r.Title, &r.InputTokens, &r.OutputTokens}, extra...)
	if err := sc.Scan(dst...); err != nil {
		return err
	}
	if fin.Valid {
		r.Finished = &fin.Int64
	}
	return nil
}

// AIRun returns one run. With open false the prompt, steps and result are
// left out (no key needed); with open set a sealed run's are unsealed
// (fails with seal.ErrLocked while the key is locked).
func (s *Store) AIRun(id int64, open bool) (*AIRunData, error) {
	var r AIRunData
	var pkey, rkey string
	var prompt, result []byte
	err := scanAISummary(s.meta.QueryRow(`SELECT `+aiSummaryCols+`, error, prompt_key, prompt, result_key, result FROM ai_runs WHERE id=?`, id),
		&r.AIRunSummary, &r.Error, &pkey, &prompt, &rkey, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !open {
		return &r, nil
	}
	if len(prompt) > 0 {
		raw, err := s.openOrClear(pkey, prompt, aiAAD("ai_runs.prompt", id))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &r.Prompt); err != nil {
			return nil, fmt.Errorf("store: run %d prompt: %w", id, err)
		}
	}
	if len(result) > 0 {
		if r.Result, err = s.openOrClear(rkey, result, aiAAD("ai_runs.result", id)); err != nil {
			return nil, err
		}
	}
	rows, err := s.meta.Query(`SELECT seq, key_id, blob FROM ai_run_steps WHERE run_id=? ORDER BY seq`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int64
		var key string
		var blob []byte
		if err := rows.Scan(&seq, &key, &blob); err != nil {
			return nil, err
		}
		raw, err := s.openOrClear(key, blob, aiAAD(fmt.Sprintf("ai_run_steps.%d", id), seq))
		if err != nil {
			return nil, err
		}
		var steps []json.RawMessage
		if err := json.Unmarshal(raw, &steps); err != nil {
			return nil, fmt.Errorf("store: run %d steps: %w", id, err)
		}
		r.Steps = append(r.Steps, steps...)
	}
	return &r, rows.Err()
}

// AIRuns lists runs, newest first. Only q.Limit and q.After are used.
func (s *Store) AIRuns(q Query) ([]AIRunSummary, *Cursor, error) {
	args := []any{}
	where := ""
	if q.After != nil {
		where = ` WHERE id < ?`
		args = append(args, q.After.ID)
	}
	args = append(args, q.limit())
	rows, err := s.meta.Query(`SELECT `+aiSummaryCols+` FROM ai_runs`+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AIRunSummary
	for rows.Next() {
		var r AIRunSummary
		if err := scanAISummary(rows, &r); err != nil {
			return nil, nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return out, next(out, q.limit(), func(r AIRunSummary) Cursor { return Cursor{TS: r.Created, ID: r.ID} }), nil
}

// ensureAIThreads adds ai_runs.thread_id to a meta.db written before chats
// (follow-up runs). NULL: the run is its own thread (an older run).
func ensureAIThreads(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('ai_runs') WHERE name='thread_id'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE ai_runs ADD COLUMN thread_id INTEGER`); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS ai_runs_thread ON ai_runs(thread_id)`); err != nil {
		return err
	}
	// owner_hash: runs from before have none.
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('ai_runs') WHERE name='owner_hash'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE ai_runs ADD COLUMN owner_hash TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

// RunTokenHash is what the store keeps of a run token: the token itself
// stays with the helper.
func RunTokenHash(token string) string {
	if token == "" {
		return ""
	}
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// AIThread is one chat in the chat list: a first run and its follow-ups.
type AIThread struct {
	// ID is the thread id (its first run's id).
	ID int64 `json:"id"`
	// Created is the first stored run's start, Updated the last run's.
	Created int64 `json:"created"`
	Updated int64 `json:"updated"`
	// LastRun is the id of the thread's newest run; Status its status.
	LastRun int64  `json:"last_run"`
	Status  string `json:"status"`
	// Title is the first run's result title; Prompt the start of its
	// prompt. Both are empty when the first run is sealed (Sealed).
	Title  string `json:"title"`
	Prompt string `json:"prompt"`
	Sealed bool   `json:"sealed"`
	// Runs counts the thread's runs; SealedRuns those with content.
	Runs       int `json:"runs"`
	SealedRuns int `json:"sealed_runs"`
}

// maxThreadPrompt bounds AIThread.Prompt (runes).
const maxThreadPrompt = 120

// AIThreads lists chats by their newest run, newest first. Only q.Limit and
// q.After (the last_run of the previous page's last chat) are used.
func (s *Store) AIThreads(q Query) ([]AIThread, *Cursor, error) {
	args := []any{}
	having := ""
	if q.After != nil {
		having = ` HAVING MAX(id) < ?`
		args = append(args, q.After.ID)
	}
	args = append(args, q.limit())
	rows, err := s.meta.Query(`WITH th AS (
  SELECT COALESCE(thread_id,id) AS t, MIN(id) AS first, MAX(id) AS last, COUNT(*) AS n, SUM(sealed) AS ns
  FROM ai_runs GROUP BY t`+having+`)
SELECT th.t, th.last, th.n, th.ns, f.created, f.sealed, f.title, f.prompt_key, f.prompt, l.created, l.status
FROM th JOIN ai_runs f ON f.id = th.first JOIN ai_runs l ON l.id = th.last
ORDER BY th.last DESC LIMIT ?`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AIThread
	for rows.Next() {
		var t AIThread
		var pkey string
		var prompt []byte
		if err := rows.Scan(&t.ID, &t.LastRun, &t.Runs, &t.SealedRuns, &t.Created, &t.Sealed, &t.Title, &pkey, &prompt, &t.Updated, &t.Status); err != nil {
			return nil, nil, err
		}
		if t.Sealed {
			t.Title = ""
		} else if pkey == "" && len(prompt) > 0 {
			var p string
			if json.Unmarshal(prompt, &p) == nil {
				t.Prompt = clipRunes(strings.Join(strings.Fields(p), " "), maxThreadPrompt)
			}
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return out, next(out, q.limit(), func(t AIThread) Cursor { return Cursor{TS: t.Updated, ID: t.LastRun} }), nil
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// MaxThreadRuns bounds the runs AIThreadRuns returns (the newest ones).
const MaxThreadRuns = 200

// AIThreadRuns returns the runs of the thread that holds run id (any run
// of it, or a thread id whose first run was pruned), oldest first, opened
// as AIRun does. The thread id is the first return. ErrNotFound when there
// is no such run or thread.
func (s *Store) AIThreadRuns(id int64, open bool) (int64, []*AIRunData, error) {
	thread := id
	err := s.meta.QueryRow(`SELECT COALESCE(thread_id,id) FROM ai_runs WHERE id=?`, id).Scan(&thread)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, nil, err
	}
	rows, err := s.meta.Query(`SELECT id FROM ai_runs WHERE thread_id=? OR (id=? AND thread_id IS NULL) ORDER BY id DESC LIMIT ?`,
		thread, thread, MaxThreadRuns)
	if err != nil {
		return 0, nil, err
	}
	var ids []int64
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return 0, nil, err
		}
		ids = append(ids, n)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	if len(ids) == 0 {
		return 0, nil, ErrNotFound
	}
	out := make([]*AIRunData, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		r, err := s.AIRun(ids[i], open)
		if errors.Is(err, ErrNotFound) {
			continue // pruned meanwhile
		}
		if err != nil {
			return 0, nil, err
		}
		out = append(out, r)
	}
	return thread, out, nil
}

// AITokensThisMonth sums the tokens of the runs created in now's calendar
// month (store location).
func (s *Store) AITokensThisMonth(now time.Time) (int64, error) {
	n := now.In(s.loc)
	start := time.Date(n.Year(), n.Month(), 1, 0, 0, 0, 0, s.loc)
	var sum int64
	err := s.meta.QueryRow(`SELECT IFNULL(SUM(input_tokens+output_tokens),0) FROM ai_runs WHERE created >= ?`, start.UnixMilli()).Scan(&sum)
	return sum, err
}

// AICall is one logged AI request.
type AICall struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Client     string `json:"client"`
	Model      string `json:"model"`
	SessionID  string `json:"session_id"`
	Task       string `json:"task"`
	Reason     string `json:"reason"`
	Tool       string `json:"tool"`
	Route      string `json:"route"`
	Query      string `json:"query"`
	Status     int    `json:"status"`
	Bytes      int64  `json:"bytes"`
	DurationMs int64  `json:"duration_ms"`
	RunID      *int64 `json:"run_id"`
}

// maxAICallQuery bounds the stored query string.
const maxAICallQuery = 1 << 10

// LogAICall stores a call and returns its id. Status 0 means "being
// answered" (FinishAICall sets the outcome).
func (s *Store) LogAICall(c AICall) (int64, error) {
	if len(c.Query) > maxAICallQuery {
		c.Query = c.Query[:maxAICallQuery]
	}
	res, err := s.meta.Exec(`INSERT INTO ai_tool_calls(ts,client,model,session_id,task,reason,tool,route,query,status,bytes,duration_ms,run_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.TS, c.Client, c.Model, c.SessionID, c.Task, c.Reason, c.Tool, c.Route, c.Query, c.Status, c.Bytes, c.DurationMs, c.RunID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishAICall stores a logged call's outcome.
func (s *Store) FinishAICall(id int64, status int, bytes, durationMs int64) error {
	_, err := s.meta.Exec(`UPDATE ai_tool_calls SET status=?, bytes=?, duration_ms=? WHERE id=?`, status, bytes, durationMs, id)
	return err
}

// AICallQuery selects logged calls, newest first.
type AICallQuery struct {
	// From and To bound ts (unix ms); zero means open.
	From, To int64
	// Client keeps one client's calls.
	Client string
	Limit  int
	After  *Cursor
}

// AICalls lists logged calls, newest first.
func (s *Store) AICalls(q AICallQuery) ([]AICall, *Cursor, error) {
	var conds []string
	var args []any
	if q.From > 0 {
		conds, args = append(conds, "ts >= ?"), append(args, q.From)
	}
	if q.To > 0 {
		conds, args = append(conds, "ts < ?"), append(args, q.To)
	}
	if q.Client != "" {
		conds, args = append(conds, "client = ?"), append(args, q.Client)
	}
	if q.After != nil {
		conds, args = append(conds, "id < ?"), append(args, q.After.ID)
	}
	lim := Query{Limit: q.Limit}.limit()
	args = append(args, lim)
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := s.meta.Query(`SELECT id,ts,client,model,session_id,task,reason,tool,route,query,status,bytes,duration_ms,run_id FROM ai_tool_calls`+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AICall
	for rows.Next() {
		var c AICall
		var run sql.NullInt64
		if err := rows.Scan(&c.ID, &c.TS, &c.Client, &c.Model, &c.SessionID, &c.Task, &c.Reason, &c.Tool, &c.Route, &c.Query,
			&c.Status, &c.Bytes, &c.DurationMs, &run); err != nil {
			return nil, nil, err
		}
		if run.Valid {
			c.RunID = &run.Int64
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return out, next(out, lim, func(c AICall) Cursor { return Cursor{TS: c.TS, ID: c.ID} }), nil
}

// failStaleAIRuns marks runs still running (or queued) aiStaleAfter after
// they were created as failed "interrupted": their helper or the host
// stopped before they finished.
func (s *Store) failStaleAIRuns(now time.Time) error {
	s.aiMu.Lock()
	defer s.aiMu.Unlock()
	_, err := s.meta.Exec(`UPDATE ai_runs SET status=?, error='interrupted', finished=? WHERE status IN (?,?) AND created < ?`,
		AIFailed, now.UnixMilli(), AIRunning, AIQueued, now.Add(-aiStaleAfter).UnixMilli())
	return err
}

// pruneAI applies retention to runs (keepDays, 0 = keep; the current
// month's runs stay for the token cap) and to the call log (90 days).
func (s *Store) pruneAI(now time.Time, keepDays int) error {
	if err := s.failStaleAIRuns(now); err != nil {
		return err
	}
	if keepDays > 0 {
		n := now.In(s.loc)
		cutoff := n.AddDate(0, 0, -keepDays)
		if month := time.Date(n.Year(), n.Month(), 1, 0, 0, 0, 0, s.loc); month.Before(cutoff) {
			cutoff = month
		}
		s.aiMu.Lock()
		err := s.pruneAIRuns(cutoff.UnixMilli())
		s.aiMu.Unlock()
		if err != nil {
			return err
		}
	}
	_, err := s.meta.Exec(`DELETE FROM ai_tool_calls WHERE ts < ?`, now.Add(-aiCallRetention).UnixMilli())
	return err
}

func (s *Store) pruneAIRuns(before int64) error {
	tx, err := s.meta.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM ai_run_steps WHERE run_id IN (SELECT id FROM ai_runs WHERE created < ?)`, before); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ai_runs WHERE created < ?`, before); err != nil {
		return err
	}
	return tx.Commit()
}
