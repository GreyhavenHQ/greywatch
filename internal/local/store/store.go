// Package store is the local event store: one SQLite file per
// kind (net, fs, http) per local day, plus meta.db for settings, all under one
// directory per user.
//
//	<dir>/meta.db
//	<dir>/days/2026-11-22/net.db
//	<dir>/days/2026-11-22/fs.db
//	<dir>/days/2026-11-22/http.db
//
// One file per kind per day makes retention a file delete for each kind
// (fs is kept for less time than net). Queries walk the day files from new to
// old and stop at the limit; days do not overlap, so no merge or ATTACH is
// needed.
//
// The store is written by one writer (package writer) and read by the
// desktop app's local API; WAL lets reads run during writes.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	_ "modernc.org/sqlite" // database/sql driver "sqlite"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

// Options configure a Store.
type Options struct {
	// Keys seals content; required.
	Keys *seal.Keyring
	// Location decides where a day starts; default time.Local.
	Location *time.Location
	// MaxOpenFiles bounds the cached day-file handles; default 96, so a
	// scan of the whole retention (30 days of net and http, 14 of fs)
	// does not close and reopen files. An idle handle holds no connection
	// (connIdle), so the cost of a cached file is small.
	MaxOpenFiles int
}

// Store is one user's local store.
type Store struct {
	dir  string
	loc  *time.Location
	keys *seal.Keyring
	meta *sql.DB
	enc  *zstd.Encoder
	dec  *zstd.Decoder

	mu       sync.Mutex
	files    map[string]*dayFile // key: day + "/" + kind
	lru      []string
	maxFiles int
	// writeDay is the newest day written (acquire with create): its files
	// are evicted last, so reads over many days do not close and reopen
	// the writer's files (a WAL checkpoint each time).
	writeDay string
	settings Settings

	// ftsMu orders FTS inserts (Write, read lock) against a change of the
	// search setting and the clear of one day file (write lock), so a batch
	// that read "search on" cannot commit words after the index was
	// emptied. A clear takes it one day file at a time: the writer waits
	// for one file, not for the whole store.
	ftsMu sync.RWMutex
	// clearMu runs one clear at a time and orders it against the search
	// setting. ftsClear: search was turned off and the index is not empty
	// yet (meta key 'fts_clear'); Prune tries again. Guarded by clearMu.
	clearMu  sync.Mutex
	ftsClear bool
	// vacMu runs the one-time rebuild of the day files that an older
	// version left (meta key 'fts_vacuum'); vacuumOld: it is not done yet,
	// vacDone the days it has rebuilt in this run. Guarded by vacMu.
	vacMu     sync.Mutex
	vacuumOld bool
	vacDone   map[string]bool
	// ftsWork runs the retried clear and the one-time rebuild outside the
	// writer (Prune runs on the writer's goroutine); ftsWG lets tests wait;
	// ftsErr is the last error of that work, returned by the next Prune.
	ftsWork  atomic.Bool
	ftsWG    sync.WaitGroup
	ftsErrMu sync.Mutex
	ftsErr   error

	// aiMu orders changes of AI runs (a cancel against the helper's update).
	aiMu sync.Mutex

	// Agent sessions (sessions.go). agentSet is guarded by mu.
	agentSet *agents.Set
	// procMu orders identity writes (agent, root, propagation) against
	// RetagAgents; rootCache (session → root, "" = none) is guarded by it.
	procMu    sync.Mutex
	rootCache map[string]string
	// threadRoots and svcAbove: thread_link.go. Guarded by procMu.
	threadRoots map[threadKey]threadRoot
	threadTos   map[string]bool // the sessions that a threadRoots entry goes to
	svcAbove    map[string]string
	threadGen   int64
	// lookback caches the running agent trees of the days before a
	// sessions range (lookback.go); a finished re-tag bumps lookbackGen.
	lookback    lookbackCache
	lookbackGen atomic.Uint64
	// trees keeps the rooted rows of recent days between reads; the
	// writes below mark what they change (treecache.go).
	trees treeCache
	// sessChanges counts agent sessions that started or ended since the
	// last TakeSessionChanges (the live stream's "sessions").
	sessChanges atomic.Int64
	// links caches the clients of the agent services' conversations
	// (client_link.go).
	links clientLinks
	// lost remembers the sessions whose lost exit is resolved (exits.go).
	lost lostDone
	// git caches the git folders of session start folders (scope.go).
	git gitCache
	// dayRoots: whether a day file has rows with a root (false days are
	// skipped by parent lookups). Guarded by procMu.
	dayRoots map[string]bool
	// retagMu runs one RetagAgents at a time; agentGen counts agent-list
	// changes, retagGen the last one a finished re-tag covered.
	retagMu  sync.Mutex
	agentGen atomic.Int64
	retagGen int64
	// bg tracks background work (the re-tag); closing stops it.
	bgMu    sync.Mutex
	bg      sync.WaitGroup
	closing chan struct{}
	closed  bool

	// First-seen hosts (home.go): hostsMu guards hostsCache (host → the
	// first time stored, to skip known hosts); hostsReady: the backfill
	// from the day files has finished.
	hostsMu    sync.Mutex
	hostsCache map[string]int64
	hostsReady atomic.Bool

	// Files page (files.go): per fs day file its folder classes and row
	// cache (filesDays, guarded by filesMu; each day has its own lock), the
	// background worker, and the generation of each day's fs file (fsGen,
	// guarded by mu: a removed file's caches are never kept).
	filesMu     sync.Mutex
	filesDays   map[string]*filesDay
	filesWork   filesWorker
	filesTaskMu sync.Mutex // held by a worker task; removeKind waits for it
	fsGen       map[string]uint64
}

// dayFile is one open kind file of one day.
type dayFile struct {
	day, kind string
	db        *sql.DB
	strs      map[string]int64 // interned-string cache (write side, one writer; write.go)
	strsBytes int              // what strs holds, by strCacheEntryBytes
	refs      int              // users holding it (guarded by Store.mu)
	evicted   bool             // out of the cache; close at refs == 0
	// rollups: the file has its kind's per-process rollup (rollupTable).
	rollups bool
	// netSessIdx: a net file with the events_net(session, ts) index (new
	// files since the session timeline): per-session frame reads are cheap.
	netSessIdx bool
	// catIdx: an fs file with the fs_files_ts index (files.go); oldIdx:
	// with the fs_cat_ts index of an earlier build (dropped by the worker).
	catIdx atomic.Bool
	oldIdx atomic.Bool
	// targetIdx: an fs file with the fs_target_ts index (scope.go). The
	// files worker builds it in a file written before it, outside s.mu.
	targetIdx atomic.Bool
	// gen is the day's fs generation when the file was opened (fsGen).
	gen uint64
}

// Settings are the user's store settings (meta.db).
type Settings struct {
	// RetentionDays per kind. 0 means keep until the disk cap removes it.
	RetentionDays map[string]int `json:"retention_days"`
	// DiskCapBytes bounds the whole store; the oldest days go first.
	DiskCapBytes int64 `json:"disk_cap_bytes"`
	// ConversationSearch builds the FTS index of conversation text (off by
	// default, because the index holds sealed words in clear).
	ConversationSearch bool `json:"conversation_search"`
	// KeylogCapture turns on the key-log tier: pinned
	// apps that write SSLKEYLOGFILE are recorded and decrypted. Off by
	// default.
	KeylogCapture bool `json:"keylog_capture"`
	// CAEnvSession sets SSL_CERT_FILE and REQUESTS_CA_BUNDLE for the user's
	// session (not on Linux), so Python and OpenSSL tools
	// trust the capture certificate with no shell step. Off by default:
	// the variables replace a tool's own trust store.
	CAEnvSession bool `json:"ca_env_session"`
	// AIAccess lets the greywatch-ai helper (MCP and runs) read the API.
	// Off by default.
	AIAccess bool `json:"ai_access"`
	// AIContent lets AI requests reach content routes (bodies, turns,
	// search); it needs AIAccess too. Off by default.
	AIContent bool `json:"ai_content"`
	// AIMonthlyTokenCap bounds the tokens of the runs created in a calendar
	// month; 0 = no cap.
	AIMonthlyTokenCap int64 `json:"ai_monthly_token_cap"`
	// PQIgnoreHosts are AI hosts the user accepted without a post-quantum
	// key exchange: their connections do not alert. The
	// key exchange is still recorded.
	PQIgnoreHosts []string `json:"pq_ignore_hosts"`
	// ScopeCheck flags the files an agent session changes outside its
	// start folder. On by default.
	ScopeCheck bool `json:"scope_check"`
	// ScopeAllowed are glob patterns of paths a session may change outside
	// its folder (tool caches): agents.DefaultScopeAllowed until the user
	// changes them.
	ScopeAllowed []string `json:"scope_allowed"`
}

// DefaultSettings are used until the user changes them.
func DefaultSettings() Settings {
	return Settings{
		RetentionDays: map[string]int{KindNet: 30, KindHTTP: 30, KindFs: 14, KindAudit: 30},
		DiskCapBytes:  10 << 30,
		ScopeCheck:    true,
		ScopeAllowed:  append([]string{}, agents.DefaultScopeAllowed...),
	}
}

// Open opens (or creates) the store in dir.
func Open(dir string, opt Options) (*Store, error) {
	if opt.Keys == nil {
		return nil, errors.New("store: Keys is required")
	}
	if opt.Location == nil {
		opt.Location = time.Local
	}
	if opt.MaxOpenFiles <= 0 {
		opt.MaxOpenFiles = 96
	}
	if err := os.MkdirAll(filepath.Join(dir, "days"), 0o700); err != nil {
		return nil, err
	}
	meta, err := openSQLite(filepath.Join(dir, "meta.db"), cacheWrite)
	if err != nil {
		return nil, err
	}
	if _, err := meta.Exec(metaSchema); err != nil {
		_ = meta.Close()
		return nil, fmt.Errorf("store: meta schema: %w", err)
	}
	if err := ensureAIThreads(meta); err != nil {
		_ = meta.Close()
		return nil, fmt.Errorf("store: meta schema: %w", err)
	}
	// One encoder per CPU (the default) each kept a 16 MiB history once
	// used: 128 MiB in a heap profile of Greywatch. Only the writer and
	// AI runs compress, so two are enough; lower memory keeps the history
	// at the window (8 MiB) plus one block. The window, so the ratio, is
	// the same.
	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(2), zstd.WithLowerEncoderMem(true))
	dec, _ := zstd.NewReader(nil)
	s := &Store{
		dir: dir, loc: opt.Location, keys: opt.Keys, meta: meta, enc: enc, dec: dec,
		files: map[string]*dayFile{}, maxFiles: opt.MaxOpenFiles,
		rootCache: map[string]string{}, dayRoots: map[string]bool{}, closing: make(chan struct{}),
	}
	if s.settings, err = s.loadSettings(); err != nil {
		_ = s.Close()
		return nil, err
	}
	var pending string
	err = s.meta.QueryRow(`SELECT v FROM settings WHERE k='fts_clear'`).Scan(&pending)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		_ = s.Close()
		return nil, err
	}
	s.ftsClear = pending == "1"
	if err := s.loadVacuumMark(); err != nil {
		_ = s.Close()
		return nil, err
	}
	setTempDir(meta, dir)
	if err := s.failStaleAIRuns(time.Now()); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.openAgents(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.openHostsSeen(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if s.vacuumOld {
		s.startFTSWork() // the one-time rebuild, outside Open
	}
	return s, nil
}

// Close stops background work and closes every file.
func (s *Store) Close() error {
	s.bgMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.closing)
	}
	s.bgMu.Unlock()
	s.bg.Wait()
	s.trees.close()
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	for k := range s.files {
		s.evictLocked(k)
	}
	s.lru = nil
	if err := s.meta.Close(); err != nil && first == nil {
		first = err
	}
	s.dec.Close()
	return first
}

// SQLite page cache per connection, in KiB (a negative cache_size). Each
// connection fills its own cache, so the memory is connections × size: the
// writer's files keep a large one; a past day's files are read in scans
// and get a small one.
const (
	cacheWrite = 65536 // 64 MiB: meta.db and the files the writer creates
	cacheRead  = 2048  // 2 MiB (SQLite's default): other days, read once per scan
)

// connIdle closes a connection that was idle this long, and with it its
// page cache: a day file a query read once does not keep its memory. (At 8
// MiB and 60 s, about 1 GB of caches stayed for a minute after a scan of a
// 6 GB store.)
const connIdle = 15 * time.Second

func openSQLite(path string, cacheKiB int) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=cache_size(-%d)", path, cacheKiB)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(connIdle)
	return db, nil
}

// DayOf returns the local day of a unix-millisecond time.
func (s *Store) DayOf(tsMs int64) string {
	return time.UnixMilli(tsMs).In(s.loc).Format("2006-01-02")
}

// ErrBadDay: a day name is not YYYY-MM-DD.
var ErrBadDay = errors.New("store: day must be YYYY-MM-DD")

// ValidDay reports whether day is a YYYY-MM-DD day name. A day is joined
// into a file path and an SQLite DSN, so anything else ("..", "/", "?")
// must never reach them.
func ValidDay(day string) bool {
	t, err := time.Parse("2006-01-02", day)
	return err == nil && t.Format("2006-01-02") == day
}

func (s *Store) dayDir(day string) string { return filepath.Join(s.dir, "days", day) }

func (s *Store) filePath(day, kind string) string {
	return filepath.Join(s.dayDir(day), kind+".db")
}

// acquire returns the open handle for a day's kind file; the caller must
// release it. With create false it returns (nil, nil) when the file does not
// exist.
func (s *Store) acquire(day, kind string, create bool) (*dayFile, error) {
	if !ValidDay(day) {
		return nil, ErrBadDay
	}
	key := day + "/" + kind
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.files[key]; ok {
		s.touchLocked(key)
		f.refs++
		return f, nil
	}
	path := s.filePath(day, kind)
	_, statErr := os.Stat(path)
	exists := statErr == nil
	if !exists && !create {
		return nil, nil
	}
	if !exists {
		if err := os.MkdirAll(s.dayDir(day), 0o700); err != nil {
			return nil, err
		}
	}
	cache := cacheRead
	if create || day >= s.DayOf(time.Now().UnixMilli()) {
		cache = cacheWrite // the writer's day, also when a read opens it first
	}
	db, err := openSQLite(path, cache)
	if err != nil {
		return nil, err
	}
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		_ = db.Close()
		return nil, err
	}
	switch {
	case v == schemaVersion, v == schemaV3:
	case v > 0 && v < schemaV3:
		if err := migrateDayFile(db, kind, v); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: migrate %s: %w", path, err)
		}
	case v == 0:
		if err := initDayFile(db, kind); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: init %s: %w", path, err)
		}
	default:
		_ = db.Close()
		return nil, fmt.Errorf("store: %s has schema %d, want %d", path, v, schemaVersion)
	}
	if kind == KindNet {
		if err := ensureProcSchema(db); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: processes table %s: %w", path, err)
		}
		if err := ensureNetTLS(db); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: net_tls table %s: %w", path, err)
		}
	}
	if kind == KindHTTP {
		if err := ensureHTTPPlain(db); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: plain columns %s: %w", path, err)
		}
	}
	if idx := appIndex[kind]; idx != "" {
		// Under s.mu, but short: 0.03 s for a 274 MB file with 3 million
		// rows (a drop only frees the pages), and one time for each file.
		// An error does not fail the open: the index is of no use, but a
		// file that keeps it (a full disk, a read-only file) reads and
		// writes correctly.
		_, _ = db.Exec(`DROP INDEX IF EXISTS ` + idx)
	}
	f := &dayFile{day: day, kind: kind, db: db, strs: map[string]int64{}, refs: 1}
	if t := rollupTable[kind]; t != "" {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, t).Scan(&n); err != nil {
			_ = db.Close()
			return nil, err
		}
		f.rollups = n > 0
	}
	if kind == KindNet {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='net_session_ts'`).Scan(&n); err != nil {
			_ = db.Close()
			return nil, err
		}
		f.netSessIdx = n > 0
	}
	if kind == KindFs {
		ok, old, target, err := hasFsIndexes(db)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		f.catIdx.Store(ok)
		f.oldIdx.Store(old)
		f.targetIdx.Store(target)
		f.gen = s.fsGen[day]
	}
	s.files[key] = f
	s.lru = append(s.lru, key)
	if create && day > s.writeDay {
		s.writeDay = day
	}
	for len(s.lru) > s.maxFiles {
		victim := s.lru[0]
		for _, k := range s.lru {
			if s.files[k].day != s.writeDay {
				victim = k
				break
			}
		}
		s.evictLocked(victim)
	}
	return f, nil
}

// release gives back a handle from acquire.
func (s *Store) release(f *dayFile) {
	if f == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f.refs--
	if f.evicted && f.refs == 0 {
		_ = f.db.Close()
	}
}

// evictLocked drops a file from the cache; it is closed now, or when its last
// user releases it.
func (s *Store) evictLocked(key string) {
	f, ok := s.files[key]
	if !ok {
		return
	}
	delete(s.files, key)
	for i, k := range s.lru {
		if k == key {
			s.lru = append(s.lru[:i:i], s.lru[i+1:]...)
			break
		}
	}
	f.evicted = true
	if f.refs == 0 {
		_ = f.db.Close()
	}
}

func migrateDayFile(db *sql.DB, kind string, from int) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// An old file has the columns of version 3: it goes to that version,
	// not to the version of a new file.
	for v := from + 1; v <= schemaV3; v++ {
		if _, err := tx.Exec(migrations[v][kind]); err != nil {
			return fmt.Errorf("to v%d: %w", v, err)
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaV3)); err != nil {
		return err
	}
	return tx.Commit()
}

// appIndex is the index on (app, ts) that an event table had. The app
// column holds one constant value, so the index only cost an update on each
// insert. A file keeps its schema version without it, and a build that
// still creates it in new files reads such a file too.
var appIndex = map[string]string{KindNet: "net_app_ts", KindFs: "fs_app_ts", KindHTTP: "http_app_ts"}

// ensureHTTPPlain adds the plain HTTP columns and their index to an HTTP
// day file written before them.
func ensureHTTPPlain(db *sql.DB) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info('events_http')`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return err
		}
		have[n] = true
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range httpPlainCols {
		if !have[c] {
			if _, err := db.Exec(`ALTER TABLE events_http ADD COLUMN ` + c + ` INTEGER`); err != nil {
				return err
			}
		}
	}
	if _, err = db.Exec(httpPlainIndex); err != nil {
		return err
	}
	return ensureCacheCols(db)
}

// dissectedCacheCols are the prompt-cache columns of events_http_dissected
// (the part of input_tokens the provider served from, and wrote to, its
// cache), and via_session: the strs id of the agent service that sent a
// call stored with its client's session (client_link.go; NULL on every
// other call). Day files written before them gain them when they open;
// their rows read as 0 or NULL.
var dissectedCacheCols = []string{"cache_read_tokens", "cache_write_tokens", "via_session"}

func ensureCacheCols(db *sql.DB) error {
	for _, c := range dissectedCacheCols {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('events_http_dissected') WHERE name = ?`, c).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE events_http_dissected ADD COLUMN ` + c + ` INTEGER`); err != nil {
				return err
			}
		}
	}
	return nil
}

func initDayFile(db *sql.DB, kind string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(daySchema[kind]); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) touchLocked(key string) {
	for i, k := range s.lru {
		if k == key {
			s.lru = append(append(s.lru[:i:i], s.lru[i+1:]...), key)
			return
		}
	}
}

func (s *Store) closeFileLocked(day, kind string) { s.evictLocked(day + "/" + kind) }

// Days lists the days on disk, newest first.
func (s *Store) Days() ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(s.dir, "days"))
	if err != nil {
		return nil, err
	}
	var days []string
	for _, e := range ents {
		if _, err := time.Parse("2006-01-02", e.Name()); e.IsDir() && err == nil {
			days = append(days, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(days)))
	return days, nil
}

// --- settings ----------------------------------------------------------------

func (s *Store) loadSettings() (Settings, error) {
	st := DefaultSettings()
	var raw string
	err := s.meta.QueryRow(`SELECT v FROM settings WHERE k='store'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return DefaultSettings(), fmt.Errorf("store: settings: %w", err)
	}
	return st, nil
}

// Settings returns the current settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.settings
	cp.PQIgnoreHosts = append([]string{}, s.settings.PQIgnoreHosts...)
	cp.ScopeAllowed = append([]string{}, s.settings.ScopeAllowed...)
	cp.RetentionDays = map[string]int{}
	for k, v := range s.settings.RetentionDays {
		cp.RetentionDays[k] = v
	}
	return cp
}

// PQIgnored reports whether host is in Settings.PQIgnoreHosts, in normal form, without copying the settings.
func (s *Store) PQIgnored(host string) bool {
	h := normHost(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.settings.PQIgnoreHosts {
		if normHost(x) == h {
			return true
		}
	}
	return false
}

// SetSettings stores new settings. Turning conversation search off also
// empties every FTS index, so no clear text of sealed turns stays behind.
// When that fails the setting is still off and the clear is kept pending:
// Prune tries again (also after a restart).
func (s *Store) SetSettings(st Settings) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	s.clearMu.Lock()
	defer s.clearMu.Unlock()
	if st.ConversationSearch && s.ftsClear {
		// An earlier clear did not finish: finish it before new words go
		// in (search is still off meanwhile, so no batch adds any).
		if err := s.clearDays(); err != nil {
			return err
		}
	}
	s.ftsMu.Lock()
	wasOn := s.Settings().ConversationSearch
	turnOff := wasOn && !st.ConversationSearch
	if turnOff {
		// Pending first: a crash or a failed clear after the save below
		// leaves it set, and Prune clears the index later.
		if err := s.setFTSClear(true); err != nil {
			s.ftsMu.Unlock()
			return err
		}
	}
	if _, err := s.meta.Exec(`INSERT INTO settings(k,v) VALUES('store',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, string(raw)); err != nil {
		s.ftsMu.Unlock()
		return err
	}
	s.mu.Lock()
	s.settings = st
	s.mu.Unlock()
	// From here every batch reads "search off": the clear can let the
	// writer go on between day files.
	s.ftsMu.Unlock()
	if turnOff {
		return s.clearDays()
	}
	return nil
}

// setFTSClear stores the pending-clear mark. Caller holds clearMu.
func (s *Store) setFTSClear(on bool) error {
	var err error
	if on {
		_, err = s.meta.Exec(`INSERT INTO settings(k,v) VALUES('fts_clear','1') ON CONFLICT(k) DO UPDATE SET v=excluded.v`)
	} else {
		_, err = s.meta.Exec(`DELETE FROM settings WHERE k='fts_clear'`)
	}
	if err == nil {
		s.ftsClear = on
	}
	return err
}

// startFTSWork runs, outside the caller, a clear that failed or was cut
// short and the one-time rebuild (Prune runs on the writer's goroutine,
// which must not wait for them). One run at a time.
func (s *Store) startFTSWork() {
	if !s.ftsWork.CompareAndSwap(false, true) {
		return
	}
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.closed {
		s.ftsWork.Store(false)
		return
	}
	s.bg.Add(1)
	s.ftsWG.Add(1)
	go func() {
		defer s.bg.Done()
		defer s.ftsWG.Done()
		defer s.ftsWork.Store(false)
		s.clearMu.Lock()
		var err error
		if s.ftsClear {
			err = s.clearDays()
		}
		s.clearMu.Unlock()
		err = errors.Join(err, s.vacuumOldDays())
		if errors.Is(err, errClosing) {
			err = nil
		}
		s.ftsErrMu.Lock()
		s.ftsErr = err
		s.ftsErrMu.Unlock()
	}()
}

// takeFTSErr returns and forgets the last error of the background work.
func (s *Store) takeFTSErr() error {
	s.ftsErrMu.Lock()
	defer s.ftsErrMu.Unlock()
	err := s.ftsErr
	s.ftsErr = nil
	return err
}

// clearDays empties every day's FTS index and drops the pending mark. It
// takes ftsMu for one day file at a time: the setting is already off, so
// the batches written in between add no index rows. Caller holds clearMu.
func (s *Store) clearDays() error {
	days, err := s.Days()
	if err != nil {
		return err
	}
	for _, d := range days {
		if s.isClosing() {
			return errClosing
		}
		if err := s.onDayHTTP(d, clearDayFTS); err != nil {
			return fmt.Errorf("store: clear search index %s: %w", d, err)
		}
		if testHookClearedDay != nil {
			testHookClearedDay(d)
		}
	}
	return s.setFTSClear(false)
}

// Test hooks: testHookClearedDay runs after each day of a clear (ftsMu not
// held); testHookVacuum replaces the VACUUM of a clear when it is set.
var (
	testHookClearedDay func(day string)
	testHookVacuum     func() error
)

// onDayHTTP runs fn on day's HTTP file, if there is one, under ftsMu.
func (s *Store) onDayHTTP(day string, fn func(*sql.DB) error) error {
	s.ftsMu.Lock()
	defer s.ftsMu.Unlock()
	f, err := s.acquire(day, KindHTTP, false)
	if err != nil || f == nil {
		return err
	}
	defer s.release(f)
	return fn(f.db)
}

// isClosing reports whether Close has begun.
func (s *Store) isClosing() bool {
	select {
	case <-s.closing:
		return true
	default:
		return false
	}
}

// clearDayFTS empties one day's index. secure_delete zeroes the freed
// pages, and the checkpoint moves them into the file and truncates the WAL,
// so the words are not left in free pages or old WAL frames. Both are
// per connection, so one connection does all of it.
//
// secure_delete acts only on this connection's deletes: while search was
// on, FTS5 rewrote and merged its segments on the writer's connections
// without it, and old words stayed in the unused space of pages still in
// use (3 of 1,200 words in a test of 60 batches, with an empty free list). VACUUM rebuilds the file from the live rows, so
// no free page or unused space in a page is left. It runs before
// delete-all: a retry after a failed VACUUM still finds the index rows and
// runs it again (after delete-all it would see no rows, and new rows may
// have reused the free pages). delete-all then zeroes
// what it frees.
// It costs a copy of the day file (0.8 s for 200 MB on an M-series Mac),
// only for the days that hold index rows or have free pages, while the
// writer waits for this file (ftsMu); its queue keeps the frames meanwhile.
func clearDayFTS(db *sql.DB) error {
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.ExecContext(ctx, `PRAGMA secure_delete = ON`); err != nil {
		return err
	}
	// A day written while search was off has no index rows and, unless an
	// earlier clear left them, no free pages: it needs no VACUUM.
	var indexed bool
	var free int
	if err := c.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM conv_fts_docsize)`).Scan(&indexed); err != nil {
		return err
	}
	if err := c.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
		return err
	}
	if indexed || free > 0 {
		if testHookVacuum != nil {
			if err := testHookVacuum(); err != nil {
				return err
			}
		}
		if _, err := c.ExecContext(ctx, `VACUUM`); err != nil {
			return err
		}
	}
	// Contentless FTS5 tables are emptied with the 'delete-all' command.
	if _, err := c.ExecContext(ctx, `INSERT INTO conv_fts(conv_fts) VALUES('delete-all')`); err != nil {
		return err
	}
	return checkpointTruncate(ctx, c)
}

// checkpointTruncate moves the WAL into the file and truncates it.
func checkpointTruncate(ctx context.Context, c *sql.Conn) error {
	var busy, logged, moved int
	if err := c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &moved); err != nil {
		return err
	}
	if busy != 0 {
		return errors.New("WAL checkpoint blocked by a reader")
	}
	return nil
}

// loadVacuumMark reads whether the one-time rebuild is done. A new store
// (no day yet) needs none: its clears rebuild what they empty.
func (s *Store) loadVacuumMark() error {
	var done string
	err := s.meta.QueryRow(`SELECT v FROM settings WHERE k='fts_vacuum'`).Scan(&done)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	days, err := s.Days()
	if err != nil {
		return err
	}
	if len(days) == 0 {
		_, err = s.meta.Exec(`INSERT INTO settings(k,v) VALUES('fts_vacuum','1')`)
		return err
	}
	s.vacuumOld = true // Open starts it when the store is ready
	return nil
}

// vacuumOldDays rebuilds every day's HTTP file once:
// a clear by an older version (before this rebuild) left words in the
// unused space of pages, and a day has no index rows after it, so no later
// clear finds it. Each file is rebuilt under ftsMu, one at a time; the
// index rows of a day written with search on stay. It is marked done in
// meta.db when every day is rebuilt; after an error the next Prune goes on
// with the days not done yet.
func (s *Store) vacuumOldDays() error {
	s.vacMu.Lock()
	defer s.vacMu.Unlock()
	if !s.vacuumOld {
		return nil
	}
	if s.vacDone == nil {
		s.vacDone = map[string]bool{}
	}
	days, err := s.Days()
	if err != nil {
		return err
	}
	for _, d := range days {
		if s.isClosing() {
			return errClosing
		}
		if s.vacDone[d] {
			continue
		}
		if err := s.onDayHTTP(d, vacuumDay); err != nil {
			return fmt.Errorf("store: rebuild %s: %w", d, err)
		}
		s.vacDone[d] = true
	}
	if _, err := s.meta.Exec(`INSERT INTO settings(k,v) VALUES('fts_vacuum','1') ON CONFLICT(k) DO UPDATE SET v=excluded.v`); err != nil {
		return err
	}
	s.vacuumOld = false
	return nil
}

// vacuumDay rebuilds one day file and truncates its WAL.
func vacuumDay(db *sql.DB) error {
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.ExecContext(ctx, `VACUUM`); err != nil {
		return err
	}
	return checkpointTruncate(ctx, c)
}

// tempDirOnce sets SQLite's folder for temporary files once per process.
var tempDirOnce sync.Once

// setTempDir makes SQLite put its temporary files (VACUUM writes a whole
// copy of a day file) in <store>/tmp: on the store's volume, where its
// free space is planned, and not in a shared temp folder. The setting is global to the process; SQLite skips a folder that
// is gone or not writable and falls back to its default.
func setTempDir(meta *sql.DB, dir string) {
	tempDirOnce.Do(func() {
		tmp := filepath.Join(dir, "tmp")
		if err := os.MkdirAll(tmp, 0o700); err != nil {
			return
		}
		_, _ = meta.Exec(`PRAGMA temp_store_directory = '` + strings.ReplaceAll(tmp, "'", "''") + `'`)
	})
}

// --- retention ---------------------------------------------------------------

// PruneResult reports what Prune removed.
type PruneResult struct {
	Removed []string // "day/kind" files removed
	Bytes   int64    // store size after pruning
}

// Prune applies retention (the user's settings): kind files older than their
// retention go, then
// whole days, oldest first, while the store is over the disk cap. Today's
// files are never removed.
func (s *Store) Prune(now time.Time) (PruneResult, error) {
	st := s.Settings()
	today := now.In(s.loc).Format("2006-01-02")
	days, err := s.Days()
	if err != nil {
		return PruneResult{}, err
	}
	var res PruneResult
	// A file that cannot be removed now (a query still holds it)
	// does not stop the pass: the other days are pruned, and the next pass
	// tries it again. The errors are returned together at the end.
	var errs []error
	for _, d := range days {
		if d == today {
			continue
		}
		dt, _ := time.ParseInLocation("2006-01-02", d, s.loc)
		for _, k := range kinds {
			keep := st.RetentionDays[k]
			if _, set := st.RetentionDays[k]; !set && k == KindAudit {
				keep = st.RetentionDays[KindNet] // settings saved before the audit log
			}
			if keep <= 0 {
				continue
			}
			cutoff := now.In(s.loc).AddDate(0, 0, -keep)
			if dt.Before(time.Date(cutoff.Year(), cutoff.Month(), cutoff.Day(), 0, 0, 0, 0, s.loc)) {
				ok, err := s.removeKindKeepChanges(d, k, dt, now)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				if ok {
					res.Removed = append(res.Removed, d+"/"+k)
				}
			}
		}
	}
	// AI runs follow the HTTP retention.
	if err := s.pruneAI(now, st.RetentionDays[KindHTTP]); err != nil {
		return res, err
	}
	size, sizes, err := s.diskUsage()
	if err != nil {
		return res, err
	}
	if st.DiskCapBytes > 0 {
		dt := func(d string) time.Time {
			t, _ := time.ParseInLocation("2006-01-02", d, s.loc)
			return t
		}
		days, _ = s.Days()
		for i := len(days) - 1; i >= 0 && size > st.DiskCapBytes; i-- {
			d := days[i]
			if d == today {
				break
			}
			removed := true
			for _, k := range kinds {
				ok, err := s.removeKindKeepChanges(d, k, dt(d), now)
				if err != nil {
					errs = append(errs, err)
					removed = false
					continue
				}
				if ok {
					res.Removed = append(res.Removed, d+"/"+k)
				}
			}
			if !removed {
				// Never remove a newer day in place of an older one that
				// is busy: the next pass goes on from here.
				break
			}
			size -= sizes[d]
		}
	}
	// A day that kept its change records freed less than its whole size.
	if exact, _, err := s.diskUsage(); err == nil {
		size = exact
	}
	res.Bytes = size
	// The first-seen hosts never outlive the events (the
	// domain history stayed in meta.db whatever the retention).
	if err := s.pruneHostsSeen(); err != nil {
		return res, err
	}
	// After retention, which may have removed a day the clear failed on.
	// The work runs outside the writer; its last error comes back here.
	if err := s.takeFTSErr(); err != nil {
		errs = append(errs, err)
	}
	s.startFTSWork()
	return res, errors.Join(errs...)
}

// removeFile is os.Remove (tests make it fail, as for a file that is
// still open and cannot be removed).
var removeFile = os.Remove

// removeKind deletes one kind file of a day (and its WAL), and the day
// directory once it is empty.
func (s *Store) removeKind(day, kind string) (bool, error) {
	if kind == KindFs {
		// Not while the Files worker holds the file (the remove of an
		// open file can fail); its caches go, and a new file of the day
		// is a new generation.
		s.filesTaskMu.Lock()
		defer s.filesTaskMu.Unlock()
	}
	s.mu.Lock()
	s.closeFileLocked(day, kind)
	if kind == KindFs {
		if s.fsGen == nil {
			s.fsGen = map[string]uint64{}
		}
		s.fsGen[day]++
	}
	s.mu.Unlock()
	if kind == KindFs {
		s.dropFiles(day)
	}
	if kind == KindNet {
		defer s.trees.markDay(day) // after the file is gone
	}
	p := s.filePath(day, kind)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	for _, suf := range []string{"", "-wal", "-shm"} {
		if err := removeFile(p + suf); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if ents, err := os.ReadDir(s.dayDir(day)); err == nil && len(ents) == 0 {
		_ = os.Remove(s.dayDir(day))
	}
	return true, nil
}

// ChangeRetentionDays is how long the change records (audit.KindChange:
// the changes to the settings, profiles and rules) are kept at least. It is
// fixed: the audit retention and the disk limit are settings, and a
// confirmed change of them must not delete the record of that change, or of
// the changes before it. A longer audit retention keeps them longer.
const ChangeRetentionDays = 365

// removeKindKeepChanges removes a day's kind file for retention or the disk
// limit. An audit file younger than ChangeRetentionDays keeps its change
// records: only its capture audit goes (stripAudit). It reports whether
// anything was removed.
func (s *Store) removeKindKeepChanges(day, kind string, dt, now time.Time) (bool, error) {
	if kind != KindAudit {
		return s.removeKind(day, kind)
	}
	cutoff := now.In(s.loc).AddDate(0, 0, -ChangeRetentionDays)
	if dt.Before(time.Date(cutoff.Year(), cutoff.Month(), cutoff.Day(), 0, 0, 0, 0, s.loc)) {
		return s.removeKind(day, kind)
	}
	return s.stripAudit(day)
}

// stripAudit removes everything but the change records from a day's audit
// file: the counters and samples of the other kinds, and the strings only
// they used (hosts, programs). A file with no change record is removed
// whole. Prune runs on the writer's goroutine, so no write to the file runs
// beside this one.
func (s *Store) stripAudit(day string) (bool, error) {
	if _, err := os.Stat(s.filePath(day, KindAudit)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var changes, others int
	stripped := false
	err := s.inTx(day, KindAudit, func(f *dayFile, tx *sql.Tx) error {
		const isChange = `kind IN (SELECT id FROM strs WHERE s = ?)`
		if err := tx.QueryRow(`SELECT (SELECT COUNT(*) FROM audit_counts WHERE `+isChange+`),
			(SELECT COUNT(*) FROM audit_counts WHERE NOT `+isChange+`) + (SELECT COUNT(*) FROM audit_samples WHERE NOT `+isChange+`)`,
			string(audit.KindChange), string(audit.KindChange), string(audit.KindChange)).Scan(&changes, &others); err != nil {
			return err
		}
		if changes == 0 || others == 0 {
			return nil // removed whole below, or stripped before
		}
		for _, table := range []string{"audit_counts", "audit_samples"} {
			if _, err := tx.Exec(`DELETE FROM `+table+` WHERE NOT `+isChange, string(audit.KindChange)); err != nil {
				return err
			}
		}
		// The strings of the removed rows must not stay behind.
		if _, err := tx.Exec(`DELETE FROM strs WHERE id NOT IN (
			SELECT kind FROM audit_counts UNION SELECT reason FROM audit_counts UNION SELECT app FROM audit_counts UNION SELECT host FROM audit_counts
			UNION SELECT kind FROM audit_samples UNION SELECT reason FROM audit_samples
			UNION SELECT app FROM audit_samples WHERE app IS NOT NULL UNION SELECT profile FROM audit_samples WHERE profile IS NOT NULL
			UNION SELECT exe FROM audit_samples WHERE exe IS NOT NULL UNION SELECT host FROM audit_samples WHERE host IS NOT NULL)`); err != nil {
			return err
		}
		f.strs, f.strsBytes = map[string]int64{}, 0 // ids are gone
		stripped = true
		return nil
	})
	if err != nil {
		return false, err
	}
	if changes == 0 {
		return s.removeKind(day, KindAudit)
	}
	if !stripped {
		return false, nil
	}
	// Give the pages back, so the removed rows are not in the file.
	if f, err := s.acquire(day, KindAudit, false); err == nil && f != nil {
		_, err = f.db.Exec(`VACUUM`)
		s.release(f)
		if err != nil {
			return true, fmt.Errorf("store: vacuum %s/audit: %w", day, err)
		}
	}
	return true, nil
}

// diskUsage returns the size of the day files, in total and per day.
func (s *Store) diskUsage() (int64, map[string]int64, error) {
	per := map[string]int64{}
	var total int64
	root := filepath.Join(s.dir, "days")
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		day := strings.SplitN(filepath.ToSlash(rel), "/", 2)[0]
		per[day] += info.Size()
		total += info.Size()
		return nil
	})
	return total, per, err
}

// Size returns the store's size on disk.
func (s *Store) Size() (int64, error) {
	n, _, err := s.diskUsage()
	return n, err
}

// CloseDay runs a light ANALYZE on a finished day's files and closes them.
// The writer calls it when the day changes.
func (s *Store) CloseDay(day string) {
	for _, k := range kinds {
		if f, err := s.acquire(day, k, false); err == nil && f != nil {
			_, _ = f.db.Exec(`PRAGMA analysis_limit=1000; ANALYZE; PRAGMA wal_checkpoint(TRUNCATE);`)
			s.mu.Lock()
			s.closeFileLocked(day, k)
			s.mu.Unlock()
			if k == KindFs && fsIndexesMissing(f) {
				s.scheduleFiles(day, taskIndex) // written before the Files or target index
			}
			s.release(f)
		}
	}
}
