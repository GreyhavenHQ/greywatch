package store

// Kinds of event, one file per kind per day.
const (
	KindNet  = "net"
	KindFs   = "fs"
	KindHTTP = "http"
	// KindAudit is the capture audit log; not an event kind.
	KindAudit = "audit"
)

var kinds = []string{KindNet, KindFs, KindHTTP, KindAudit}

// schemaVersion is PRAGMA user_version of a new day file. Version 4 has the
// layout of version 3 without two columns that no build reads now. The
// number changed so that an older build, which reads those columns in each
// query, refuses a new file with a clear error ("has schema 4, want 3") and
// does not fail with "no such column".
const schemaVersion = 4

// schemaV3 is the version of a day file that still has those two columns.
// This build reads and writes such a file as it is (an insert leaves the
// columns empty), and the file keeps its version, so that the older build
// can still read the days it wrote. A file of an older version is upgraded
// to this one.
const schemaV3 = 3

// Day-file schemas, layout v3: interned strings, folder +
// file name for fs paths, per-minute rollups, content sealed in side columns.
//
// The app column of every table (also read_index, read_bursts, audit_counts,
// audit_samples, net_tls, and hosts_seen in meta.db) is not used. It stays
// for file compatibility: the writer stores one constant value in it (the
// strs id of "", or NULL where it is nullable) and nothing reads it.
// The index that each event table had on (app, ts) is gone: openDay drops
// it from a file that has it (appIndex).
const strsSchema = `CREATE TABLE strs (id INTEGER PRIMARY KEY, s TEXT NOT NULL UNIQUE);`

var daySchema = map[string]string{
	KindNet: strsSchema + `
CREATE TABLE events_net (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL, seq INTEGER NOT NULL,
  app INTEGER NOT NULL, session INTEGER NOT NULL, conn_id TEXT,
  dest_ip TEXT, dest_port INTEGER, domain INTEGER, protocol INTEGER,
  bytes_in INTEGER, bytes_out INTEGER, duration_ms INTEGER,
  result INTEGER, phase INTEGER, rule TEXT,
  profile INTEGER, exe INTEGER
);
CREATE INDEX net_ts ON events_net(ts);
CREATE INDEX net_domain_ts ON events_net(domain, ts);
CREATE TABLE net_rollup (
  minute INTEGER NOT NULL, app INTEGER NOT NULL, domain INTEGER NOT NULL,
  n INTEGER NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  PRIMARY KEY (minute, app, domain)
) WITHOUT ROWID;`,

	KindFs: strsSchema + `
CREATE TABLE events_fs (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL, seq INTEGER NOT NULL,
  app INTEGER NOT NULL, session INTEGER NOT NULL,
  op INTEGER, dir INTEGER, name TEXT, target_path TEXT, access INTEGER, is_dir INTEGER,
  result INTEGER, rule TEXT,
  profile INTEGER, exe INTEGER, sensitive INTEGER
);
CREATE INDEX fs_ts ON events_fs(ts);
CREATE INDEX fs_dir_ts ON events_fs(dir, ts);
` + readTables + `
CREATE TABLE fs_rollup (
  minute INTEGER NOT NULL, app INTEGER NOT NULL, op INTEGER NOT NULL, result INTEGER NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY (minute, app, op, result)
) WITHOUT ROWID;`,

	KindHTTP: strsSchema + `
CREATE TABLE events_http (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL, seq INTEGER NOT NULL,
  app INTEGER NOT NULL, session INTEGER NOT NULL,
  request_id TEXT, method INTEGER, host INTEGER, uri TEXT, proto INTEGER,
  status_code INTEGER, duration_ms INTEGER, dest_ip TEXT, dest_port INTEGER,
  req_body_len INTEGER, resp_body_len INTEGER,
  req_truncated INTEGER, resp_truncated INTEGER,
  rule TEXT,
  profile INTEGER, exe INTEGER,
  plain INTEGER, plain_secret INTEGER, tls_info INTEGER
);
CREATE INDEX http_ts ON events_http(ts);
CREATE INDEX http_host_ts ON events_http(host, ts);
` + httpPlainIndex + `

-- Headers and bodies: zstd, then sealed. Same id as events_http.
CREATE TABLE http_bodies (
  id INTEGER PRIMARY KEY,
  key_id TEXT NOT NULL,
  blob BLOB NOT NULL
);

-- Dissected call: scalars in clear, turns + system prompt sealed in content.
CREATE TABLE events_http_dissected (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL, app INTEGER NOT NULL, session INTEGER NOT NULL,
  provider TEXT, conversation_id TEXT, model TEXT, client_hint TEXT,
  message_count INTEGER, input_tokens INTEGER, output_tokens INTEGER,
  has_error INTEGER, flag_level INTEGER, flag_rule_label TEXT, tool_names TEXT,
  key_id TEXT, content BLOB, cache_read_tokens INTEGER, cache_write_tokens INTEGER
);
CREATE INDEX dis_conv_ts ON events_http_dissected(conversation_id, ts);
CREATE INDEX dis_ts ON events_http_dissected(ts);

-- Filled only while conversation search is on.
CREATE VIRTUAL TABLE conv_fts USING fts5(text, content='', tokenize='unicode61');`,
}

// httpPlainCols are the plain HTTP columns of events_http:
// plain, the request was read from an unencrypted flow; plain_secret, it
// carried a credential (the flag "credentials over plain HTTP"). Day files
// written before them gain them when they open.
// Also tls_info, the strs id of the carrying connection's key exchange
// (JSON of endpointwire.TLSInfo).
var httpPlainCols = []string{"plain", "plain_secret", "tls_info"}

// httpPlainIndex serves the plain-credential flags: few rows, so partial.
// fsTargetIndex serves the rename and link destinations of the agent
// scope check: few rows have a target, so a range read of
// them skips the bulk of the file events. In the schema of a new file; the
// files worker builds it in an older one (never under s.mu: 1.9 s for a
// 396 MB file).
const fsTargetIndex = `CREATE INDEX IF NOT EXISTS fs_target_ts ON events_fs(ts) WHERE target_path IS NOT NULL;`

func init() { daySchema[KindFs] += "\n" + fsTargetIndex }

const httpPlainIndex = `CREATE INDEX IF NOT EXISTS http_plain_secret ON events_http(ts) WHERE plain_secret = 1;`

// processesSchema is the per-day process identity table, in
// the net day file: one row per session per day. It is created when a net
// day file opens, so day files written before it gain it without a version
// change.
const processesSchema = `
CREATE TABLE IF NOT EXISTS processes (
  session TEXT PRIMARY KEY,
  ts INTEGER NOT NULL, pid INTEGER, ppid INTEGER, uid INTEGER,
  path TEXT, args TEXT, signing_id TEXT, team_id TEXT, signature TEXT,
  hash TEXT, exe TEXT, started INTEGER,
  parent_session TEXT, agent TEXT, root TEXT, cwd TEXT
);
CREATE INDEX IF NOT EXISTS processes_path ON processes(path);`

// procTreeCols are the agent-session columns of processes
// and the working folder, added to day files written before them
// when they open.
var procTreeCols = []string{"parent_session", "agent", "root", "cwd"}

// procTreeSchema: the tree indexes and the exits (one row per session, in
// the day file of its exit time). root and agent are NULL on most rows, so
// their indexes are partial; the root index covers the session list query
// (root, ts, session).
const procTreeSchema = `
CREATE INDEX IF NOT EXISTS processes_root ON processes(root, ts, session) WHERE root IS NOT NULL;
CREATE INDEX IF NOT EXISTS processes_agent ON processes(agent) WHERE agent IS NOT NULL;
CREATE INDEX IF NOT EXISTS processes_parent ON processes(parent_session) WHERE parent_session IS NOT NULL;
CREATE TABLE IF NOT EXISTS proc_exits (session TEXT PRIMARY KEY, ts INTEGER NOT NULL, inferred INTEGER);`

// Per-process rollups, created only with a new day file, so
// a file that has them has them complete (an older file is read from its
// events). net_conns: one row per connection (its frames share a conn_id:
// "open" and "update" frames while it is open, which only this table takes,
// and the close frame, which is also its event row; a frame with no conn_id
// is a connection of its own, conn "#<id>";
// bytes are the running totals, base_* the totals at the start of the day
// for a connection opened on an earlier day, so a day holds only its own
// bytes).
// fs_sess: per session and minute. The session index serves a process's
// file lists.
const netConnsSchema = `
CREATE TABLE net_conns (
  session INTEGER NOT NULL, conn TEXT NOT NULL,
  domain INTEGER, ip TEXT, exe INTEGER,
  first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, opened_ts INTEGER NOT NULL,
  bytes_out INTEGER NOT NULL, bytes_in INTEGER NOT NULL,
  base_out INTEGER NOT NULL DEFAULT 0, base_in INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (session, conn)
) WITHOUT ROWID;
CREATE INDEX net_conns_last ON net_conns(last_ts);
CREATE INDEX net_session_ts ON events_net(session, ts);`

const fsSessSchema = `
CREATE TABLE fs_sess (
  session INTEGER NOT NULL, minute INTEGER NOT NULL,
  changes INTEGER NOT NULL, sensitive INTEGER NOT NULL,
  first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, exe INTEGER,
  PRIMARY KEY (session, minute)
) WITHOUT ROWID;
CREATE INDEX fs_sess_minute ON fs_sess(minute);
CREATE INDEX fs_session_ts ON events_fs(session, ts);`

// rollupTable is the per-process rollup of a kind ("" = none).
var rollupTable = map[string]string{KindNet: "net_conns", KindFs: "fs_sess"}

func init() {
	daySchema[KindNet] += netConnsSchema
	daySchema[KindFs] += fsSessSchema
}

// readTables are the compact read log: tier 1, one row per
// (exe, file, hour); tier 2, one row per process folder scan with the file
// names as a zstd list. Tier 3 (sensitive reads) is events_fs with
// sensitive = 1.
const readTables = `
CREATE TABLE read_index (
  exe INTEGER NOT NULL, dir INTEGER NOT NULL, name TEXT NOT NULL, hour INTEGER NOT NULL,
  first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, n INTEGER NOT NULL, procs INTEGER NOT NULL,
  session INTEGER, profile INTEGER, app INTEGER,
  PRIMARY KEY (exe, dir, name, hour)
) WITHOUT ROWID;
CREATE INDEX read_index_path ON read_index(dir, name);
CREATE INDEX read_index_last ON read_index(last_ts);
CREATE TABLE read_bursts (
  id INTEGER PRIMARY KEY,
  first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL,
  session INTEGER NOT NULL, exe INTEGER NOT NULL, profile INTEGER, app INTEGER,
  dir INTEGER NOT NULL, n INTEGER NOT NULL, names BLOB NOT NULL
);
CREATE INDEX read_bursts_dir ON read_bursts(dir, last_ts);
CREATE INDEX read_bursts_last ON read_bursts(last_ts);`

// auditSchema: hourly counters per (kind, reason, host), and sample rows
// for the first auditSamplesPerHour occurrences of each counter key.
const auditSchema = strsSchema + `
CREATE TABLE audit_counts (
  hour INTEGER NOT NULL, kind INTEGER NOT NULL, reason INTEGER NOT NULL,
  app INTEGER NOT NULL, host INTEGER NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (hour, kind, reason, app, host)
) WITHOUT ROWID;
CREATE TABLE audit_samples (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL, kind INTEGER NOT NULL, reason INTEGER NOT NULL,
  app INTEGER, profile INTEGER, exe INTEGER, host INTEGER,
  path TEXT, code INTEGER, count INTEGER NOT NULL, detail TEXT
);
CREATE INDEX audit_samples_ts ON audit_samples(ts);
CREATE INDEX audit_samples_reason_ts ON audit_samples(reason, ts);`

func init() { daySchema[KindAudit] = auditSchema }

// migrations upgrade a day file from version k-1 to k (index k).
// v2: local profile and executable per event.
var migrations = map[int]map[string]string{
	3: {
		KindFs: `ALTER TABLE events_fs ADD COLUMN sensitive INTEGER;` + readTables,
	},
	2: {
		KindNet:  `ALTER TABLE events_net ADD COLUMN profile INTEGER; ALTER TABLE events_net ADD COLUMN exe INTEGER;`,
		KindFs:   `ALTER TABLE events_fs ADD COLUMN profile INTEGER; ALTER TABLE events_fs ADD COLUMN exe INTEGER;`,
		KindHTTP: `ALTER TABLE events_http ADD COLUMN profile INTEGER; ALTER TABLE events_http ADD COLUMN exe INTEGER;`,
	},
}

// metaSchema creates what is missing, so an older meta.db gains the AI
// tables (ai.go) when it is opened.
const metaSchema = `
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
` + aiSchema + hostsSeenSchema

// hostsSeenSchema: every host (domain, else IP; as Destinations) with the
// time it was first seen, and the session that reached it then.
const hostsSeenSchema = `
CREATE TABLE IF NOT EXISTS hosts_seen (host TEXT PRIMARY KEY, first_ts INTEGER NOT NULL, session TEXT, app TEXT);
CREATE INDEX IF NOT EXISTS hosts_seen_first ON hosts_seen(first_ts);`
