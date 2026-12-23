package store

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// Key exchange of TLS and QUIC connections.
//
// net_tls (in the net day file): one row per connection, written from the
// first net frame that carries the connection's key exchange and replaced
// once while it was still unknown (the client's offer alone) and a later
// frame has the server's choice. domain is the host in its normal form
// (normHost), unlike events_net's.
//
// notpq is a fact, stored: the connection goes to an AI host and is not
// post-quantum (classical or legacy). The not_pq flag is the policy, read:
// the first such connection of a process (session), host and posture in a
// day file, unless the user accepted the host (Settings.PQIgnoreHosts).
// Per process, not per app: flags show in agent sessions, and a Terminal
// curl must not use up the flag of an agent's curl. Read, not stored, so
// accepting a host takes effect at once (also for a batch written later)
// and removing it brings the flags back.
const netTLSSchema = `
CREATE TABLE IF NOT EXISTS net_tls (
  session INTEGER NOT NULL, conn TEXT NOT NULL,
  ts INTEGER NOT NULL, app INTEGER NOT NULL, domain INTEGER, ip TEXT, port INTEGER, exe INTEGER,
  protocol INTEGER, posture INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0, grp INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL, info TEXT NOT NULL,
  opened INTEGER, notpq INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (session, conn)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS net_tls_ts ON net_tls(ts);
CREATE INDEX IF NOT EXISTS net_tls_domain ON net_tls(domain, ts);
DROP INDEX IF EXISTS net_tls_alert;
DROP INDEX IF EXISTS net_tls_alerted;
DROP INDEX IF EXISTS net_tls_alert_key;
CREATE INDEX IF NOT EXISTS net_tls_notpq ON net_tls(ts) WHERE notpq = 1;
DROP INDEX IF EXISTS net_tls_dest;`

// ensureNetTLS adds net_tls to a net day file (new and old files alike),
// and the opened column to a net_tls made before it.
func ensureNetTLS(db *sql.DB) error {
	var cols, opened, notpq int
	if err := db.QueryRow(`SELECT COUNT(*), IFNULL(SUM(name = 'opened'), 0), IFNULL(SUM(name = 'notpq'), 0)
		FROM pragma_table_info('net_tls')`).Scan(&cols, &opened, &notpq); err != nil {
		return err
	}
	// A net_tls of an earlier build of this branch (dev stores only).
	if cols > 0 && opened == 0 {
		if _, err := db.Exec(`ALTER TABLE net_tls ADD COLUMN opened INTEGER`); err != nil {
			return err
		}
	}
	if cols > 0 && notpq == 0 {
		if _, err := db.Exec(`ALTER TABLE net_tls ADD COLUMN notpq INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	_, err := db.Exec(netTLSSchema)
	return err
}

// FlagNotPQ: a connection to an AI host without a post-quantum key exchange,
// one per app, host and posture per day.
const FlagNotPQ = "not_pq"

// Postures that are not post-quantum (tlskex.PostureClassical,
// tlskex.PostureLegacy).
var alertPostures = map[string]bool{"classical": true, "legacy": true}

// TLSRow is a net frame's key exchange, ready to store.
type TLSRow struct {
	Posture string
	Version uint16
	Group   uint16
	Summary string // tlskex.Summary
	Info    string // JSON of endpointwire.TLSInfo
	// AIHost: the connection's host is an AI host (profile.AIHosts); only
	// those can flag (notpq).
	AIHost bool
}

// writeTLS stores one connection's key exchange (see net_tls). in interns
// strings; ids are the row's session, domain, protocol and exe ids, and
// the id of the unused app column's value (noApp).
func writeTLS(tx *sql.Tx, in *interner, r *NetRow, conn string, app, session, protocol, exe int64) error {
	t := r.TLS
	var oldVersion int64 = -1
	err := tx.QueryRow(`SELECT version FROM net_tls WHERE session = ? AND conn = ?`, session, conn).Scan(&oldVersion)
	switch {
	case err == sql.ErrNoRows:
	case err != nil:
		return err
	case oldVersion != 0 || t.Version == 0:
		return nil // final already, or nothing new
	}
	posture, err := in.id(t.Posture)
	if err != nil {
		return err
	}
	var domain int64
	if h := normHost(r.Domain); h != "" {
		if domain, err = in.id(h); err != nil {
			return err
		}
	}
	notpq := 0
	if t.AIHost && alertPostures[t.Posture] && domain != 0 {
		notpq = 1
	}
	var dom any
	if domain != 0 {
		dom = domain
	}
	// opened: the connection's start (a close-only frame, without
	// lifecycle frames, comes at its end).
	opened := r.TS - max(r.DurationMs, 0)
	_, err = tx.Exec(`INSERT INTO net_tls(session,conn,ts,app,domain,ip,port,exe,protocol,posture,version,grp,summary,info,notpq,opened)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(session, conn) DO UPDATE SET posture=excluded.posture, version=excluded.version, grp=excluded.grp,
		summary=excluded.summary, info=excluded.info, notpq=excluded.notpq, opened=MIN(IFNULL(net_tls.opened, excluded.opened), excluded.opened)`,
		session, conn, r.TS, app, dom, r.DestIP, r.DestPort, exe, protocol, posture, t.Version, t.Group, t.Summary, t.Info, notpq, opened)
	return err
}

// notPQCond selects the connections that flag (alias t): not post-quantum
// to an AI host, and not an accepted host. Its one argument is
// pqIgnoredJSON's.
const notPQCond = `t.notpq = 1 AND t.domain NOT IN (SELECT id FROM strs WHERE s IN (SELECT value FROM json_each(?)))`

// notPQFlagsSQL selects the not_pq flags of a net day file matching the
// conditions (alias t): the first connection of each process, host and
// posture, newest first. Arguments: pqIgnoredJSON's, the conditions', then
// LIMIT's.
func notPQFlagsSQL(conds ...string) string {
	return `SELECT MIN(t.ts), se.s, IFNULL(dm.s, IFNULL(t.ip,'')), t.summary, t.conn FROM net_tls t
		JOIN strs se ON se.id = t.session LEFT JOIN strs dm ON dm.id = t.domain` +
		and(append([]string{notPQCond}, conds...)...) +
		` GROUP BY t.session, t.domain, t.posture ORDER BY 1 DESC LIMIT ?`
}

// pqIgnoredJSON is Settings.PQIgnoreHosts in normal form, as JSON.
func (s *Store) pqIgnoredJSON() string {
	hs := s.Settings().PQIgnoreHosts
	norm := make([]string, 0, len(hs))
	for _, h := range hs {
		norm = append(norm, normHost(h))
	}
	b, _ := json.Marshal(norm)
	return string(b)
}

// scanNotPQFlag reads one row of notPQFlagsSQL.
func scanNotPQFlag(r *sql.Rows) (SessionFlag, error) {
	fl := SessionFlag{Kind: FlagNotPQ}
	var host, summary string
	if err := r.Scan(&fl.TS, &fl.Session, &host, &summary, &fl.Conn); err != nil {
		return fl, err
	}
	fl.Detail = host + ": " + summary
	return fl, nil
}

// TLSHost is one host's key exchange in a range: per program and posture.
type TLSHost struct {
	Host    string       `json:"host"`
	Posture string       `json:"posture" ts:"\"pq\" | \"classical\" | \"legacy\" | \"resumed\" | \"unknown\" | \"mixed\""`
	Conns   int64        `json:"conns"`
	LastTS  int64        `json:"last_ts"`
	Apps    []TLSHostApp `json:"apps"`
}

// TLSHostApp is one program's connections to a host with one posture.
type TLSHostApp struct {
	Exe     string `json:"exe"`
	Posture string `json:"posture"`
	Summary string `json:"summary"` // the newest connection's
	Conns   int64  `json:"conns"`
	LastTS  int64  `json:"last_ts"`
	// Newest connection, for the detail (GET /v1/tls/conn).
	Session string `json:"session"`
	Conn    string `json:"conn"`
}

// TLSQuery filters TLSHosts.
type TLSQuery struct {
	From, To int64
	Host     string // exact host ("" all)
	Posture  string // "" all
	Limit    int
}

// TLSHosts lists the hosts with stored key exchanges in the range, newest
// first, with each program's posture. A host whose programs or connections differ
// is "mixed".
func (s *Store) TLSHosts(q TLSQuery) ([]TLSHost, error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, err
	}
	type key struct{ host, exe, posture string }
	agg := map[key]*TLSHostApp{}
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		w, args := tsCond("t", q.From, q.To)
		conds := []string{w}
		if q.Host != "" {
			// The domain index, else the IP of a row without a domain.
			conds = append(conds, "(t.domain = (SELECT id FROM strs WHERE s = ?) OR (t.domain IS NULL AND t.ip = ?))")
			args = append(args, normHost(q.Host), q.Host)
		}
		// The newest row per (host, exe, posture) carries the summary
		// and the connection; SQLite's bare columns with MAX() pick it.
		rows, err := f.db.Query(`SELECT IFNULL(dm.s, IFNULL(t.ip,'')), IFNULL(ex.s,''), p.s, COUNT(*), MAX(t.ts), t.summary, se.s, t.conn
			FROM net_tls t JOIN strs p ON p.id = t.posture JOIN strs se ON se.id = t.session
			LEFT JOIN strs dm ON dm.id = t.domain LEFT JOIN strs ex ON ex.id = t.exe`+
			and(conds...)+` GROUP BY 1, t.exe, t.posture`, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var k key
			var n, last int64
			var summary, sess, conn string
			if err := rows.Scan(&k.host, &k.exe, &k.posture, &n, &last, &summary, &sess, &conn); err != nil {
				return err
			}
			a := agg[k]
			if a == nil {
				a = &TLSHostApp{Exe: k.exe, Posture: k.posture}
				agg[k] = a
			}
			a.Conns += n
			if last >= a.LastTS {
				a.LastTS, a.Summary, a.Session, a.Conn = last, summary, sess, conn
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	hosts := map[string]*TLSHost{}
	seen := map[string]map[string]bool{}
	for k, a := range agg {
		h := hosts[k.host]
		if h == nil {
			h = &TLSHost{Host: k.host}
			hosts[k.host] = h
			seen[k.host] = map[string]bool{}
		}
		seen[k.host][k.posture] = true
		h.Conns += a.Conns
		h.LastTS = max(h.LastTS, a.LastTS)
		h.Apps = append(h.Apps, *a)
	}
	out := make([]TLSHost, 0, len(hosts))
	for host, h := range hosts {
		h.Posture = combinePostures(seen[host])
		if q.Posture != "" && h.Posture != q.Posture {
			continue
		}
		sort.Slice(h.Apps, func(i, j int) bool { return h.Apps[i].LastTS > h.Apps[j].LastTS })
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastTS != out[j].LastTS {
			return out[i].LastTS > out[j].LastTS
		}
		return out[i].Host < out[j].Host
	})
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

// TLSConn is one connection's stored key exchange (the detail panel).
type TLSConn struct {
	TS       int64  `json:"ts"`
	Session  string `json:"session"`
	Conn     string `json:"conn"`
	Exe      string `json:"exe"`
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Posture  string `json:"posture"`
	Summary  string `json:"summary"`
	// Alert: the connection flags (not post-quantum to an AI host, and the
	// host is not accepted).
	Alert bool            `json:"alert"`
	Info  json.RawMessage `json:"info" ts:"TLSInfo"`
	// Explain: names and the cause, filled by the API (tlskex).
	Explain *TLSExplain `json:"explain,omitempty"`
	// Risk: what went over the connection; nil for the detail of an HTTP
	// row (it names the request, not the connection's row).
	Risk *TLSRisk `json:"risk,omitempty"`
}

// TLSExplain is the readable form of a connection's key exchange.
type TLSExplain struct {
	Version   string         `json:"version"`
	Group     string         `json:"group"`
	Cipher    string         `json:"cipher"`
	ClientMax string         `json:"client_max"`
	Offered   []TLSGroupName `json:"offered"`
	KeyShares []TLSGroupName `json:"key_shares"`
	OffersPQ  bool           `json:"offers_pq"`
	Draft     bool           `json:"draft"` // the Kyber draft group
	Cause     string         `json:"cause"`
}

// TLSGroupName is one group with its name.
type TLSGroupName struct {
	Code uint16 `json:"code"`
	Name string `json:"name"`
	PQ   bool   `json:"pq"`
}

// TLSRisk is what went over the connection ("At risk"):
// its bytes and time, and the HTTP calls of its process to its host in
// that time (LLM calls, and flagged ones).
type TLSRisk struct {
	BytesOut      int64    `json:"bytes_out"`
	BytesIn       int64    `json:"bytes_in"`
	FirstTS       int64    `json:"first_ts"`
	LastTS        int64    `json:"last_ts"`
	HTTPCalls     int64    `json:"http_calls"`
	LLMCalls      int64    `json:"llm_calls"`
	Flagged       int64    `json:"flagged"`
	Conversations []string `json:"conversations"` // up to 5
}

// TLSConnAt reads one connection's key exchange; ts picks the day file (the
// connection's time, from a flag or a host row). nil when not found.
func (s *Store) TLSConnAt(ts int64, session, conn string) (*TLSConn, error) {
	near, err := s.dayRange(Query{From: ts, To: ts + 1})
	if err != nil {
		return nil, err
	}
	// The day of ts first: in local-only mode the keys are "#<rowid>", which
	// repeat in every day file; the neighbours only when it has no row.
	day := s.DayOf(ts)
	days := []string{day}
	for _, d := range near {
		if d != day {
			days = append(days, d)
		}
	}
	var out *TLSConn
	for _, d := range days {
		err = s.eachFile([]string{d}, KindNet, func(_ string, f *dayFile) error {
			c, err := tlsConnIn(f, session, conn)
			out = c
			return err
		})
		if err != nil || out != nil {
			break
		}
	}
	if out != nil && out.Alert && s.PQIgnored(out.Host) {
		out.Alert = false
	}
	if err != nil || out == nil || (out.Host == "" && out.IP == "") {
		return out, err
	}
	// The process's HTTP calls over the connection: to its IP and port (a
	// row without them: to its host) in its time.
	const connMatch = `(h.dest_ip = ? AND h.dest_port = ? OR IFNULL(h.dest_ip,'') = '' AND h.host = (SELECT id FROM strs WHERE s = ?))`
	r := out.Risk
	hdays, err := s.dayRange(Query{From: r.FirstTS, To: r.LastTS + 1})
	if err != nil {
		return nil, err
	}
	convs := map[string]bool{}
	err = s.eachFile(hdays, KindHTTP, func(_ string, f *dayFile) error {
		var n, llm, flagged int64
		err := f.db.QueryRow(`SELECT COUNT(*), COUNT(x.id), IFNULL(SUM(x.flag_level > 0),0) FROM events_http h
			LEFT JOIN events_http_dissected x ON x.id = h.id
			WHERE h.session = (SELECT id FROM strs WHERE s = ?) AND `+connMatch+`
			AND h.ts >= ? AND h.ts <= ?`, session, out.IP, out.Port, out.Host, r.FirstTS, r.LastTS).Scan(&n, &llm, &flagged)
		if err != nil {
			return err
		}
		r.HTTPCalls += n
		r.LLMCalls += llm
		r.Flagged += flagged
		rows, err := f.db.Query(`SELECT DISTINCT x.conversation_id FROM events_http h JOIN events_http_dissected x ON x.id = h.id
			WHERE h.session = (SELECT id FROM strs WHERE s = ?) AND `+connMatch+`
			AND h.ts >= ? AND h.ts <= ? AND IFNULL(x.conversation_id,'') != '' LIMIT 5`, session, out.IP, out.Port, out.Host, r.FirstTS, r.LastTS)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if !convs[id] && len(r.Conversations) < 5 {
				convs[id] = true
				r.Conversations = append(r.Conversations, id)
			}
		}
		return rows.Err()
	})
	return out, err
}

// postureRank orders KeyExchange for sorting: the weakest first.
var postureRank = map[string]int{"legacy": 1, "classical": 2, "mixed": 3, "resumed": 4, "unknown": 5, "pq": 6, "": 7}

// hostPostures is each host's posture in the range (Destinations): the one
// posture of its connections, "mixed" when they differ. Connections whose
// posture is unknown or resumed count only when a host has nothing else (a
// failed handshake does not make a host mixed).
func (s *Store) hostPostures(from, to int64) (map[string]string, error) {
	days, err := s.dayRange(Query{From: from, To: to})
	if err != nil {
		return nil, err
	}
	seen := map[string]map[string]bool{}
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		w, args := tsCond("t", from, to)
		rows, err := f.db.Query(`SELECT DISTINCT IFNULL(dm.s, IFNULL(t.ip,'')), p.s FROM net_tls t
			JOIN strs p ON p.id = t.posture LEFT JOIN strs dm ON dm.id = t.domain`+and(w), args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var host, posture string
			if err := rows.Scan(&host, &posture); err != nil {
				return err
			}
			if seen[host] == nil {
				seen[host] = map[string]bool{}
			}
			seen[host][posture] = true
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(seen))
	for host, ps := range seen {
		out[host] = combinePostures(ps)
	}
	return out, nil
}

// tlsConnIn reads one connection's row and its bytes and time from a net
// day file (nil when it has none).
func tlsConnIn(f *dayFile, session, conn string) (*TLSConn, error) {
	var c TLSConn
	var info string
	var opened sql.NullInt64
	err := f.db.QueryRow(`SELECT t.ts, se.s, t.conn, IFNULL(ex.s,''), IFNULL(dm.s,''), IFNULL(t.ip,''), IFNULL(t.port,0),
		IFNULL(pr.s,''), p.s, t.summary, t.notpq, t.info, t.opened
		FROM net_tls t JOIN strs se ON se.id = t.session JOIN strs p ON p.id = t.posture
		LEFT JOIN strs dm ON dm.id = t.domain LEFT JOIN strs ex ON ex.id = t.exe LEFT JOIN strs pr ON pr.id = t.protocol
		WHERE t.session = (SELECT id FROM strs WHERE s = ?) AND t.conn = ?`, session, conn).
		Scan(&c.TS, &c.Session, &c.Conn, &c.Exe, &c.Host, &c.IP, &c.Port, &c.Protocol, &c.Posture, &c.Summary, &c.Alert, &info, &opened)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.Info = json.RawMessage(info)
	c.Risk = &TLSRisk{FirstTS: c.TS, LastTS: c.TS, Conversations: []string{}}
	// The connection's bytes and time: its rollup (a day file made before
	// net_conns has none), else its frames.
	err = sql.ErrNoRows
	if f.rollups {
		err = f.db.QueryRow(`SELECT bytes_out, bytes_in, opened_ts, last_ts FROM net_conns
			WHERE session = (SELECT id FROM strs WHERE s = ?) AND conn = ?`, session, conn).
			Scan(&c.Risk.BytesOut, &c.Risk.BytesIn, &c.Risk.FirstTS, &c.Risk.LastTS)
	}
	if err == sql.ErrNoRows {
		err = f.db.QueryRow(`SELECT IFNULL(MAX(bytes_out),0), IFNULL(MAX(bytes_in),0), IFNULL(MIN(ts - IFNULL(duration_ms,0)),?), IFNULL(MAX(ts),?)
			FROM events_net WHERE session = (SELECT id FROM strs WHERE s = ?) AND conn_id = ?`, c.TS, c.TS, session, conn).
			Scan(&c.Risk.BytesOut, &c.Risk.BytesIn, &c.Risk.FirstTS, &c.Risk.LastTS)
	}
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	// net_conns dates a close-only connection (no conn id, local-only mode)
	// at its close; net_tls.opened is its start.
	if opened.Valid && opened.Int64 < c.Risk.FirstTS {
		c.Risk.FirstTS = opened.Int64
	}
	return &c, nil
}

// combinePostures is a host's posture from its connections' (Destinations
// and GET /v1/tls alike): the one posture, "mixed" when they differ.
// Unknown and resumed connections count only when a host has nothing else
// (a failed handshake does not make a host mixed).
func combinePostures(ps map[string]bool) string {
	var known []string
	for p := range ps {
		if p != "unknown" && p != "resumed" {
			known = append(known, p)
		}
	}
	switch {
	case len(known) == 1:
		return known[0]
	case len(known) > 1:
		return "mixed"
	case ps["resumed"]:
		return "resumed"
	}
	return "unknown"
}

// kexCache turns a stored key exchange (JSON of endpointwire.TLSInfo) into
// its posture and summary, once per string (a connection's requests share
// it).
type kexCache map[string][2]string

func (k kexCache) of(info string) (posture, summary string) {
	if info == "" {
		return "", ""
	}
	if v, ok := k[info]; ok {
		return v[0], v[1]
	}
	var in endpointwire.TLSInfo
	if json.Unmarshal([]byte(info), &in) == nil {
		posture, summary = in.Posture, tlskex.Summary(&in)
	}
	k[info] = [2]string{posture, summary}
	return posture, summary
}

// HTTPTLS is the key exchange of the connection that carried one HTTP
// request (the detail panel from an HTTP row; no Risk). ErrNotFound when
// the row is not there; nil when it has no key exchange.
func (s *Store) HTTPTLS(ref Ref) (*TLSConn, error) {
	f, err := s.acquire(ref.Day, KindHTTP, false)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, ErrNotFound
	}
	defer s.release(f)
	var c TLSConn
	var info, proto string
	err = f.db.QueryRow(`SELECT h.ts, se.s, IFNULL(ex.s,''), ho.s, IFNULL(h.dest_ip,''), IFNULL(h.dest_port,0), p.s, IFNULL(ti.s,'')
		FROM events_http h JOIN strs se ON se.id = h.session JOIN strs ho ON ho.id = h.host
		JOIN strs p ON p.id = h.proto LEFT JOIN strs ex ON ex.id = h.exe LEFT JOIN strs ti ON ti.id = h.tls_info
		WHERE h.id = ?`, ref.ID).Scan(&c.TS, &c.Session, &c.Exe, &c.Host, &c.IP, &c.Port, &proto, &info)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil || info == "" {
		return nil, err
	}
	c.Protocol = "tcp"
	if strings.HasPrefix(proto, "HTTP/3") {
		c.Protocol = "udp"
	}
	c.Info = json.RawMessage(info)
	c.Posture, c.Summary = kexCache{}.of(info)
	return &c, nil
}
