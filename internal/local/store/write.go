package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// NetRow is one network event, ready to store.
type NetRow struct {
	TS, Seq                       int64
	Session, ConnID               string
	DestIP                        string
	DestPort                      int
	Domain, Protocol              string
	BytesIn, BytesOut, DurationMs int64
	Result, Phase                 string
	Rule                          string // JSON of the deciding rule, or ""
	Origin
	// TLS is the connection's key exchange; nil when the
	// frame has none.
	TLS *TLSRow
}

// Origin is the local layer's tag on an event (endpointwire.LocalTag): the
// local profile that captured it and the executable.
type Origin struct {
	Profile string `json:"profile"`
	Exe     string `json:"exe"`
}

// FsRow is one filesystem event, ready to store.
type FsRow struct {
	TS, Seq          int64
	Session, Op      string
	Path, TargetPath string
	Access           string
	IsDir            bool
	Result, Rule     string
	Origin
	// Sensitive marks a read of a sensitive path.
	Sensitive bool
}

// ReadRow is one tier-1 read-index entry: reads of one file by one
// executable in one hour, already aggregated by the writer.
type ReadRow struct {
	Exe, Path        string
	Hour             int64 // unix ms / 3,600,000
	First, Last      int64 // unix ms
	N, Procs         int64
	Session, Profile string
}

// BurstRow is one tier-2 entry: one process read N files in one folder.
type BurstRow struct {
	Session, Exe, Profile string
	Dir                   string // with trailing slash
	First, Last           int64
	Names                 []string
}

// HTTPRow is one HTTP transaction, ready to store. Headers and URI must
// already be redacted (package redact); Content is sealed by the store.
type HTTPRow struct {
	TS, Seq                     int64
	Session, RequestID          string
	Method, Host, URI, Proto    string
	Status                      int
	DurationMs                  int64
	DestIP                      string
	DestPort                    int
	ReqBodyLen, RespBodyLen     int
	ReqTruncated, RespTruncated bool
	Rule                        string
	Content                     *HTTPContent
	Dissected                   *DissectedRow

	// Plain: read from an unencrypted HTTP flow; PlainSecret:
	// a plain request that carried a credential (the writer decides it
	// before redaction; the secret itself is not kept).
	Plain, PlainSecret bool
	Origin
	// TLSInfo is the JSON of the key exchange of the connection that
	// carried the request (endpointwire.TLSInfo); "" when
	// none (plain HTTP, or not read).
	TLSInfo string
}

// HTTPContent is the sealed part of an HTTP row.
type HTTPContent struct {
	RequestHeaders  map[string][]string `json:"rq_h,omitempty"`
	ResponseHeaders map[string][]string `json:"rs_h,omitempty"`
	RequestBody     []byte              `json:"rq_b,omitempty"`
	RequestBodyTail []byte              `json:"rq_t,omitempty"`
	ResponseBody    []byte              `json:"rs_b,omitempty"`
	// RequestEncoding and ResponseEncoding say which Content-Encoding the
	// API decoded for the body ("gzip", "br, partial", or "… (not decoded:
	// …)"); empty when the body was not encoded. Never stored.
	RequestEncoding  string `json:"rq_enc,omitempty"`
	ResponseEncoding string `json:"rs_enc,omitempty"`
	// Plain: the row was read from an unencrypted HTTP flow,
	// from events_http when the content is read. Never stored here.
	Plain bool `json:"plain,omitempty"`
}

// DissectedRow is a dissected AI call. Scalars stay in clear; SystemText and
// Turns are sealed. SearchText feeds the FTS index while conversation search
// is on, and is never stored otherwise.
type DissectedRow struct {
	Provider, ConversationID, Model, ClientHint string
	MessageCount                                int
	InputTokens, OutputTokens                   uint32
	// CacheReadTokens/CacheWriteTokens: the part of InputTokens the
	// provider served from, and wrote to, its prompt cache.
	CacheReadTokens, CacheWriteTokens uint32
	HasError                          bool
	FlagLevel                         uint8
	FlagRuleLabel                     string
	ToolNames                         []string
	SystemText                        string
	Turns                             json.RawMessage
	SearchText                        string
}

type dissectedContent struct {
	SystemText string          `json:"system_text,omitempty"`
	Turns      json.RawMessage `json:"turns,omitempty"`
}

// Batch is a set of rows written together: one transaction per day file.
type Batch struct {
	Net    []NetRow
	Fs     []FsRow
	HTTP   []HTTPRow
	Reads  []ReadRow
	Bursts []BurstRow
	// Procs are process identities, arguments already
	// redacted (procinfo.Redact).
	Procs []ProcRow
}

// Len is the number of rows in the batch.
func (b *Batch) Len() int {
	return len(b.Net) + len(b.Fs) + len(b.HTTP) + len(b.Reads) + len(b.Bursts) + len(b.Procs)
}

// Write stores a batch. Rows may span days; each day file gets its own
// transaction. It is meant for one writer goroutine.
func (s *Store) Write(b *Batch) error {
	byDay := func(n int, ts func(int) int64) map[string][]int {
		m := map[string][]int{}
		for i := 0; i < n; i++ {
			d := s.DayOf(ts(i))
			m[d] = append(m[d], i)
		}
		return m
	}
	// The net days oldest first: a connection's row of a day starts from
	// its totals of the days before (writeConns), so those must be written.
	netDays := byDay(len(b.Net), func(i int) int64 { return b.Net[i].TS })
	for _, day := range slices.Sorted(maps.Keys(netDays)) {
		idx := netDays[day]
		var conns []connRef
		if err := s.inTx(day, KindNet, func(f *dayFile, tx *sql.Tx) error {
			conns = conns[:0]
			return s.writeNet(f, tx, b.Net, idx, &conns)
		}); err != nil {
			return err
		}
		if err := s.rebaseConns(day, conns); err != nil {
			return err
		}
	}
	for day, idx := range byDay(len(b.Fs), func(i int) int64 { return b.Fs[i].TS }) {
		if err := s.inTx(day, KindFs, func(f *dayFile, tx *sql.Tx) error { return s.writeFs(f, tx, b.Fs, idx) }); err != nil {
			return err
		}
	}
	for day, idx := range byDay(len(b.Reads), func(i int) int64 { return b.Reads[i].First }) {
		if err := s.inTx(day, KindFs, func(f *dayFile, tx *sql.Tx) error { return writeReads(f, tx, b.Reads, idx) }); err != nil {
			return err
		}
	}
	for day, idx := range byDay(len(b.Bursts), func(i int) int64 { return b.Bursts[i].First }) {
		if err := s.inTx(day, KindFs, func(f *dayFile, tx *sql.Tx) error { return s.writeBursts(f, tx, b.Bursts, idx) }); err != nil {
			return err
		}
	}
	// Search off can empty the index between our check and our commit:
	// hold ftsMu so it waits for this batch (or this batch waits for it).
	s.ftsMu.RLock()
	defer s.ftsMu.RUnlock()
	fts := s.Settings().ConversationSearch
	if testHookFTSChecked != nil {
		testHookFTSChecked()
	}
	for day, idx := range byDay(len(b.HTTP), func(i int) int64 { return b.HTTP[i].TS }) {
		if err := s.inTx(day, KindHTTP, func(f *dayFile, tx *sql.Tx) error { return s.writeHTTP(f, tx, b.HTTP, idx, fts) }); err != nil {
			return err
		}
	}
	// Identities last: their root lookups read other day files, and a
	// failure there must not cost the batch's events.
	return s.writeProcBatch(b.Procs)
}

// testHookFTSChecked runs in Write after the search setting was read (tests).
var testHookFTSChecked func()

func (s *Store) inTx(day, kind string, fn func(*dayFile, *sql.Tx) error) error {
	f, err := s.acquire(day, kind, true)
	if err != nil {
		return err
	}
	defer s.release(f)
	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	// A failed transaction leaves ids in the cache that were rolled back.
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			f.strs, f.strsBytes = map[string]int64{}, 0
		}
	}()
	if err := fn(f, tx); err != nil {
		return fmt.Errorf("store: write %s/%s: %w", day, kind, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// interner resolves strings to strs ids inside one transaction.
type interner struct {
	f    *dayFile
	stmt *sql.Stmt
}

func newInterner(f *dayFile, tx *sql.Tx) (*interner, error) {
	st, err := tx.Prepare(`INSERT INTO strs(s) VALUES(?) ON CONFLICT(s) DO UPDATE SET s=excluded.s RETURNING id`)
	if err != nil {
		return nil, err
	}
	return &interner{f: f, stmt: st}, nil
}

// The interned-string cache of a day file is bounded. It held every distinct string of the day until the file left the
// file cache, and a local process can make strings without end (a sniffed
// host name is up to 16 KiB): the capture process's memory grew with them.
// The strs table keeps every id, so a string that is not cached costs one
// INSERT ... ON CONFLICT lookup.
const (
	// strCacheMaxBytes bounds one day file's cache. When a new entry does
	// not fit, the cache is emptied and fills again with the strings in
	// use (cheaper than an LRU on this path; a day file's common strings
	// are few: sessions, results, hosts).
	strCacheMaxBytes = 4 << 20
	// strCacheMaxLen: a longer string is not cached (long paths and host
	// names are rare; crafted ones would fill the cache).
	strCacheMaxLen = 1024
	// strCacheEntryOverhead approximates a map entry beside its string.
	strCacheEntryOverhead = 64
)

func strCacheEntryBytes(v string) int { return len(v) + strCacheEntryOverhead }

func (in *interner) id(v string) (int64, error) {
	if id, ok := in.f.strs[v]; ok {
		return id, nil
	}
	var id int64
	if err := in.stmt.QueryRow(v).Scan(&id); err != nil {
		return 0, err
	}
	if len(v) <= strCacheMaxLen {
		f, n := in.f, strCacheEntryBytes(v)
		if f.strsBytes+n > strCacheMaxBytes {
			f.strs, f.strsBytes = map[string]int64{}, 0
		}
		// A clone: v may be a substring of a large frame, and the key
		// would keep the whole frame alive.
		f.strs[strings.Clone(v)] = id
		f.strsBytes += n
	}
	return id, nil
}

// noApp is the value every app column gets. The columns are not used: they
// stay in the day files so that old and new files have one shape (see the
// note at the top of schema.go).
const noApp = ""

func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// live reports a frame of a connection that is still open: an "open" or
// "update" frame (endpointwire.NetEventPayload.Phase) with the connection's
// id. Its bytes are the totals so far.
func (r *NetRow) live() bool {
	return r.ConnID != "" && (r.Phase == "open" || r.Phase == "update")
}

// domainID is the interned domain of r (id), 0 when r has none.
func domainID(r *NetRow, id int64) int64 {
	if r.Domain == "" {
		return 0
	}
	return id
}

// writeNet stores the net rows idx of a day. It adds to refs the
// connections with a conn_id whose row it wrote (for rebaseConns).
func (s *Store) writeNet(f *dayFile, tx *sql.Tx, rows []NetRow, idx []int, refs *[]connRef) error {
	in, err := newInterner(f, tx)
	if err != nil {
		return err
	}
	defer func() { _ = in.stmt.Close() }()
	ins, err := tx.Prepare(`INSERT INTO events_net(ts,seq,app,session,conn_id,dest_ip,dest_port,domain,protocol,bytes_in,bytes_out,duration_ms,result,phase,rule,profile,exe) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	type key struct{ minute, app, domain int64 }
	roll := map[key][3]int64{}
	conns := connRollup{}
	for _, i := range idx {
		r := rows[i]
		ids, err := in.ids(noApp, r.Session, r.Domain, r.Protocol, r.Result, r.Phase, r.Profile, r.Exe)
		if err != nil {
			return err
		}
		if r.live() {
			// A frame of a connection that is still open: the
			// connection's row takes its totals so far, and its key
			// exchange is stored (one row per connection). The event row
			// and the minute rollup come with the close frame, so a
			// connection is one event.
			if r.TLS != nil {
				if err := writeTLS(tx, in, &r, r.ConnID, ids[0], ids[1], ids[3], ids[7]); err != nil {
					return err
				}
			}
			if f.rollups {
				conns.add(ids[1], r.Session, r.ConnID, domainID(&r, ids[2]), r.DestIP, ids[7], r.TS, r.TS-max(r.DurationMs, 0), r.BytesOut, r.BytesIn)
			}
			continue
		}
		res, err := ins.Exec(r.TS, r.Seq, ids[0], ids[1], nullable(r.ConnID), r.DestIP, r.DestPort, ids[2], ids[3],
			r.BytesIn, r.BytesOut, r.DurationMs, ids[4], ids[5], nullable(r.Rule), ids[6], ids[7])
		if err != nil {
			return err
		}
		k := key{r.TS / 60000, ids[0], ids[2]}
		v := roll[k]
		roll[k] = [3]int64{v[0] + 1, v[1] + r.BytesIn, v[2] + r.BytesOut}
		conn := r.ConnID
		if conn == "" && (f.rollups || r.TLS != nil) {
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			conn = "#" + strconv.FormatInt(id, 10)
		}
		if r.TLS != nil {
			if err := writeTLS(tx, in, &r, conn, ids[0], ids[1], ids[3], ids[7]); err != nil {
				return err
			}
		}
		if f.rollups {
			opened := r.TS
			if r.ConnID != "" {
				opened = r.TS - max(r.DurationMs, 0)
			}
			conns.add(ids[1], r.Session, conn, domainID(&r, ids[2]), r.DestIP, ids[7], r.TS, opened, r.BytesOut, r.BytesIn)
		}
	}
	if err := s.writeConns(f, tx, conns); err != nil {
		return err
	}
	for k, v := range conns {
		if !strings.HasPrefix(k.conn, "#") { // "#<id>" is a name in this file only
			*refs = append(*refs, connRef{v.session, k.conn})
		}
	}
	up, err := tx.Prepare(`INSERT INTO net_rollup(minute,app,domain,n,bytes_in,bytes_out) VALUES(?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET n=n+excluded.n, bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out`)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for k, v := range roll {
		if _, err := up.Exec(k.minute, k.app, k.domain, v[0], v[1], v[2]); err != nil {
			return err
		}
	}
	return nil
}

func (in *interner) ids(vs ...string) ([]int64, error) {
	out := make([]int64, len(vs))
	for i, v := range vs {
		id, err := in.id(v)
		if err != nil {
			return nil, err
		}
		out[i] = id
	}
	return out, nil
}

// splitPath splits "/a/b/c.txt" into "/a/b/" and "c.txt". The folder is
// interned; the file name is stored inline.
func splitPath(p string) (dir, name string) {
	i := strings.LastIndexByte(p, '/')
	return p[:i+1], p[i+1:]
}

func (s *Store) writeFs(f *dayFile, tx *sql.Tx, rows []FsRow, idx []int) error {
	in, err := newInterner(f, tx)
	if err != nil {
		return err
	}
	defer func() { _ = in.stmt.Close() }()
	ins, err := tx.Prepare(`INSERT INTO events_fs(ts,seq,app,session,op,dir,name,target_path,access,is_dir,result,rule,profile,exe,sensitive) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	type key struct{ minute, app, op, result int64 }
	roll := map[key]int64{}
	sess := sessRollup{}
	for _, i := range idx {
		r := rows[i]
		dir, name := splitPath(r.Path)
		ids, err := in.ids(noApp, r.Session, r.Op, dir, r.Access, r.Result, r.Profile, r.Exe)
		if err != nil {
			return err
		}
		if _, err := ins.Exec(r.TS, r.Seq, ids[0], ids[1], ids[2], ids[3], name, nullable(r.TargetPath), ids[4], r.IsDir,
			ids[5], nullable(r.Rule), ids[6], ids[7], r.Sensitive); err != nil {
			return err
		}
		roll[key{r.TS / 60000, ids[0], ids[2], ids[5]}]++
		if f.rollups {
			sess.add(ids[1], ids[7], r.TS, isChange[r.Op], r.Sensitive)
		}
	}
	if err := sess.write(tx); err != nil {
		return err
	}
	up, err := tx.Prepare(`INSERT INTO fs_rollup(minute,app,op,result,n) VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n`)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for k, n := range roll {
		if _, err := up.Exec(k.minute, k.app, k.op, k.result, n); err != nil {
			return err
		}
	}
	return nil
}

// aad binds a sealed blob to its file and row.
func aad(day, kind, table string, id int64) []byte {
	return []byte(fmt.Sprintf("greywatch-local/v1|%s|%s|%s|%d", day, kind, table, id))
}

// ErrSeal marks a write that failed because content could not be sealed.
var ErrSeal = errors.New("store: seal failed")

// sealJSON compresses then seals v (sealed data does not compress).
func (s *Store) sealJSON(v any, ad []byte) (string, []byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", nil, err
	}
	id, blob, err := s.keys.Seal(s.enc.EncodeAll(raw, nil), ad)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrSeal, err)
	}
	return id, blob, nil
}

func (s *Store) openJSON(keyID string, blob, ad []byte, v any) error {
	z, err := s.keys.Open(keyID, blob, ad)
	if err != nil {
		return err
	}
	raw, err := s.dec.DecodeAll(z, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func (s *Store) writeHTTP(f *dayFile, tx *sql.Tx, rows []HTTPRow, idx []int, fts bool) error {
	in, err := newInterner(f, tx)
	if err != nil {
		return err
	}
	defer func() { _ = in.stmt.Close() }()
	ins, err := tx.Prepare(`INSERT INTO events_http(ts,seq,app,session,request_id,method,host,uri,proto,status_code,duration_ms,dest_ip,dest_port,req_body_len,resp_body_len,req_truncated,resp_truncated,rule,profile,exe,plain,plain_secret,tls_info) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	body, err := tx.Prepare(`INSERT INTO http_bodies(id,key_id,blob) VALUES(?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	dis, err := tx.Prepare(`INSERT INTO events_http_dissected(id,ts,app,session,provider,conversation_id,model,client_hint,message_count,input_tokens,output_tokens,has_error,flag_level,flag_rule_label,tool_names,key_id,content,cache_read_tokens,cache_write_tokens) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = dis.Close() }()
	ftsIns, err := tx.Prepare(`INSERT INTO conv_fts(rowid,text) VALUES(?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ftsIns.Close() }()

	for _, i := range idx {
		r := rows[i]
		ids, err := in.ids(noApp, r.Session, r.Method, r.Host, r.Proto, r.Profile, r.Exe)
		if err != nil {
			return err
		}
		// One string per connection: its requests share the id.
		var tlsInfo any
		if r.TLSInfo != "" {
			if tlsInfo, err = in.id(r.TLSInfo); err != nil {
				return err
			}
		}
		res, err := ins.Exec(r.TS, r.Seq, ids[0], ids[1], nullable(r.RequestID), ids[2], ids[3], r.URI, ids[4],
			r.Status, r.DurationMs, nullable(r.DestIP), r.DestPort, r.ReqBodyLen, r.RespBodyLen,
			r.ReqTruncated, r.RespTruncated, nullable(r.Rule), ids[5], ids[6],
			r.Plain, r.PlainSecret, tlsInfo)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if r.Content != nil {
			keyID, blob, err := s.sealJSON(r.Content, aad(f.day, KindHTTP, "http_bodies", id))
			if err != nil {
				return err
			}
			if _, err := body.Exec(id, keyID, blob); err != nil {
				return err
			}
		}
		if d := r.Dissected; d != nil {
			var keyID any
			var blob []byte
			if d.SystemText != "" || len(d.Turns) > 0 {
				k, b, err := s.sealJSON(dissectedContent{SystemText: d.SystemText, Turns: d.Turns},
					aad(f.day, KindHTTP, "events_http_dissected", id))
				if err != nil {
					return err
				}
				keyID, blob = k, b
			}
			tools := append([]string(nil), d.ToolNames...)
			sort.Strings(tools)
			if _, err := dis.Exec(id, r.TS, ids[0], ids[1], nullable(d.Provider), nullable(d.ConversationID), nullable(d.Model),
				nullable(d.ClientHint), d.MessageCount, d.InputTokens, d.OutputTokens, d.HasError, d.FlagLevel,
				nullable(d.FlagRuleLabel), nullable(strings.Join(tools, ",")), keyID, blob, d.CacheReadTokens, d.CacheWriteTokens); err != nil {
				return err
			}
			if fts && d.SearchText != "" {
				if _, err := ftsIns.Exec(id, d.SearchText); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func writeReads(f *dayFile, tx *sql.Tx, rows []ReadRow, idx []int) error {
	in, err := newInterner(f, tx)
	if err != nil {
		return err
	}
	defer func() { _ = in.stmt.Close() }()
	up, err := tx.Prepare(`INSERT INTO read_index(exe,dir,name,hour,first_ts,last_ts,n,procs,session,profile,app) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET first_ts=MIN(first_ts,excluded.first_ts), last_ts=MAX(last_ts,excluded.last_ts),
		n=n+excluded.n, procs=procs+excluded.procs`)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for _, i := range idx {
		r := rows[i]
		dir, name := splitPath(r.Path)
		ids, err := in.ids(r.Exe, dir, r.Session, r.Profile, noApp)
		if err != nil {
			return err
		}
		if _, err := up.Exec(ids[0], ids[1], name, r.Hour, r.First, r.Last, r.N, r.Procs, ids[2], ids[3], ids[4]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) writeBursts(f *dayFile, tx *sql.Tx, rows []BurstRow, idx []int) error {
	in, err := newInterner(f, tx)
	if err != nil {
		return err
	}
	defer func() { _ = in.stmt.Close() }()
	ins, err := tx.Prepare(`INSERT INTO read_bursts(first_ts,last_ts,session,exe,profile,app,dir,n,names) VALUES(?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	for _, i := range idx {
		r := rows[i]
		ids, err := in.ids(r.Session, r.Exe, r.Profile, noApp, r.Dir)
		if err != nil {
			return err
		}
		names := s.enc.EncodeAll([]byte(strings.Join(r.Names, "\n")), nil)
		if _, err := ins.Exec(r.First, r.Last, ids[0], ids[1], ids[2], ids[3], ids[4], len(r.Names), names); err != nil {
			return err
		}
	}
	return nil
}
