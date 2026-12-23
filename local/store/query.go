package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Query selects events, newest first.
type Query struct {
	// From and To bound the event time (unix ms); zero means open.
	From, To int64
	// Host (http) or Domain (net) filter by exact value, or with
	// Contains by case-insensitive text in it (the app's search boxes:
	// the list narrows while the user types). Host and Domain also match
	// the destination IP when the value can be part of one (hostOrIP).
	Host, Domain string
	Contains     bool
	// Exe (http) filters by program name, as Host does; Session (http) by one
	// run of a program (exact).
	Exe, Session string
	// PathPrefix (fs) keeps events under this folder ("/Users/me/src/").
	PathPrefix string
	// Text (fs) keeps events whose path, rename target or program (exe)
	// holds this text (ASCII case ignored): the Files page's search.
	Text string
	// Changes (fs) keeps the changes (changeOps: creates, writes, renames,
	// deletes, truncates).
	Changes bool
	// Hits keeps only rule outcomes (result other than observe): the
	// desktop app's rule-hits view (net and fs).
	Hits bool
	// Limit is the page size; default 100.
	Limit int
	// After continues a previous page.
	After *Cursor
}

// Cursor marks the last row of a page.
type Cursor struct {
	Day string `json:"day"`
	TS  int64  `json:"ts"`
	ID  int64  `json:"id"`
}

// Ref names one row.
type Ref struct {
	Day string `json:"day"`
	ID  int64  `json:"id"`
}

// NetEvent is a stored network event.
type NetEvent struct {
	Ref
	TS         int64  `json:"ts"`
	Seq        int64  `json:"seq"`
	Session    string `json:"session"`
	ConnID     string `json:"conn_id"`
	DestIP     string `json:"dest_ip"`
	DestPort   int    `json:"dest_port"`
	Domain     string `json:"domain"`
	Protocol   string `json:"protocol"`
	BytesIn    int64  `json:"bytes_in"`
	BytesOut   int64  `json:"bytes_out"`
	DurationMs int64  `json:"duration_ms"`
	Result     string `json:"result"`
	Phase      string `json:"phase"`
	Rule       string `json:"rule"`
	Origin
	// The connection's key exchange: posture, summary and
	// the net_tls key for GET /v1/tls/conn (with Session and TS); "" when
	// none was read (not TLS or QUIC, or before this was recorded).
	KeyExchange        string `json:"key_exchange" ts:"\"pq\" | \"classical\" | \"legacy\" | \"resumed\" | \"unknown\" | \"\""`
	KeyExchangeSummary string `json:"key_exchange_summary"`
	TLSConn            string `json:"tls_conn"`
}

// FsEvent is a stored filesystem event.
type FsEvent struct {
	Ref
	TS         int64  `json:"ts"`
	Seq        int64  `json:"seq"`
	Session    string `json:"session"`
	Op         string `json:"op"`
	Path       string `json:"path"`
	TargetPath string `json:"target_path"`
	Access     string `json:"access"`
	IsDir      bool   `json:"is_dir"`
	Result     string `json:"result"`
	Rule       string `json:"rule"`
	Origin
}

// HTTPEvent is a stored HTTP transaction without its sealed content.
type HTTPEvent struct {
	Ref
	TS            int64  `json:"ts"`
	Seq           int64  `json:"seq"`
	Session       string `json:"session"`
	RequestID     string `json:"request_id"`
	Method        string `json:"method"`
	Host          string `json:"host"`
	URI           string `json:"uri"`
	Proto         string `json:"proto"`
	Status        int    `json:"status"`
	DurationMs    int64  `json:"duration_ms"`
	DestIP        string `json:"dest_ip"`
	DestPort      int    `json:"dest_port"`
	ReqBodyLen    int    `json:"req_body_len"`
	RespBodyLen   int    `json:"resp_body_len"`
	ReqTruncated  bool   `json:"req_truncated"`
	RespTruncated bool   `json:"resp_truncated"`
	Rule          string `json:"rule"`
	HasContent    bool   `json:"has_content"`
	// Plain: read from an unencrypted HTTP flow, no interception; PlainSecret: it carried a credential (a flag).
	Plain       bool `json:"plain"`
	PlainSecret bool `json:"plain_secret"`
	Origin
	// The key exchange of the connection that carried the request, from the capture: posture and summary; the detail is GET
	// /v1/http/{day}/{id}/tls. "" for plain HTTP and when it was not read.
	KeyExchange        string `json:"key_exchange" ts:"\"pq\" | \"classical\" | \"legacy\" | \"resumed\" | \"unknown\" | \"\""`
	KeyExchangeSummary string `json:"key_exchange_summary"`
}

func (q Query) limit() int {
	if q.Limit <= 0 {
		return 100
	}
	return q.Limit
}

// dayPad widens a query's day range on both sides. Day files are named in
// the zone in force when they were written; after a zone change (travel,
// or the host's zone setting) a file holds rows that belong to the
// neighbour day in the new zone. Callers filter rows by time anyway.
const dayPad = 24 * 60 * 60 * 1000

// dayRange lists the days to visit for q, newest first, padded by one day
// on each side (dayPad).
func (s *Store) dayRange(q Query) ([]string, error) {
	return s.days(q, dayPad)
}

// days lists the days to visit for q, newest first, with pad ms more on
// each side of From and To.
func (s *Store) days(q Query, pad int64) ([]string, error) {
	days, err := s.Days()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range days {
		if q.After != nil && d > q.After.Day {
			continue
		}
		if q.From > 0 && d < s.DayOf(q.From-pad) {
			continue
		}
		if q.To > 0 && d > s.DayOf(q.To+pad) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// where builds the time and keyset conditions shared by all event queries.
func (q Query) where(day, alias string) (string, []any) {
	var conds []string
	var args []any
	if q.From > 0 {
		conds = append(conds, alias+".ts >= ?")
		args = append(args, q.From)
	}
	if q.To > 0 {
		conds = append(conds, alias+".ts < ?")
		args = append(args, q.To)
	}
	if q.After != nil && q.After.Day == day {
		conds = append(conds, fmt.Sprintf("(%[1]s.ts < ? OR (%[1]s.ts = ? AND %[1]s.id < ?))", alias))
		args = append(args, q.After.TS, q.After.TS, q.After.ID)
	}
	return strings.Join(conds, " AND "), args
}

func and(parts ...string) string {
	var keep []string
	for _, p := range parts {
		if p != "" {
			keep = append(keep, p)
		}
	}
	if len(keep) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(keep, " AND ")
}

// eachDay runs fn on each day's kind file, newest first, until want rows are
// collected. fn returns how many rows it added.
func (s *Store) eachDay(q Query, kind string, fn func(day string, f *dayFile, need int) (int, error)) error {
	days, err := s.dayRange(q)
	if err != nil {
		return err
	}
	need := q.limit()
	for _, d := range days {
		if need <= 0 {
			return nil
		}
		f, err := s.acquire(d, kind, false)
		if err != nil {
			return err
		}
		if f == nil {
			continue
		}
		n, err := fn(d, f, need)
		s.release(f)
		if err != nil {
			return fmt.Errorf("store: %s/%s: %w", d, kind, err)
		}
		need -= n
	}
	return nil
}

func next[T any](rows []T, limit int, last func(T) Cursor) *Cursor {
	if len(rows) < limit {
		return nil
	}
	c := last(rows[len(rows)-1])
	return &c
}

// Net returns network events, newest first, and the cursor of the next page
// (nil at the end).
func (s *Store) Net(q Query) ([]NetEvent, *Cursor, error) {
	var out []NetEvent
	err := s.eachDay(q, KindNet, func(day string, f *dayFile, need int) (int, error) {
		w, args := q.where(day, "n")
		var extra []string
		if q.Domain != "" {
			c, a := q.hostOrIP("n.domain", "n.dest_ip", q.Domain)
			extra, args = append(extra, c), append(args, a...)
		}
		if q.Hits {
			extra = append(extra, "n.result <> IFNULL((SELECT id FROM strs WHERE s = 'observe'), -1)")
		}
		args = append(args, need)
		rows, err := f.db.Query(`SELECT n.id, n.ts, n.seq, se.s, IFNULL(n.conn_id,''), IFNULL(n.dest_ip,''), IFNULL(n.dest_port,0),
			d.s, p.s, n.bytes_in, n.bytes_out, n.duration_ms, r.s, ph.s, IFNULL(n.rule,''),
			IFNULL((SELECT s FROM strs WHERE id=n.profile),''), IFNULL((SELECT s FROM strs WHERE id=n.exe),''),
			IFNULL(tp.s,''), IFNULL(t.summary,''), IFNULL(t.conn,'')
			FROM events_net n JOIN strs se ON se.id=n.session JOIN strs d ON d.id=n.domain
			JOIN strs p ON p.id=n.protocol JOIN strs r ON r.id=n.result JOIN strs ph ON ph.id=n.phase
			LEFT JOIN net_tls t ON t.session = n.session AND t.conn = IFNULL(n.conn_id, '#' || n.id)
			LEFT JOIN strs tp ON tp.id = t.posture`+
			and(append([]string{w}, extra...)...)+` ORDER BY n.ts DESC, n.id DESC LIMIT ?`, args...)
		if err != nil {
			return 0, err
		}
		defer func() { _ = rows.Close() }()
		n := 0
		for rows.Next() {
			e := NetEvent{Ref: Ref{Day: day}}
			if err := rows.Scan(&e.ID, &e.TS, &e.Seq, &e.Session, &e.ConnID, &e.DestIP, &e.DestPort,
				&e.Domain, &e.Protocol, &e.BytesIn, &e.BytesOut, &e.DurationMs, &e.Result, &e.Phase, &e.Rule,
				&e.Profile, &e.Exe, &e.KeyExchange, &e.KeyExchangeSummary, &e.TLSConn); err != nil {
				return n, err
			}
			out = append(out, e)
			n++
		}
		return n, rows.Err()
	})
	return out, next(out, q.limit(), func(e NetEvent) Cursor { return Cursor{e.Day, e.TS, e.ID} }), err
}

// narrowPrefixFolders is where the fs path-prefix query switches plans: up to
// this many folders under the prefix, use the folder index; above it, walk the
// time index (the planner's own choice took 1–3 s).
const narrowPrefixFolders = 64

// prefixEnd is the smallest string greater than every string with prefix p.
func prefixEnd(p string) string {
	b := []byte(p)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1])
		}
	}
	return string(b) + "\xff"
}

// Fs returns filesystem events, newest first.
//
// With Text, one call reads at most fsTextScanRows rows (newest first,
// over all its days): a page can then hold fewer rows than the limit and still have a
// next cursor, where the next call goes on (file names are not indexed:
// the search reads the rows).
func (s *Store) Fs(q Query) ([]FsEvent, *Cursor, error) {
	var out []FsEvent
	var stop *Cursor // Text: the scan budget ran out here
	budget := fsTextScanRows
	prefix := q.PathPrefix
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	err := s.eachDay(q, KindFs, func(day string, f *dayFile, need int) (int, error) {
		if stop != nil {
			return need, nil // ends the walk
		}
		w, args := q.where(day, "f")
		from := "events_fs f"
		var extra []string
		if q.Text != "" {
			// The row where this call's scan budget ends, if the day
			// has that many rows left; else the day's rows use up part
			// of it.
			var b Cursor
			err := f.db.QueryRow(`SELECT f.ts, f.id FROM events_fs f INDEXED BY fs_ts`+and(w)+
				` ORDER BY f.ts DESC, f.id DESC LIMIT 1 OFFSET ?`, append(append([]any{}, args...), budget-1)...).Scan(&b.TS, &b.ID)
			switch {
			case err == nil:
				b.Day = day
				stop = &b
				extra = append(extra, "(f.ts > ? OR (f.ts = ? AND f.id >= ?))")
				args = append(args, b.TS, b.TS, b.ID)
			case errors.Is(err, sql.ErrNoRows):
				var n int
				if err := f.db.QueryRow(`SELECT COUNT(*) FROM (SELECT 1 FROM events_fs f INDEXED BY fs_ts`+and(w)+` LIMIT ?)`,
					append(append([]any{}, args...), budget)...).Scan(&n); err != nil {
					return 0, err
				}
				budget -= n
			default:
				return 0, err
			}
		}
		if q.Hits {
			extra = append(extra, "f.result <> IFNULL((SELECT id FROM strs WHERE s = 'observe'), -1)")
		}
		if q.Changes {
			extra = append(extra, "f.op IN "+changeOpsSQL)
		}
		var with []any
		if q.Text != "" {
			c, wa, a := fsTextMatch(q.Text)
			extra, args, with = append(extra, c), append(args, a...), wa
		}
		if prefix != "" {
			var folders int
			if err := f.db.QueryRow(`SELECT COUNT(*) FROM strs WHERE s >= ? AND s < ?`, prefix, prefixEnd(prefix)).Scan(&folders); err != nil {
				return 0, err
			}
			if folders == 0 {
				return 0, nil
			}
			if folders <= narrowPrefixFolders {
				extra = append(extra, "f.dir IN (SELECT id FROM strs WHERE s >= ? AND s < ?)")
			} else {
				from = "events_fs f INDEXED BY fs_ts"
				extra = append(extra, "f.ts > 0", "dr.s >= ? AND dr.s < ?")
			}
			args = append(args, prefix, prefixEnd(prefix))
		}
		args = append(append(with, args...), need)
		pre := ""
		if with != nil {
			pre = fsTextWith
		}
		rows, err := f.db.Query(pre+`SELECT f.id, f.ts, f.seq, se.s, o.s, dr.s || f.name, IFNULL(f.target_path,''),
			IFNULL(ac.s,''), f.is_dir, r.s, IFNULL(f.rule,''),
			IFNULL((SELECT s FROM strs WHERE id=f.profile),''), IFNULL((SELECT s FROM strs WHERE id=f.exe),'')
			FROM `+from+` JOIN strs se ON se.id=f.session JOIN strs o ON o.id=f.op
			JOIN strs dr ON dr.id=f.dir JOIN strs r ON r.id=f.result LEFT JOIN strs ac ON ac.id=f.access`+
			and(append([]string{w}, extra...)...)+` ORDER BY f.ts DESC, f.id DESC LIMIT ?`, args...)
		if err != nil {
			return 0, err
		}
		defer func() { _ = rows.Close() }()
		n := 0
		for rows.Next() {
			e := FsEvent{Ref: Ref{Day: day}}
			if err := rows.Scan(&e.ID, &e.TS, &e.Seq, &e.Session, &e.Op, &e.Path, &e.TargetPath,
				&e.Access, &e.IsDir, &e.Result, &e.Rule, &e.Profile, &e.Exe); err != nil {
				return n, err
			}
			out = append(out, e)
			n++
		}
		if n == need {
			stop = nil // a full page: it ends at its last row
		}
		return n, rows.Err()
	})
	if stop != nil && err == nil {
		return out, stop, nil
	}
	return out, next(out, q.limit(), func(e FsEvent) Cursor { return Cursor{e.Day, e.TS, e.ID} }), err
}

// fsTextScanRows bounds the rows one Fs call with Text reads (about
// 0.2 s).
var fsTextScanRows = 250_000

// fsTextWith is the strings that hold the search text (one pass over the
// day's strings), for fsTextMatch.
const fsTextWith = `WITH m(id) AS MATERIALIZED (SELECT id FROM strs WHERE s LIKE ? ESCAPE '\') `

// fsTextMatch is the condition "the path, rename target or program (exe)
// holds text" of an fs query, its WITH argument and its arguments.
// Per row it checks set lookups and the file name only, not the joined
// path: a text across the last '/' matches the folder's end and the
// name's start.
func fsTextMatch(text string) (string, []any, []any) {
	esc := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
	l := "%" + esc.Replace(text) + "%"
	cond := `f.dir IN (SELECT id FROM m) OR f.exe IN (SELECT id FROM m)
		OR IFNULL(f.target_path,'') LIKE ? ESCAPE '\'`
	args := []any{l}
	if i := strings.LastIndexByte(text, '/'); i < 0 {
		cond += ` OR f.name LIKE ? ESCAPE '\'`
		args = append(args, l)
	} else if i < len(text)-1 {
		cond += ` OR (f.dir IN (SELECT id FROM strs WHERE s LIKE ? ESCAPE '\') AND f.name LIKE ? ESCAPE '\')`
		args = append(args, "%"+esc.Replace(text[:i+1]), esc.Replace(text[i+1:])+"%")
	}
	return "(" + cond + ")", []any{l}, args
}

// HTTP returns HTTP transactions (metadata only), newest first.
func (s *Store) HTTP(q Query) ([]HTTPEvent, *Cursor, error) {
	var out []HTTPEvent
	err := s.eachDay(q, KindHTTP, func(day string, f *dayFile, need int) (int, error) {
		w, args := q.where(day, "h")
		var extra []string
		if q.Host != "" {
			c, a := q.hostOrIP("h.host", "h.dest_ip", q.Host)
			extra, args = append(extra, c), append(args, a...)
		}
		if q.Exe != "" {
			c, a := q.strMatch("h.exe", q.Exe)
			extra, args = append(extra, c), append(args, a)
		}
		if q.Session != "" {
			extra, args = append(extra, "se.s = ?"), append(args, q.Session)
		}
		args = append(args, need)
		rows, err := f.db.Query(`SELECT h.id, h.ts, h.seq, se.s, IFNULL(h.request_id,''), m.s, ho.s, h.uri, p.s,
			h.status_code, h.duration_ms, IFNULL(h.dest_ip,''), IFNULL(h.dest_port,0), h.req_body_len, h.resp_body_len,
			h.req_truncated, h.resp_truncated, IFNULL(h.rule,''),
			EXISTS(SELECT 1 FROM http_bodies b WHERE b.id=h.id),
			IFNULL((SELECT s FROM strs WHERE id=h.profile),''), IFNULL((SELECT s FROM strs WHERE id=h.exe),''),
			IFNULL(h.plain,0), IFNULL(h.plain_secret,0), IFNULL(ti.s,'')
			FROM events_http h JOIN strs se ON se.id=h.session JOIN strs m ON m.id=h.method
			JOIN strs ho ON ho.id=h.host JOIN strs p ON p.id=h.proto LEFT JOIN strs ti ON ti.id=h.tls_info`+
			and(append([]string{w}, extra...)...)+` ORDER BY h.ts DESC, h.id DESC LIMIT ?`, args...)
		if err != nil {
			return 0, err
		}
		defer func() { _ = rows.Close() }()
		n := 0
		kex := kexCache{}
		for rows.Next() {
			e := HTTPEvent{Ref: Ref{Day: day}}
			var info string
			if err := rows.Scan(&e.ID, &e.TS, &e.Seq, &e.Session, &e.RequestID, &e.Method, &e.Host, &e.URI, &e.Proto,
				&e.Status, &e.DurationMs, &e.DestIP, &e.DestPort, &e.ReqBodyLen, &e.RespBodyLen,
				&e.ReqTruncated, &e.RespTruncated, &e.Rule, &e.HasContent, &e.Profile, &e.Exe,
				&e.Plain, &e.PlainSecret, &info); err != nil {
				return n, err
			}
			e.KeyExchange, e.KeyExchangeSummary = kex.of(info)
			out = append(out, e)
			n++
		}
		return n, rows.Err()
	})
	return out, next(out, q.limit(), func(e HTTPEvent) Cursor { return Cursor{e.Day, e.TS, e.ID} }), err
}

// ErrNotFound is returned for a row that does not exist.
var ErrNotFound = errors.New("store: not found")

// HTTPContent opens one transaction's sealed headers and bodies. It fails
// with seal.ErrLocked while the key is locked.
func (s *Store) HTTPContent(ref Ref) (*HTTPContent, error) {
	f, err := s.acquire(ref.Day, KindHTTP, false)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, ErrNotFound
	}
	defer s.release(f)
	var keyID string
	var blob []byte
	var plain bool
	err = f.db.QueryRow(`SELECT b.key_id, b.blob, IFNULL(h.plain,0) FROM http_bodies b LEFT JOIN events_http h ON h.id=b.id
		WHERE b.id=?`, ref.ID).Scan(&keyID, &blob, &plain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var c HTTPContent
	if err := s.openJSON(keyID, blob, aad(ref.Day, KindHTTP, "http_bodies", ref.ID), &c); err != nil {
		return nil, err
	}
	c.Plain = plain
	return &c, nil
}

// --- totals (rollups) --------------------------------------------------------

// FsTotal is a count of fs events per op and result.
type FsTotal struct {
	Op     string `json:"op"`
	Result string `json:"result"`
	N      int64  `json:"n"`
}

// NetTotal is the traffic per domain.
type NetTotal struct {
	Domain   string `json:"domain"`
	N        int64  `json:"n"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

func minuteRange(q Query) (string, []any) {
	var conds []string
	var args []any
	if q.From > 0 {
		conds = append(conds, "r.minute >= ?")
		args = append(args, q.From/60000)
	}
	if q.To > 0 {
		conds = append(conds, "r.minute < ?")
		args = append(args, (q.To+59999)/60000)
	}
	return and(conds...), args
}

// FsTotals sums the fs rollups over q's time range (minute resolution).
func (s *Store) FsTotals(q Query) ([]FsTotal, error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, err
	}
	sum := map[[2]string]int64{}
	for _, d := range days {
		f, err := s.acquire(d, KindFs, false)
		if err != nil {
			return nil, err
		}
		if f == nil {
			continue
		}
		w, args := minuteRange(q)
		err = func() error {
			rows, err := f.db.Query(`SELECT o.s, r2.s, SUM(r.n) FROM fs_rollup r
				JOIN strs o ON o.id=r.op JOIN strs r2 ON r2.id=r.result`+w+` GROUP BY r.op, r.result`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var k [2]string
				var n int64
				if err := rows.Scan(&k[0], &k[1], &n); err != nil {
					return err
				}
				sum[k] += n
			}
			return rows.Err()
		}()
		s.release(f)
		if err != nil {
			return nil, err
		}
	}
	out := make([]FsTotal, 0, len(sum))
	for k, n := range sum {
		out = append(out, FsTotal{Op: k[0], Result: k[1], N: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N })
	return out, nil
}

// NetTotals sums the net rollups over q's time range, largest first.
func (s *Store) NetTotals(q Query) ([]NetTotal, error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, err
	}
	sum := map[string][3]int64{}
	for _, d := range days {
		f, err := s.acquire(d, KindNet, false)
		if err != nil {
			return nil, err
		}
		if f == nil {
			continue
		}
		w, args := minuteRange(q)
		err = func() error {
			rows, err := f.db.Query(`SELECT dm.s, SUM(r.n), SUM(r.bytes_in), SUM(r.bytes_out) FROM net_rollup r
				JOIN strs dm ON dm.id=r.domain`+w+` GROUP BY r.domain`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var k string
				var v [3]int64
				if err := rows.Scan(&k, &v[0], &v[1], &v[2]); err != nil {
					return err
				}
				o := sum[k]
				sum[k] = [3]int64{o[0] + v[0], o[1] + v[1], o[2] + v[2]}
			}
			return rows.Err()
		}()
		s.release(f)
		if err != nil {
			return nil, err
		}
	}
	out := make([]NetTotal, 0, len(sum))
	for k, v := range sum {
		out = append(out, NetTotal{Domain: k, N: v[0], BytesIn: v[1], BytesOut: v[2]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BytesIn+out[i].BytesOut > out[j].BytesIn+out[j].BytesOut })
	return out, nil
}

// --- conversations -----------------------------------------------------------

// ConversationSummary is one conversation across days.
type ConversationSummary struct {
	ConversationID string `json:"conversation_id"`
	Provider       string `json:"provider"`
	Model          string `json:"model"`
	First          int64  `json:"first"`
	Last           int64  `json:"last"`
	Calls          int    `json:"calls"`
	InputTokens    int64  `json:"input_tokens"`
	OutputTokens   int64  `json:"output_tokens"`
	// CacheReadTokens/CacheWriteTokens: the part of InputTokens the provider
	// served from, and wrote to, its prompt cache (0 when not reported).
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	MaxFlagLevel     int   `json:"max_flag_level"`
	// AgentSession is the agent session (its root's session) of the
	// conversation's latest call that has one; "" when none.
	AgentSession string `json:"agent_session"`
}

// Call is one dissected call; SystemText and Turns are filled by
// ConversationCalls when the key is unlocked.
type Call struct {
	Ref
	TS           int64  `json:"ts"`
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	MessageCount int    `json:"message_count"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	// CacheReadTokens/CacheWriteTokens: the part of InputTokens the provider
	// served from, and wrote to, its prompt cache (0 when not reported).
	CacheReadTokens  int64           `json:"cache_read_tokens"`
	CacheWriteTokens int64           `json:"cache_write_tokens"`
	HasError         bool            `json:"has_error"`
	FlagLevel        int             `json:"flag_level"`
	FlagRuleLabel    string          `json:"flag_rule_label"`
	ToolNames        string          `json:"tool_names"`
	SystemText       string          `json:"system_text,omitempty"`
	Turns            json.RawMessage `json:"turns,omitempty"`
}

// Conversations lists conversations active in q's time range, most recent
// first. Calls without a conversation id are left out.
func (s *Store) Conversations(q Query) ([]ConversationSummary, error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, err
	}
	byID := map[string]*ConversationSummary{}
	type callSess struct {
		session string
		last    int64
	}
	sessOf := map[string][]callSess{} // conversation → its calls' sessions
	for _, d := range days {
		f, err := s.acquire(d, KindHTTP, false)
		if err != nil {
			return nil, err
		}
		if f == nil {
			continue
		}
		w, args := Query{From: q.From, To: q.To}.where(d, "x")
		err = func() error {
			rows, err := f.db.Query(`SELECT x.conversation_id, se.s, MAX(x.ts) FROM events_http_dissected x
				JOIN strs se ON se.id = x.session`+and(w, "x.conversation_id IS NOT NULL")+` GROUP BY x.conversation_id, x.session`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id string
				var cs callSess
				if err := rows.Scan(&id, &cs.session, &cs.last); err != nil {
					return err
				}
				sessOf[id] = append(sessOf[id], cs)
			}
			return rows.Err()
		}()
		if err != nil {
			s.release(f)
			return nil, err
		}
		err = func() error {
			rows, err := f.db.Query(`SELECT x.conversation_id, IFNULL(MAX(x.provider),''), IFNULL(MAX(x.model),''),
				MIN(x.ts), MAX(x.ts), COUNT(*), SUM(x.input_tokens), SUM(x.output_tokens), MAX(x.flag_level),
				IFNULL(SUM(x.cache_read_tokens),0), IFNULL(SUM(x.cache_write_tokens),0)
				FROM events_http_dissected x`+and(w, "x.conversation_id IS NOT NULL")+
				` GROUP BY x.conversation_id`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var c ConversationSummary
				if err := rows.Scan(&c.ConversationID, &c.Provider, &c.Model, &c.First, &c.Last, &c.Calls,
					&c.InputTokens, &c.OutputTokens, &c.MaxFlagLevel, &c.CacheReadTokens, &c.CacheWriteTokens); err != nil {
					return err
				}
				if o := byID[c.ConversationID]; o != nil {
					o.First = min(o.First, c.First)
					o.Last = max(o.Last, c.Last)
					o.Calls += c.Calls
					o.InputTokens += c.InputTokens
					o.OutputTokens += c.OutputTokens
					o.CacheReadTokens += c.CacheReadTokens
					o.CacheWriteTokens += c.CacheWriteTokens
					o.MaxFlagLevel = max(o.MaxFlagLevel, c.MaxFlagLevel)
				} else {
					byID[c.ConversationID] = &c
				}
			}
			return rows.Err()
		}()
		s.release(f)
		if err != nil {
			return nil, err
		}
	}
	out := make([]ConversationSummary, 0, len(byID))
	for _, c := range byID {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	if l := q.limit(); len(out) > l {
		out = out[:l]
	}
	// The agent session of each listed conversation: the root of its
	// latest call's session that has one.
	want := map[string]bool{}
	for _, c := range out {
		for _, cs := range sessOf[c.ConversationID] {
			want[cs.session] = true
		}
	}
	roots, err := s.rootsOf(days, keys(want))
	if err != nil {
		return nil, err
	}
	for i := range out {
		var best int64
		for _, cs := range sessOf[out[i].ConversationID] {
			if r := roots[cs.session]; r != "" && cs.last >= best {
				best, out[i].AgentSession = cs.last, r
			}
		}
	}
	return out, nil
}

// ConversationCalls returns one conversation's calls in time order, across
// the days in q's range. With open set it also unseals each call's system
// prompt and turns (fails with seal.ErrLocked while the key is locked).
func (s *Store) ConversationCalls(conversationID string, q Query, open bool) ([]Call, error) {
	// Whole days, not filtered by time: no padding.
	days, err := s.days(Query{From: q.From, To: q.To}, 0)
	if err != nil {
		return nil, err
	}
	var out []Call
	for i := len(days) - 1; i >= 0; i-- { // oldest day first
		d := days[i]
		f, err := s.acquire(d, KindHTTP, false)
		if err != nil {
			return nil, err
		}
		if f == nil {
			continue
		}
		err = func() error {
			rows, err := f.db.Query(`SELECT x.id, x.ts, IFNULL(x.provider,''), IFNULL(x.model,''), x.message_count,
				x.input_tokens, x.output_tokens, x.has_error, x.flag_level, IFNULL(x.flag_rule_label,''), IFNULL(x.tool_names,''),
				IFNULL(x.key_id,''), x.content, IFNULL(x.cache_read_tokens,0), IFNULL(x.cache_write_tokens,0)
				FROM events_http_dissected x WHERE x.conversation_id = ? ORDER BY x.ts, x.id`, conversationID)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				c := Call{Ref: Ref{Day: d}}
				var keyID string
				var blob []byte
				if err := rows.Scan(&c.ID, &c.TS, &c.Provider, &c.Model, &c.MessageCount, &c.InputTokens,
					&c.OutputTokens, &c.HasError, &c.FlagLevel, &c.FlagRuleLabel, &c.ToolNames, &keyID, &blob,
					&c.CacheReadTokens, &c.CacheWriteTokens); err != nil {
					return err
				}
				if open && len(blob) > 0 {
					var dc dissectedContent
					if err := s.openJSON(keyID, blob, aad(d, KindHTTP, "events_http_dissected", c.ID), &dc); err != nil {
						return err
					}
					c.SystemText, c.Turns = dc.SystemText, dc.Turns
				}
				out = append(out, c)
			}
			return rows.Err()
		}()
		s.release(f)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SearchHit is one dissected call that matches a search.
type SearchHit struct {
	Ref
	TS             int64  `json:"ts"`
	ConversationID string `json:"conversation_id"`
}

// ErrSearchOff is returned by Search while conversation search is off.
var ErrSearchOff = errors.New("store: conversation search is off")

// Search finds dissected calls whose text matches an FTS5 query, newest
// first.
func (s *Store) Search(match string, q Query) ([]SearchHit, error) {
	if !s.Settings().ConversationSearch {
		return nil, ErrSearchOff
	}
	var out []SearchHit
	tq := Query{From: q.From, To: q.To, Limit: q.limit()}
	err := s.eachDay(tq, KindHTTP, func(day string, f *dayFile, need int) (int, error) {
		w, args := tq.where(day, "x")
		rows, err := f.db.Query(`SELECT x.id, x.ts, IFNULL(x.conversation_id,'') FROM conv_fts
			JOIN events_http_dissected x ON x.id = conv_fts.rowid`+and("conv_fts MATCH ?", w)+` ORDER BY x.ts DESC LIMIT ?`,
			append(append([]any{match}, args...), need)...)
		if err != nil {
			return 0, err
		}
		defer func() { _ = rows.Close() }()
		n := 0
		for rows.Next() {
			h := SearchHit{Ref: Ref{Day: day}}
			if err := rows.Scan(&h.ID, &h.TS, &h.ConversationID); err != nil {
				return n, err
			}
			out = append(out, h)
			n++
		}
		return n, rows.Err()
	})
	return out, err
}

// hostOrIP matches a host column (a strs id) like strMatch, or the
// destination IP column (text) when v can be part of an IP address: only
// digits, hex letters, dots and colons. "160.79", "160.79.104.10" and
// "2607:6bc0" match IPs; "anthropic" matches host names only, so a name
// search costs what it did.
func (q Query) hostOrIP(hostCol, ipCol, v string) (string, []any) {
	c, a := q.strMatch(hostCol, v)
	if !ipText(v) {
		return c, []any{a}
	}
	if !q.Contains {
		return "(" + c + " OR " + ipCol + " = ?)", []any{a, v}
	}
	// ipText leaves no LIKE wildcard to escape; LIKE ignores ASCII case.
	return "(" + c + " OR " + ipCol + " LIKE ?)", []any{a, "%" + v + "%"}
}

// ipText: v is not empty and holds only characters of an IP address.
func ipText(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}

// strMatch is the condition on a strs-id column for the filter value v:
// the exact string, or with Contains any string that holds v (ASCII case
// ignored, as LIKE; % and _ in v are literal).
func (q Query) strMatch(col, v string) (string, any) {
	if !q.Contains {
		return col + " = (SELECT id FROM strs WHERE s = ?)", v
	}
	esc := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(v)
	return col + ` IN (SELECT id FROM strs WHERE s LIKE ? ESCAPE '\')`, "%" + esc + "%"
}
