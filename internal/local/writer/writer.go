// Package writer moves event frames from the host process into the local
// store: batched transactions, credential stripping,
// dissection of AI calls the extension did not dissect, and retention.
//
// The capture side calls Net/Fs/HTTP from any goroutine. They never block:
// when the queue is full the frame is dropped and counted (Stats.Dropped), so
// a slow disk cannot stall capture. One goroutine (Run) does the rest.
package writer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/convo"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/httpbody"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/redact"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// Options tune the writer. Zero values take the defaults.
type Options struct {
	FlushInterval time.Duration // default 500 ms
	BatchRows     int           // default 1000
	QueueSize     int           // default 65536 frames
	// QueueBytes bounds the memory of queued frames (bodies, headers,
	// dissected text); default 128 MiB. A frame that does not fit is
	// dropped and counted, as when the queue is full.
	QueueBytes    int64
	PruneInterval time.Duration // default 1 h; < 0 disables
	// NoDissect skips dissection of frames the extension did not dissect.
	NoDissect bool
	// OnError receives write and prune errors (default: dropped).
	OnError func(error)
	// Now is the clock (tests).
	Now func() time.Time
	// OnFlush is called after a batch is stored (the local API's live
	// stream). It must not block.
	OnFlush func(rows int)
	// Alive reports whether a session's process runs now (the host's
	// api.Config.Alive). With it the writer infers the exits the capture
	// lost (store.FindLostExits): InferDelay after Run starts (default 10
	// min: the capture's buffered exits come first), then every
	// InferInterval (default 1 h; < 0 disables).
	Alive         store.AliveFunc
	InferDelay    time.Duration
	InferInterval time.Duration
	// OnInferred is told each scan's counts and time (the host logs it).
	OnInferred func(scan store.LostExits, took time.Duration)
}

// Stats are the writer's counters.
type Stats struct {
	Written uint64 `json:"written"`
	Dropped uint64 `json:"dropped"`
	Failed  uint64 `json:"failed"`
	Batches uint64 `json:"batches"`
	// Self counts frames and identities of Greywatch's own installed
	// programs, accepted and not stored (self.go).
	Self uint64 `json:"self"`
}

type item struct {
	net   *endpointwire.NetEventFrame
	fs    *endpointwire.FsEventFrame
	http  *endpointwire.HTTPTxnFrame
	audit *audit.Event
	proc  *procinfo.Info
	size  int64 // estimate, for Options.QueueBytes
}

// maxBatchBytes flushes a batch early when its frames hold this much.
const maxBatchBytes = 32 << 20

// frameOverhead is the size counted for a frame besides its variable parts.
const frameOverhead = 512

func strsLen(v []string) int64 {
	var n int64
	for _, s := range v {
		n += int64(len(s))
	}
	return n
}

// itemSize estimates the memory a queued frame holds.
func itemSize(it item) int64 {
	n := int64(frameOverhead)
	switch {
	case it.fs != nil:
		n += int64(len(it.fs.Payload.Path) + len(it.fs.Payload.TargetPath))
	case it.http != nil:
		p := it.http.Payload
		n += int64(len(p.URI) + len(p.RequestBody) + len(p.RequestBodyTail) + len(p.ResponseBody))
		for k, v := range p.RequestHeaders {
			n += int64(len(k)) + strsLen(v)
		}
		for k, v := range p.ResponseHeaders {
			n += int64(len(k)) + strsLen(v)
		}
		if d := p.Dissected; d != nil {
			n += int64(len(d.SystemText)+len(d.Turns)) + strsLen(d.ToolNames)
		}
	case it.audit != nil:
		n += int64(len(it.audit.Detail))
	case it.proc != nil:
		p := it.proc
		n += int64(len(p.Session)+len(p.Path)+len(p.SigningID)+len(p.TeamID)+len(p.Hash)+len(p.Exe)) + strsLen(p.Args)
	}
	return n
}

// Writer is the single writer of one store.
type Writer struct {
	st  *store.Store
	opt Options
	in  chan item
	eng *engine.Engine
	// roundTrip is eng.DissectRoundTrip (a field so a test can replace it).
	roundTrip func(engine.RoundTrip) *engine.Dissected

	written, dropped, failed, batches atomic.Uint64
	self                              atomic.Uint64 // own programs, not stored (self.go)
	queued                            atomic.Int64  // bytes of queued frames
	// panics: frames whose conversion panicked (logged 3, then 1 in 1000).
	panics atomic.Uint64

	closeOnce sync.Once
	done      chan struct{}
	stopped   chan struct{}

	secrets secretMemo // secrets already flagged per conversation
}

// New makes a writer; call Run to start it.
func New(st *store.Store, opt Options) (*Writer, error) {
	if opt.FlushInterval <= 0 {
		opt.FlushInterval = 500 * time.Millisecond
	}
	if opt.BatchRows <= 0 {
		opt.BatchRows = 1000
	}
	if opt.QueueSize <= 0 {
		opt.QueueSize = 65536
	}
	if opt.QueueBytes <= 0 {
		opt.QueueBytes = 128 << 20
	}
	if opt.PruneInterval == 0 {
		opt.PruneInterval = time.Hour
	}
	if opt.InferDelay <= 0 {
		opt.InferDelay = 10 * time.Minute
	}
	if opt.InferInterval == 0 {
		opt.InferInterval = time.Hour
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.OnError == nil {
		opt.OnError = func(error) {}
	}
	w := &Writer{st: st, opt: opt, in: make(chan item, opt.QueueSize), done: make(chan struct{}), stopped: make(chan struct{})}
	if !opt.NoDissect {
		eng, err := engine.New(engine.Config{DissectLLM: true})
		if err != nil {
			return nil, err
		}
		w.eng, w.roundTrip = eng, eng.DissectRoundTrip
	}
	return w, nil
}

func (w *Writer) enqueue(it item) bool {
	select {
	case <-w.done:
		w.dropped.Add(1)
		return false
	default:
	}
	it.size = itemSize(it)
	if w.queued.Add(it.size) > w.opt.QueueBytes {
		w.queued.Add(-it.size)
		w.dropped.Add(1)
		return false
	}
	select {
	case w.in <- it:
		return true
	default:
		w.queued.Add(-it.size)
		w.dropped.Add(1)
		return false
	}
}

// Net queues a network frame. It reports false when the frame was dropped.
func (w *Writer) Net(f endpointwire.NetEventFrame) bool {
	if selfFrame(f.Local) {
		w.self.Add(1)
		return true
	}
	return w.enqueue(item{net: &f})
}

// Fs queues a filesystem frame.
func (w *Writer) Fs(f endpointwire.FsEventFrame) bool {
	if selfFrame(f.Local) {
		w.self.Add(1)
		return true
	}
	return w.enqueue(item{fs: &f})
}

// HTTP queues an HTTP frame.
func (w *Writer) HTTP(f endpointwire.HTTPTxnFrame) bool {
	if selfFrame(f.Local) {
		w.self.Add(1)
		return true
	}
	return w.enqueue(item{http: &f})
}

// Audit queues a capture audit event.
func (w *Writer) Audit(e audit.Event) bool { return w.enqueue(item{audit: &e}) }

// Proc queues a process identity. Its arguments are redacted
// (procinfo.Redact) before they are stored.
func (w *Writer) Proc(p procinfo.Info) bool {
	if p.Ended == 0 && IsSelf(p.Exe, p.Path, p.TeamID) {
		w.self.Add(1)
		return true
	}
	return w.enqueue(item{proc: &p})
}

// inferBatch is the most inferred exits the writer stores at once.
const inferBatch = 1000

// findLost sends the lost exits to Run: InferDelay after the start, then
// every InferInterval, until ctx ends.
func (w *Writer) findLost(ctx context.Context, out chan<- []store.InferredExit) {
	t := time.NewTimer(w.opt.InferDelay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-t.C:
		}
		started := time.Now()
		scan, err := w.st.FindLostExits(ctx, w.opt.Alive, w.opt.Now())
		if err != nil {
			if ctx.Err() == nil {
				w.opt.OnError(err)
			}
			t.Reset(w.opt.InferInterval)
			continue
		}
		if w.opt.OnInferred != nil {
			w.opt.OnInferred(scan, time.Since(started))
		}
		// In batches: the writer stores one between its other work.
		for i := 0; i < len(scan.Exits); i += inferBatch {
			select {
			case out <- scan.Exits[i:min(i+inferBatch, len(scan.Exits))]:
			case <-ctx.Done():
				return
			case <-w.done:
				return
			}
		}
		t.Reset(w.opt.InferInterval)
	}
}

// Stats returns the counters.
func (w *Writer) Stats() Stats {
	return Stats{Written: w.written.Load(), Dropped: w.dropped.Load(), Failed: w.failed.Load(), Batches: w.batches.Load(), Self: w.self.Load()}
}

// Run writes until ctx ends or Close is called, then flushes what is queued.
func (w *Writer) Run(ctx context.Context) {
	defer close(w.stopped)
	tick := time.NewTicker(w.opt.FlushInterval)
	defer tick.Stop()
	var prune <-chan time.Time
	if w.opt.PruneInterval > 0 {
		pt := time.NewTicker(w.opt.PruneInterval)
		defer pt.Stop()
		prune = pt.C
	}
	// Lost exits are found off this goroutine (it only reads) and stored
	// on it (day files have one writer).
	var lost chan []store.InferredExit
	if w.opt.Alive != nil && w.opt.InferInterval > 0 {
		lost = make(chan []store.InferredExit)
		ictx, icancel := context.WithCancel(ctx)
		defer icancel()
		go w.findLost(ictx, lost)
	}
	var b store.Batch
	var reads readAgg
	var auditEvs []audit.Event
	var droppedSeen uint64
	var convertFailed int64 // frames dropped by convertSafe since the last flush
	var batchBytes int64
	today := w.st.DayOf(w.opt.Now().UnixMilli())
	flushWith := func(force bool) {
		reads.decide(w.opt.Now(), force, &b)
		now := w.opt.Now().UnixMilli()
		if b.Len() > 0 {
			n := uint64(b.Len())
			if err := w.st.Write(&b); err != nil {
				w.failed.Add(n)
				w.opt.OnError(err)
				reason := audit.WriteFailed
				if errors.Is(err, store.ErrSeal) {
					reason = audit.SealFailed
				}
				auditEvs = append(auditEvs, audit.Event{TS: now, Reason: reason, Count: int64(n), Detail: err.Error()})
			} else {
				w.written.Add(n)
				// The first-seen hosts (Home's new destinations). The rows
				// are stored: a failure here is reported, not counted.
				if err := w.st.NoteHosts(&b); err != nil {
					w.opt.OnError(fmt.Errorf("writer: first-seen hosts: %w", err))
				}
				if w.opt.OnFlush != nil {
					w.opt.OnFlush(int(n))
				}
			}
			w.batches.Add(1)
			b = store.Batch{}
		}
		batchBytes = 0
		// Frames the queue dropped since the last flush (capture never blocks).
		if d := w.dropped.Load(); d > droppedSeen {
			auditEvs = append(auditEvs, audit.Event{TS: now, Reason: audit.QueueFull, Count: int64(d - droppedSeen)})
			droppedSeen = d
		}
		if convertFailed > 0 {
			auditEvs = append(auditEvs, audit.Event{
				TS: now, Reason: audit.WriteFailed, Count: convertFailed,
				Detail: "captured frames could not be converted (internal error); they were dropped",
			})
			convertFailed = 0
		}
		if len(auditEvs) > 0 {
			if err := w.st.WriteAudit(auditEvs); err != nil {
				w.opt.OnError(err)
			}
			auditEvs = auditEvs[:0]
		}
		if d := w.st.DayOf(w.opt.Now().UnixMilli()); d != today {
			w.st.CloseDay(today)
			today = d
		}
	}
	flush := func() { flushWith(false) }
	add := func(it item) {
		w.queued.Add(-it.size)
		if it.audit != nil {
			auditEvs = append(auditEvs, *it.audit)
			return
		}
		if r, ok := compactRead(it); ok {
			reads.add(w.opt.Now(), r.session, r.exe, r.profile, r.path, r.ts)
			if reads.over() { // not only on the tick
				flush()
			}
			return
		}
		if !w.convertSafe(&b, it) {
			convertFailed++ // one audit event per flush, as for queue_full
			return
		}
		batchBytes += it.size
		if b.Len() >= w.opt.BatchRows || batchBytes >= maxBatchBytes {
			flush()
		}
	}
	drain := func() {
		for {
			select {
			case it := <-w.in:
				add(it)
			default:
				flushWith(true)
				return
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			drain()
			return
		case <-w.done:
			drain()
			return
		case it := <-w.in:
			add(it)
		case <-tick.C:
			flush()
		case <-prune:
			if _, err := w.st.Prune(w.opt.Now()); err != nil {
				w.opt.OnError(err)
			}
		case exits := <-lost:
			flush() // recorded exits already queued go first
			if err := w.st.WriteInferredExits(exits); err != nil {
				w.opt.OnError(err)
			} else if w.opt.OnFlush != nil {
				w.opt.OnFlush(len(exits)) // the live stream: sessions may have ended
			}
		}
	}
}

// Close stops Run after it has written everything queued so far. Frames
// queued after Close are dropped.
func (w *Writer) Close() {
	w.closeOnce.Do(func() { close(w.done) })
	<-w.stopped
}

// --- frame -> row --------------------------------------------------------------

func ruleJSON(v any, isNil bool) string {
	if isNil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// withLocal applies the local layer's outcome from the tag: the
// stored result and rule are the tag's when it has an outcome, else result
// and no rule.
func withLocal(t *endpointwire.LocalTag, result string) (string, string) {
	if t == nil || t.Result == "" {
		return result, ""
	}
	return t.Result, ruleJSON(map[string]string{"origin": "local", "ref": t.Rule}, t.Rule == "")
}

// convertSafe adds it to b. Converting parses captured bodies (decoding,
// dissection) that a monitored process or a server chooses: a panic there
// drops that one frame, counted as failed, not the writer and with it the
// service. false: dropped.
func (w *Writer) convertSafe(b *store.Batch, it item) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			w.failed.Add(1)
			if n := w.panics.Add(1); n <= 3 || n%1000 == 0 {
				w.opt.OnError(fmt.Errorf("writer: panic %d converting a frame (dropped): %v\n%s", n, p, debug.Stack()))
			}
			ok = false
		}
	}()
	w.convert(b, it)
	return true
}

func (w *Writer) convert(b *store.Batch, it item) {
	switch {
	case it.net != nil:
		f, p := it.net, it.net.Payload
		result, rule := withLocal(f.Local, p.Result)
		b.Net = append(b.Net, store.NetRow{
			TS: f.TS, Seq: f.Seq, Session: f.SessionID, ConnID: f.ConnID,
			DestIP: p.DestIP, DestPort: p.DestPort, Domain: p.Domain, Protocol: p.Protocol,
			BytesIn: p.BytesIn, BytesOut: p.BytesOut, DurationMs: p.DurationMs,
			Result: result, Phase: p.Phase, Rule: rule,
			Origin: origin(f.Local), TLS: w.tlsRow(f.Local, p.Domain),
		})
	case it.fs != nil:
		f, p := it.fs, it.fs.Payload
		result, rule := withLocal(f.Local, p.Result)
		b.Fs = append(b.Fs, store.FsRow{
			TS: f.TS, Seq: f.Seq, Session: f.SessionID, Op: p.Op,
			Path: p.Path, TargetPath: p.TargetPath, Access: p.Access, IsDir: p.IsDir,
			Result: result, Rule: rule,
			Origin: origin(f.Local), Sensitive: f.Local != nil && f.Local.Sensitive,
		})
	case it.http != nil:
		b.HTTP = append(b.HTTP, w.httpRow(it.http))
	case it.proc != nil:
		p := *it.proc
		p.Args = procinfo.Redact(p.Args)
		b.Procs = append(b.Procs, p)
	}
}

func (w *Writer) httpRow(f *endpointwire.HTTPTxnFrame) store.HTTPRow {
	p := f.Payload
	r := store.HTTPRow{
		TS: f.TS, Seq: f.Seq, Session: f.SessionID, RequestID: p.RequestID,
		Method: p.Method, Host: p.Host, URI: redact.StoredURI(p.URI), Proto: p.Proto,
		Status: p.StatusCode, DurationMs: p.DurationMs, DestIP: p.DestIP, DestPort: p.DestPort,
		ReqBodyLen: len(p.RequestBody), RespBodyLen: len(p.ResponseBody),
		ReqTruncated: p.RequestBodyTruncated, RespTruncated: p.ResponseBodyTruncated,
		Origin: origin(f.Local),
		Plain:  p.Plain,
	}
	// Decided before redaction: the redacted headers and URI keep no secret.
	r.PlainSecret = p.Plain && (p.PlainSecret || redact.PlainSecret(p.RequestHeaders, p.URI))
	// The key exchange of the connection that
	// carried it, from the capture.
	if f.Local != nil && f.Local.TLS != nil && !p.Plain {
		if b, err := json.Marshal(f.Local.TLS); err == nil {
			r.TLSInfo = string(b)
		}
	}
	_, r.Rule = withLocal(f.Local, "")
	c := &store.HTTPContent{
		RequestHeaders:  redact.Headers(p.RequestHeaders),
		ResponseHeaders: redact.Headers(p.ResponseHeaders),
		RequestBody:     p.RequestBody,
		RequestBodyTail: p.RequestBodyTail,
		ResponseBody:    p.ResponseBody,
	}
	r.Content = c

	switch {
	case p.Dissected != nil:
		var cache *endpointwire.TokenCache
		if f.Local != nil {
			cache = f.Local.Cache
		}
		r.Dissected = fromWire(p.Dissected, cache)
	case w.eng != nil:
		r.Dissected = w.dissect(f)
	}
	if r.Dissected != nil {
		// The request as sent: a compressed body is decoded first (the
		// tail of a cut body cannot be: a stream does not start mid-way).
		body, _ := httpbody.Decode(p.RequestBody, p.RequestHeaders)
		w.secrets.check(r.Dissected, body, p.RequestBodyTail)
	}
	return r
}

type compactable struct {
	session, exe, profile, path string
	ts                          int64
}

// compactRead reports whether a frame goes to the compact read log: a
// read-only open, local-only (a forwarded frame keeps its own row), not
// a sensitive path (those stay one row per read), and only observed or
// allowed (the log has no result: a denied or would-deny read keeps its row).
func compactRead(it item) (compactable, bool) {
	f := it.fs
	if f == nil || f.Local == nil || f.Local.Sensitive {
		return compactable{}, false
	}
	if r, _ := withLocal(f.Local, f.Payload.Result); r != "" && r != "observe" && r != "allow" {
		return compactable{}, false
	}
	if engine.FsOpClass(f.Payload.Op, f.Payload.Access) != "read" || f.Payload.Path == "" || !strings.HasPrefix(f.Payload.Path, "/") {
		return compactable{}, false
	}
	return compactable{f.SessionID, f.Local.Exe, f.Local.Profile, f.Payload.Path, f.TS}, true
}

// origin maps the extension's tag; a frame without one has no origin.
func origin(t *endpointwire.LocalTag) store.Origin {
	if t == nil {
		return store.Origin{}
	}
	return store.Origin{Profile: t.Profile, Exe: t.Exe}
}

// conversationOf is the conversation that a call is stored with. A side
// call of the program (Codex's request for a thread title) has its own id
// and no turns: with that id it would show as an empty conversation of one
// call. It is stored as a call of no conversation; the session still
// counts it and its tokens.
func conversationOf(id string, ephemeral bool) string {
	if ephemeral {
		return ""
	}
	return id
}

// fromWire maps an extension's dissected call; the prompt-cache split rides
// on the frame's local tag (Dissected has no field for it).
func fromWire(d *endpointwire.Dissected, cache *endpointwire.TokenCache) *store.DissectedRow {
	row := &store.DissectedRow{
		Provider: d.Provider, ConversationID: conversationOf(d.ConversationID, d.Ephemeral), Model: d.Model, ClientHint: d.ClientHint,
		MessageCount: d.MessageCount, InputTokens: d.InputTokens, OutputTokens: d.OutputTokens,
		HasError: d.HasError, ToolNames: d.ToolNames,
		SystemText: d.SystemText, Turns: d.Turns,
	}
	if cache != nil {
		row.CacheReadTokens, row.CacheWriteTokens = cache.Read, cache.Write
	}
	if len(d.Turns) > 0 {
		var turns []convo.Turn
		if json.Unmarshal(d.Turns, &turns) == nil {
			row.SearchText = convo.ContentText(turns)
		}
	}
	return row
}

// dissect parses a clear frame the extension did not dissect (older builds,
// the QUIC path before it dissected). Nil when no dissector claims it.
func (w *Writer) dissect(f *endpointwire.HTTPTxnFrame) *store.DissectedRow {
	p := f.Payload
	rt := engine.RoundTrip{
		URL: scheme(p.Plain) + p.Host + p.URI, Method: p.Method, Host: p.Host,
		RequestHeaders: header(p.RequestHeaders), ResponseHeaders: header(p.ResponseHeaders),
		RequestBody: p.RequestBody, RequestBodyTail: p.RequestBodyTail, ResponseBody: p.ResponseBody,
		Timestamp: time.UnixMilli(f.TS), DurationMs: p.DurationMs,
	}
	d := w.roundTrip(rt)
	if d == nil {
		return nil
	}
	turns, err := json.Marshal(d.Turns)
	if err != nil {
		turns = nil
	}
	return &store.DissectedRow{
		Provider: d.Provider, ConversationID: conversationOf(d.ConversationID, d.Ephemeral), Model: d.Model, ClientHint: d.ClientHint,
		MessageCount: d.MessageCount, InputTokens: d.InputTokens, OutputTokens: d.OutputTokens,
		CacheReadTokens: d.CacheReadTokens, CacheWriteTokens: d.CacheWriteTokens,
		HasError: d.HasError, ToolNames: d.ToolNames,
		SystemText: d.SystemText, Turns: turns, SearchText: d.ContentText(),
	}
}

func header(h map[string][]string) http.Header {
	if h == nil {
		return http.Header{}
	}
	return http.Header(h)
}

// scheme is a round trip's URL scheme: http for a plain HTTP frame, else https (intercepted TLS).
func scheme(plain bool) string {
	if plain {
		return "http://"
	}
	return "https://"
}

// tlsRow is a net frame's key exchange for the store; nil
// when the frame carries none.
func (w *Writer) tlsRow(l *endpointwire.LocalTag, domain string) *store.TLSRow {
	if l == nil || l.TLS == nil {
		return nil
	}
	in := l.TLS
	b, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	// A fact (the AI host list is in the code); the accepted hosts are
	// applied when the flags are read.
	ai := profile.IsAIHost(domain)
	return &store.TLSRow{
		Posture: in.Posture, Version: in.Version, Group: in.Group,
		Summary: tlskex.Summary(in), Info: string(b), AIHost: ai,
	}
}
