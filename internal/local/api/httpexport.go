package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/local/httpbody"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// http.export writes the HTTP requests that a query selects (time, host,
// program, session), with their headers and bodies, as one HAR 1.2 file. HAR
// is JSON that browsers and HTTP tools open.
//
// The file is written row by row, so its size does not need memory. An AI
// request cannot reach the route (aiAllowed does not list it).

// exportPage is how many rows one read of the export takes. A var for tests.
var exportPage = 200

type harName struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPost struct {
	MimeType string    `json:"mimeType"`
	Params   []harName `json:"params"`
	Text     string    `json:"text"`
	// Encoding: "base64" when Text is not the body's own text. HAR has the
	// field for a response only.
	Encoding string `json:"_encoding,omitempty"`
	// Truncated: the body was longer than the capture limit, or than the
	// decoder's; Tail is its end, when that was kept (the middle was not).
	Truncated    bool   `json:"_truncated,omitempty"`
	Tail         string `json:"_tail,omitempty"`
	TailEncoding string `json:"_tailEncoding,omitempty"`
}

type harRequest struct {
	Method      string    `json:"method"`
	URL         string    `json:"url"`
	HTTPVersion string    `json:"httpVersion"`
	Cookies     []harName `json:"cookies"`
	Headers     []harName `json:"headers"`
	QueryString []harName `json:"queryString"`
	PostData    *harPost  `json:"postData,omitempty"`
	HeadersSize int       `json:"headersSize"`
	BodySize    int       `json:"bodySize"`
}

type harContent struct {
	Size      int    `json:"size"`
	MimeType  string `json:"mimeType"`
	Text      string `json:"text,omitempty"`
	Encoding  string `json:"encoding,omitempty"`
	Truncated bool   `json:"_truncated,omitempty"`
}

type harResponse struct {
	Status      int        `json:"status"`
	StatusText  string     `json:"statusText"`
	HTTPVersion string     `json:"httpVersion"`
	Cookies     []harName  `json:"cookies"`
	Headers     []harName  `json:"headers"`
	Content     harContent `json:"content"`
	RedirectURL string     `json:"redirectURL"`
	HeadersSize int        `json:"headersSize"`
	BodySize    int        `json:"bodySize"`
}

type harTimings struct {
	Send    int64 `json:"send"`
	Wait    int64 `json:"wait"`
	Receive int64 `json:"receive"`
}

type harEntry struct {
	Started         string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
	ServerIPAddress string      `json:"serverIPAddress,omitempty"`
	Program         string      `json:"_program,omitempty"`
	Session         string      `json:"_session,omitempty"`
}

const (
	harHead = `{"log":{"version":"1.2","creator":{"name":"Greywatch","version":"1"},` +
		`"comment":"Newest first. The values of credential headers are not recorded. A body with _truncated was longer than the capture limit, or than 8 MiB after decoding.","entries":[`
	harFoot = "\n]}}\n"
)

// harText is b as HAR text: itself, or base64 when it is not UTF-8. A cut
// body can end, and a tail start, inside a character: those bytes go.
func harText(b []byte, cutEnd, cutStart bool) (text, encoding string) {
	t := b
	if cutStart {
		for i := 0; i < utf8.UTFMax-1 && len(t) > 0 && !utf8.RuneStart(t[0]); i++ {
			t = t[1:]
		}
	}
	if cutEnd {
		for i := 1; i < utf8.UTFMax && i <= len(t); i++ {
			if c := t[len(t)-i]; utf8.RuneStart(c) {
				if !utf8.FullRune(t[len(t)-i:]) {
					t = t[:len(t)-i]
				}
				break
			}
		}
	}
	if utf8.Valid(t) {
		return string(t), ""
	}
	return base64.StdEncoding.EncodeToString(b), "base64"
}

func harHeaders(h map[string][]string) []harName {
	out := []harName{}
	for _, k := range slices.Sorted(maps.Keys(h)) {
		for _, v := range h[k] {
			out = append(out, harName{k, v})
		}
	}
	return out
}

func harEntryOf(ev store.HTTPEvent, c *store.HTTPContent) harEntry {
	scheme := "https://"
	if ev.Plain {
		scheme = "http://"
	}
	// An event's time is the end of its round trip.
	e := harEntry{
		Started: time.UnixMilli(ev.TS - ev.DurationMs).Format("2006-01-02T15:04:05.000Z07:00"), Time: ev.DurationMs,
		Timings:         harTimings{Wait: ev.DurationMs},
		ServerIPAddress: ev.DestIP, Program: ev.Exe, Session: ev.Session,
		Request: harRequest{
			Method: ev.Method, URL: scheme + ev.Host + ev.URI, HTTPVersion: ev.Proto,
			Cookies: []harName{}, Headers: harHeaders(c.RequestHeaders), QueryString: []harName{},
			HeadersSize: -1, BodySize: ev.ReqBodyLen,
		},
		Response: harResponse{
			Status: ev.Status, StatusText: http.StatusText(ev.Status), HTTPVersion: ev.Proto,
			Cookies: []harName{}, Headers: harHeaders(c.ResponseHeaders), HeadersSize: -1, BodySize: ev.RespBodyLen,
			RedirectURL: http.Header(c.ResponseHeaders).Get("Location"),
		},
	}
	if _, raw, ok := strings.Cut(ev.URI, "?"); ok {
		q, _ := url.ParseQuery(raw) // what can be read
		for _, k := range slices.Sorted(maps.Keys(q)) {
			for _, v := range q[k] {
				e.Request.QueryString = append(e.Request.QueryString, harName{k, v})
			}
		}
	}
	// A decoded body can also end early: the decoder has a limit of its own.
	reqCut := ev.ReqTruncated || httpbody.Partial(c.RequestEncoding)
	respCut := ev.RespTruncated || httpbody.Partial(c.ResponseEncoding)
	if len(c.RequestBody) > 0 {
		p := &harPost{MimeType: http.Header(c.RequestHeaders).Get("Content-Type"), Params: []harName{}, Truncated: reqCut}
		p.Text, p.Encoding = harText(c.RequestBody, reqCut, false)
		if len(c.RequestBodyTail) > 0 {
			p.Tail, p.TailEncoding = harText(c.RequestBodyTail, false, true)
		}
		e.Request.PostData = p
	}
	e.Response.Content = harContent{
		Size: len(c.ResponseBody), MimeType: http.Header(c.ResponseHeaders).Get("Content-Type"), Truncated: respCut,
	}
	e.Response.Content.Text, e.Response.Content.Encoding = harText(c.ResponseBody, respCut, false)
	// The size on the wire is not known for a cut body.
	if ev.ReqTruncated {
		e.Request.BodySize = -1
	}
	if ev.RespTruncated {
		e.Response.BodySize = -1
	}
	return e
}

// httpExport is http.export. A failure after the first byte breaks the
// connection off, so the client never takes a part for the whole.
func (s *Server) httpExport(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	q.Limit, q.After = exportPage, nil
	if q.To == 0 {
		// Rows stored meanwhile are not part of it.
		q.To = time.Now().UnixMilli() + 1
	}
	if !s.unlock(w, r) {
		return
	}
	items, next, err := s.cfg.Store.HTTP(q)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	if len(items) == 0 {
		fail(w, http.StatusNotFound, "nothing_to_export", errors.New("no recorded HTTP request matches"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=greywatch-traffic.har")
	if _, err := io.WriteString(w, harHead); err != nil {
		return
	}
	// A long response is stored several times while it streams, under one
	// request id, and each copy holds the ones before it: the newest is
	// enough.
	type reqKey struct{ session, id string }
	seen := map[reqKey]bool{}
	sep := "\n"
	for {
		for _, ev := range items {
			if r.Context().Err() != nil {
				return
			}
			if ev.RequestID != "" {
				k := reqKey{ev.Session, ev.RequestID}
				if seen[k] {
					continue
				}
				seen[k] = true
			}
			c := &store.HTTPContent{}
			if ev.HasContent {
				got, err := s.cfg.Store.HTTPContent(ev.Ref)
				switch {
				case err == nil:
					decodeContent(got)
					c = got
				case !errors.Is(err, store.ErrNotFound): // locked meanwhile, or unreadable
					panic(http.ErrAbortHandler)
				}
			}
			b, err := json.Marshal(harEntryOf(ev, c))
			if err != nil {
				panic(http.ErrAbortHandler)
			}
			if _, err := io.WriteString(w, sep); err != nil {
				return
			}
			if _, err := w.Write(b); err != nil {
				return
			}
			sep = ",\n"
		}
		if next == nil {
			break
		}
		q.After = next
		if items, next, err = s.cfg.Store.HTTP(q); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	_, _ = io.WriteString(w, harFoot)
}
