package api

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// Key exchange of TLS and QUIC connections. Metadata, like
// Destinations: no unlock, open to AI requests.

// TLSHostPage is GET /v1/tls.
type TLSHostPage struct {
	Items []store.TLSHost `json:"items"`
}

// tlsPostures are the ?posture= values.
var tlsPostures = map[string]bool{"": true, "pq": true, "classical": true, "legacy": true, "resumed": true, "unknown": true, "mixed": true}

// tlsHosts: GET /v1/tls?from=&to=&host=&posture=&limit= — the hosts with
// their key exchange per app, newest first.
func (s *Server) tlsHosts(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	v := r.URL.Query()
	tq := store.TLSQuery{From: q.From, To: q.To, Host: v.Get("host"), Posture: v.Get("posture"), Limit: q.Limit}
	if !tlsPostures[tq.Posture] {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("posture: pq, classical, legacy, resumed, unknown or mixed"))
		return
	}
	if tq.Limit == 0 {
		tq.Limit = 500
	}
	items, err := s.cfg.Store.TLSHosts(tq)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, TLSHostPage{Items: items})
}

// tlsConn: GET /v1/tls/conn?ts=&session=&conn= — one connection's key
// exchange (ts: its time, from a flag or a host row).
func (s *Server) tlsConn(w http.ResponseWriter, r *http.Request) {
	ts, err := intParam(r, "ts")
	v := r.URL.Query()
	session, conn := v.Get("session"), v.Get("conn")
	if err != nil || ts <= 0 || session == "" || conn == "" {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("ts, session and conn are required"))
		return
	}
	c, err := s.cfg.Store.TLSConnAt(ts, session, conn)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	if c == nil {
		fail(w, http.StatusNotFound, "not_found", errors.New("no key exchange stored for this connection"))
		return
	}
	var in endpointwire.TLSInfo
	if json.Unmarshal(c.Info, &in) == nil {
		c.Explain = explain(&in)
	}
	writeJSON(w, http.StatusOK, c)
}

// explain names a key exchange's codes and gives its cause (tlskex).
func explain(in *endpointwire.TLSInfo) *store.TLSExplain {
	names := func(gs []uint16) []store.TLSGroupName {
		out := make([]store.TLSGroupName, 0, len(gs))
		for _, g := range gs {
			out = append(out, store.TLSGroupName{Code: g, Name: tlskex.GroupName(g), PQ: tlskex.IsPQ(g)})
		}
		return out
	}
	e := &store.TLSExplain{
		Version: tlskex.VersionName(in.Version), ClientMax: tlskex.VersionName(in.ClientMax),
		Offered: names(in.Offered), KeyShares: names(in.KeyShares), OffersPQ: tlskex.OffersPQ(in.Offered),
		Draft: tlskex.IsDraft(in.Group), Cause: tlskex.Cause(in),
	}
	if in.Group != 0 {
		e.Group = tlskex.GroupName(in.Group)
	}
	if in.Cipher != 0 {
		e.Cipher = tls.CipherSuiteName(in.Cipher)
	}
	return e
}

// httpTLS: GET /v1/http/{day}/{id}/tls — the key exchange of the connection
// that carried one HTTP request (from the capture; no "at risk" part).
func (s *Server) httpTLS(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	day := r.PathValue("day")
	if err != nil || !store.ValidDay(day) {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("bad day or id"))
		return
	}
	c, err := s.cfg.Store.HTTPTLS(store.Ref{Day: day, ID: id})
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", err)
		return
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	case c == nil:
		fail(w, http.StatusNotFound, "not_found", errors.New("no key exchange recorded for this request"))
		return
	}
	var in endpointwire.TLSInfo
	if json.Unmarshal(c.Info, &in) == nil {
		c.Explain = explain(&in)
	}
	writeJSON(w, http.StatusOK, c)
}
