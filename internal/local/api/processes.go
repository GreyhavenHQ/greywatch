package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

// Processes, destinations and the sidebar summary.

// ProcessPage is one page of processes. Next is opaque (pass it as after);
// Total counts every row of the query, for the header.
type ProcessPage struct {
	Items []store.ProcessRow `json:"items"`
	Next  string             `json:"next,omitempty"`
	Total int                `json:"total"`
}

// DestinationPage is one page of destinations.
type DestinationPage struct {
	Items []store.DestinationRow `json:"items"`
	Next  string                 `json:"next,omitempty"`
	Total int                    `json:"total"`
}

// Recording is the capture and store state for the sidebar's status block.
type Recording struct {
	// Recording: capture runs (Config.Capture; without it, whether the
	// writer runs). Reason says why not.
	Recording bool   `json:"recording"`
	Reason    string `json:"reason,omitempty"`
	// Starting: capture does not run yet and did not fail (the service just
	// started). Neither on nor off for the tray's notifications.
	Starting bool `json:"starting,omitempty"`
	// Locked: sealed content needs an unlock first.
	Locked bool   `json:"locked"`
	Mode   string `json:"mode"`
	// LastEventTS is the newest stored event (unix ms, 0 = none).
	LastEventTS int64         `json:"last_event_ts"`
	Writer      *writer.Stats `json:"writer,omitempty"`
}

// Summary is summary.get: the sidebar counts for a range and the status.
// Files (the Files page's total) is absent while its caches
// warm in the background or when it fails (logged): it never fails the
// summary.
type Summary struct {
	store.SummaryCounts
	Files     *int64    `json:"files,omitempty"`
	Recording Recording `json:"recording"`
}

// listQuery reads from, to, q, sort, order, limit (1–1000, default 100) and
// after (the next of the previous page).
func listQuery(r *http.Request) (store.ListQuery, error) {
	q := store.ListQuery{Ctx: r.Context()}
	var err error
	if q.From, err = intParam(r, "from"); err != nil {
		return q, fmt.Errorf("from: %w", err)
	}
	if q.To, err = intParam(r, "to"); err != nil {
		return q, fmt.Errorf("to: %w", err)
	}
	lim, err := intParam(r, "limit")
	if err != nil {
		return q, fmt.Errorf("limit: %w", err)
	}
	q.Limit = int(min(max(lim, 0), 1000))
	v := r.URL.Query()
	q.Q, q.Sort, q.Order = v.Get("q"), v.Get("sort"), v.Get("order")
	if a := v.Get("after"); a != "" {
		n, err := strconv.Atoi(a)
		if err != nil || n < 0 {
			return q, errors.New("after: not a value from next")
		}
		q.Offset = n
	}
	return q, nil
}

// nextOffset is the next of a page: "" at the end.
func nextOffset(q store.ListQuery, n, total int) string {
	if end := q.Offset + n; n > 0 && end < total {
		return strconv.Itoa(end)
	}
	return ""
}

func listErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrBadSort) {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	fail(w, http.StatusInternalServerError, "internal", err)
}

func (s *Server) processes(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, total, err := s.cfg.Store.Processes(q)
	if err != nil {
		listErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ProcessPage{Items: items, Next: nextOffset(q, len(items), total), Total: total})
}

func (s *Server) process(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	// path: only that file's events in the file lists (the app's process
	// panel, opened from a row of the Files page).
	d, err := s.cfg.Store.Process(r.PathValue("session"), q.From, q.To, r.URL.Query().Get("path"))
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "not_found", err)
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) destinations(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	q.Posture = r.URL.Query().Get("posture")
	if !tlsPostures[q.Posture] {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("posture: pq, classical, legacy, resumed, unknown or mixed"))
		return
	}
	items, total, err := s.cfg.Store.Destinations(q)
	if err != nil {
		listErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DestinationPage{Items: items, Next: nextOffset(q, len(items), total), Total: total})
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	counts, err := s.cfg.Store.Summary(r.Context(), q.From, q.To, s.cfg.Alive, s.cfg.Now().UnixMilli())
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	sum := Summary{SummaryCounts: counts, Recording: s.recording()}
	switch n, ok, err := s.cfg.Store.FileAccessTotalWarm(q.From, q.To); {
	case err != nil:
		log.Printf("api: summary: files count: %v", err)
	case ok:
		sum.Files = &n
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) recording() Recording {
	rec := Recording{Mode: "local"}
	if s.cfg.Mode != nil {
		rec.Mode = s.cfg.Mode()
	}
	if s.cfg.Locked != nil {
		rec.Locked = s.cfg.Locked()
	}
	if s.cfg.Writer != nil {
		ws := s.cfg.Writer.Stats()
		rec.Writer = &ws
	}
	switch {
	case s.cfg.Capture != nil:
		rec.Recording, rec.Reason, rec.Starting = s.cfg.Capture()
	case s.cfg.Writer != nil:
		rec.Recording = true
	default:
		rec.Reason = "the store writer is not running"
	}
	rec.LastEventTS, _ = s.cfg.Store.LastEventTS()
	return rec
}
