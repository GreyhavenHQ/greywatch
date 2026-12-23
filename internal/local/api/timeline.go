package api

import (
	"errors"
	"net/http"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// The session timeline and Home.

// timeline is sessions.timeline: one page of an agent session's steps.
// content=1 unseals the calls' prompts, replies and tool calls (needs the
// unlock); without it no sealed field is read.
func (s *Server) timeline(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	content, sealed := contentParam(r), false
	if content {
		if !isAI(r) && s.cfg.Locked != nil && s.cfg.Locked() {
			// The app's reads never prompt: a live refresh or a scroll
			// after the unlock lapsed would ask for Touch ID / Hello /
			// polkit unasked. The steps come without content; the
			// user unlocks with POST /v1/open.
			content, sealed = false, true
		} else if !s.unlock(w, r) {
			return
		}
	}
	page, err := s.cfg.Store.Timeline(r.PathValue("session"), store.TimelineQuery{
		From: q.From, To: q.To, Offset: q.Offset, Limit: q.Limit, Content: content,
	})
	if errors.Is(err, store.ErrBadCursor) {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	if err != nil {
		sealedErr(w, err)
		return
	}
	page.Sealed = sealed
	writeJSON(w, http.StatusOK, page)
}

// timelineOverview is sessions.timeline.overview: the session's activity
// per time bucket and lane, and the start of each step (the
// timeline's activity bar). Metadata only.
func (s *Server) timelineOverview(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	buckets, err := intParam(r, "buckets")
	if err != nil || buckets < 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("buckets must be a positive number"))
		return
	}
	o, err := s.cfg.Store.TimelineOverview(r.PathValue("session"), q.From, q.To, int(buckets), s.cfg.Alive, s.cfg.Now().UnixMilli())
	if err != nil {
		sealedErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

// contentParam reads content=1 (or true).
func contentParam(r *http.Request) bool {
	v := r.URL.Query().Get("content")
	return v == "1" || v == "true"
}

// home is home.get: the start page's cards for a range.
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	q, err := listQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	h, err := s.cfg.Store.Home(r.Context(), q.From, q.To, s.cfg.Alive, s.cfg.Now().UnixMilli())
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	rec := s.recording()
	h.Health.Recording, h.Health.Reason, h.Health.Locked = rec.Recording, rec.Reason, rec.Locked
	h.Health.Starting = rec.Starting
	if rec.Writer != nil {
		h.Health.Dropped, h.Health.Failed = rec.Writer.Dropped, rec.Writer.Failed
	}
	writeJSON(w, http.StatusOK, h)
}
