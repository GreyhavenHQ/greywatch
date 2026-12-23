package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// The Files page: accesses to files of a category and the
// compact read log. Metadata only.

// FilesPage is files.sensitive.get: the accesses per category for the range
// and search (all categories), their total, and one page of rows (newest
// first; the category parameter filters the rows only). A later page
// (after) has no categories and total 0: the first page has them.
type FilesPage struct {
	Categories []store.FileCategoryCount `json:"categories,omitempty"`
	Total      int64                     `json:"total"`
	Items      []store.FileAccess        `json:"items"`
	Next       string                    `json:"next,omitempty"`
}

// ReadLogPage is files.reads.get: the compact read log, newest first.
type ReadLogPage struct {
	Items []store.ReadLogItem `json:"items"`
	Next  string              `json:"next,omitempty"`
}

// readsKept are the categories with files under a sensitive path: the
// default list of this OS and the local layer's sensitive_paths (the app
// layer is not known here). Their reads are kept for every program. Other:
// the sensitive paths outside every category.
func (s *Server) readsKept() map[string]bool {
	paths, home := profile.DefaultSensitivePaths, "/Users/u/"
	switch runtime.GOOS {
	case "linux":
		home = "/home/u/"
	}
	paths = append([]string(nil), paths...)
	if s.cfg.LayerFile != "" {
		if b, err := os.ReadFile(s.cfg.LayerFile); err == nil {
			if f, err := profile.Parse(b); err == nil {
				paths = append(paths, f.SensitivePaths...)
			}
		}
	}
	m := map[string]bool{filecat.Other: true}
	for _, p := range paths {
		p = strings.Replace(strings.Replace(p, "$HOME/", "~/", 1), "~/", home, 1)
		if c := filecat.Classify(p); c != "" {
			m[c] = true
		}
	}
	return m
}

// filesSensitive is files.sensitive.get: from, to, q (text in the path or
// program), category, limit, after.
func (s *Server) filesSensitive(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	v := r.URL.Query()
	res, err := s.cfg.Store.SensitiveFiles(store.FilesQuery{
		From: q.From, To: q.To, Q: strings.TrimSpace(v.Get("q")), Category: v.Get("category"), Limit: q.Limit, After: q.After,
	}, s.readsKept(), false)
	if errors.Is(err, store.ErrBadCategory) {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, FilesPage{Categories: res.Categories, Total: res.Total, Items: res.Items, Next: encodeCursor(res.Next)})
}

// filesReads is files.reads.get: from, to, q (text in the path or
// program), limit, after (the opaque next of the previous page: a keyset
// cursor, store.ReadCursor).
func (s *Server) filesReads(w http.ResponseWriter, r *http.Request) {
	var q store.Query
	var err error
	if q.From, err = intParam(r, "from"); err == nil {
		if q.To, err = intParam(r, "to"); err == nil {
			var lim int64
			lim, err = intParam(r, "limit")
			q.Limit = int(min(max(lim, 0), 1000))
		}
	}
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	var after *store.ReadCursor
	if a := r.URL.Query().Get("after"); a != "" {
		b, err := base64.RawURLEncoding.DecodeString(a)
		after = &store.ReadCursor{}
		if err != nil || json.Unmarshal(b, after) != nil || !store.ValidDay(after.Day) {
			fail(w, http.StatusBadRequest, "bad_request", errors.New("after: not a value from next"))
			return
		}
	}
	q.Text = strings.TrimSpace(r.URL.Query().Get("q"))
	items, next, err := s.cfg.Store.ReadLog(q, after)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	p := ReadLogPage{Items: items}
	if next != nil {
		b, _ := json.Marshal(next)
		p.Next = base64.RawURLEncoding.EncodeToString(b)
	}
	writeJSON(w, http.StatusOK, p)
}
