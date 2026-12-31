package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// Body capture settings and the all-files reads switch:
// capture.get, capture.put and capture.app.post edit the user's
// local layer file without JSON editing,
// then the host re-pushes it (OnLayerChanged) so new connections use it.

// CaptureApp is capture.app.post: turn body capture on for the program of
// a process (the identity stored for Session; PID must be its pid).
type CaptureApp struct {
	PID     int    `json:"pid"`
	Session string `json:"session"`
}

// maxCaptureBody bounds a capture.put or capture.app.post body.
const maxCaptureBody = 1 << 20

// readLayer returns the layer file (nil when it does not exist).
func (s *Server) readLayer() ([]byte, error) {
	b, err := os.ReadFile(s.cfg.LayerFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// editLayer applies edit to the layer file under layerMu, writes the
// result and tells the host; it answers with the new body capture state
// (App: the app edit names, if any). The lock is released on every path,
// a panic included (a malformed file locked it for good).
// A first pass only checks: an edit that fails or changes nothing asks for
// no confirmation; the confirmation runs without the lock,
// then the edit runs again on the file as it is then. mayGrace: a change of
// the Settings page, which can use the grace and starts it (grace.go).
func (s *Server) editLayer(w http.ResponseWriter, r *http.Request, mayGrace bool, edit func(data []byte) (out []byte, app string, err error)) {
	var checked []byte // the file the first pass saw
	graced := false
	pass := func(write bool) (out []byte, app string, changed bool, status int, code string, err error) {
		s.layerMu.Lock()
		defer s.layerMu.Unlock()
		defer func() {
			if r := recover(); r != nil {
				out, changed, status, code, err = nil, false, http.StatusInternalServerError, "internal", fmt.Errorf("profiles edit failed: %v", r)
			}
		}()
		data, err := s.readLayer()
		if err != nil {
			return nil, "", false, http.StatusInternalServerError, "internal", err
		}
		if !write {
			checked = data
		} else if graced && !bytes.Equal(data, checked) {
			// No prompt, because of what the edit does to that file.
			return nil, "", false, http.StatusConflict, "changed_meanwhile", errors.New("the profiles changed meanwhile; try again")
		}
		if _, err := profile.BodyCaptureOf(data); err != nil {
			return nil, "", false, http.StatusConflict, "invalid_profiles", errors.New("the local profiles file is not valid; fix it in Profiles first: " + err.Error())
		}
		out, app, err = edit(data)
		switch {
		case errors.Is(err, profile.ErrNotEditable):
			return nil, "", false, http.StatusConflict, "edit_in_profiles", err
		case errors.Is(err, profile.ErrUnknownApp):
			return nil, "", false, http.StatusUnprocessableEntity, "bad_request", err
		case err != nil:
			return nil, "", false, http.StatusUnprocessableEntity, "invalid_profiles", err
		}
		if data != nil && bytes.Equal(out, data) {
			return out, app, false, 0, "", nil
		}
		if !write {
			return out, app, true, 0, "", nil
		}
		if err := writeFileAtomic(s.cfg.LayerFile, out); err != nil {
			return nil, "", false, http.StatusInternalServerError, "internal", err
		}
		return out, app, true, 0, "", nil
	}
	out, app, changed, status, code, err := pass(false)
	if err == nil && changed {
		detail := ""
		if app != "" {
			detail = "profile " + app
		}
		var may func(graceBase) bool
		if mayGrace {
			may = func(b graceBase) bool { return profile.CaptureKeeps(out, checked, b.capture) }
		}
		if !s.confirmedOr(w, r, detail, may) {
			return
		}
		if p, _ := r.Context().Value(confirmKey{}).(*pendingConfirm); p != nil {
			graced = p.graced
		}
		out, app, changed, status, code, err = pass(true)
	}
	if err != nil {
		fail(w, status, code, err)
		return
	}
	if changed {
		s.startGrace(w, r, nil, out)
	}
	if changed && s.cfg.OnLayerChanged != nil {
		s.cfg.OnLayerChanged()
	}
	c, err := profile.BodyCaptureOf(out)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	c.App = app
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) noLayer(w http.ResponseWriter) bool {
	if s.cfg.LayerFile == "" {
		fail(w, http.StatusNotFound, "not_found", errors.New("no local layer file configured"))
		return true
	}
	return false
}

// getCapture is capture.get; with ?session= it names the app (if any)
// whose profile owns that process (BodyCapture.App).
func (s *Server) getCapture(w http.ResponseWriter, r *http.Request) {
	if s.noLayer(w) {
		return
	}
	s.layerMu.Lock()
	data, err := s.readLayer()
	s.layerMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	c, err := profile.BodyCaptureOf(data)
	if err != nil {
		fail(w, http.StatusConflict, "invalid_profiles", err)
		return
	}
	if sess := r.URL.Query().Get("session"); sess != "" {
		p, err := s.cfg.Store.Identity(sess)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusInternalServerError, "internal", err)
			return
		}
		if err == nil {
			if f, err := profile.Parse(nonEmpty(data)); err == nil {
				o := f.BodyOwnerFor(identityOf(p), foldPaths)
				c.Owner = &o
				for _, a := range c.Apps {
					if a.ID == o.ID && o.Bodies == "all" {
						c.App = o.ID
					}
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, c)
}

// foldPaths: the stored paths are compared with case
// (profile.Options.FoldCase is off).
const foldPaths = false

// identityOf is the engine identity of a stored process. Hash is the
// engine's CDHash on every platform (macOS: the cdhash; elsewhere
// the image's SHA-256, as the resolver sets it). The script of an
// interpreter is not stored: profile.BodyOwnerFor reports a profile that
// may match through it.
func identityOf(p store.ProcRow) engine.Identity {
	return engine.Identity{Path: p.Path, SigningID: p.SigningID, TeamID: p.TeamID, CDHash: p.Hash}
}

// nonEmpty is data, or the layer of a missing file.
func nonEmpty(data []byte) []byte {
	if len(bytes.TrimSpace(data)) == 0 {
		return []byte(`{"version": 1}`)
	}
	return data
}

// putCapture is capture.put: only what it carries changes (all_bodies,
// all_reads, max_body_bytes, the apps to turn off), so a stale view cannot undo other
// changes.
func (s *Server) putCapture(w http.ResponseWriter, r *http.Request) {
	if s.noLayer(w) {
		return
	}
	var put profile.BodyCapturePut
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCaptureBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&put); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	if put.AllBodies == nil && put.AllReads == nil && put.MaxBodyBytes == nil && len(put.Remove) == 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New(`body needs "all_bodies", "all_reads", "max_body_bytes" or "remove"`))
		return
	}
	s.editLayer(w, r, true, func(data []byte) ([]byte, string, error) {
		out, err := profile.SetBodyCapture(data, put)
		return out, "", err
	})
}

// postCaptureApp is capture.app.post.
func (s *Server) postCaptureApp(w http.ResponseWriter, r *http.Request) {
	if s.noLayer(w) {
		return
	}
	var req CaptureApp
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCaptureBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	if req.Session == "" || req.PID <= 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("pid and session are required"))
		return
	}
	p, err := s.cfg.Store.Identity(req.Session)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "not_found", errors.New("no identity stored for this process"))
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	if p.PID != req.PID {
		fail(w, http.StatusConflict, "conflict", errors.New("the session belongs to another pid"))
		return
	}
	name := p.Path[strings.LastIndexByte(p.Path, '/')+1:]
	s.editLayer(w, r, false, func(data []byte) ([]byte, string, error) {
		return profile.EnableAppBodies(data, identityOf(p), name, foldPaths)
	})
}
