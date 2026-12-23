package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// File rules: the Rules page reads and edits the file rule
// chains of the local layer file (one card per user profile, one for all
// programs) and previews a card over the stored events. Writes re-push the
// layer (OnLayerChanged). Metadata only: AI requests may read and preview,
// not write.

// RulesProgramAdd is rules.programs.post: the program of a process (PID and
// Session, as capture.app.post), or an identity from a stored row without
// a live process (SigningID, TeamID, Path; Name names a new profile).
type RulesProgramAdd struct {
	PID       int    `json:"pid,omitempty"`
	Session   string `json:"session,omitempty"`
	SigningID string `json:"signing_id,omitempty"`
	TeamID    string `json:"team_id,omitempty"`
	Path      string `json:"path,omitempty"`
	Name      string `json:"name,omitempty"`
	// Card (rules.programs.post only) saves the new card's rules in the
	// same change (one confirmation; a refused card adds
	// nothing). A program that has a card already keeps it as it is: the
	// app moves the rules into that card's draft.
	Card *profile.RuleCardPut `json:"card,omitempty"`
}

// RulesError is the body of a refused rules save: the checks (at least one
// error), with code "unsafe_rules".
type RulesError struct {
	Error  string              `json:"error"`
	Code   string              `json:"code"`
	Checks []profile.RuleCheck `json:"checks"`
}

// maxRulesBody bounds a rules request body.
const maxRulesBody = 1 << 20

// rulesOptions are the page options of this host.
func (s *Server) rulesOptions() profile.RulesOptions {
	o := profile.RulesOptions{Home: s.homeDir(), Fold: foldPaths, Capabilities: s.rulesCaps(), IsDir: s.isDir}
	// macOS: the layer file is in the app group container, which the
	// user's programs can write; the built-in rule protects its folder
	// while a chain blocks. Linux: the file is root's.
	if runtime.GOOS == "darwin" && s.cfg.LayerFile != "" {
		o.LayerDir, o.HostApp = filepath.Dir(s.cfg.LayerFile), s.cfg.HostApp
	}
	return o
}

// rulesCaps: what this OS's capture can block (Config.FsBlock; default:
// programs yes, all programs no).
func (s *Server) rulesCaps() profile.RulesCapabilities {
	c := profile.RulesCapabilities{BlockPrograms: true, OS: runtime.GOOS}
	if s.cfg.FsBlock != nil {
		c.BlockPrograms, c.BlockAll = s.cfg.FsBlock()
	}
	return c
}

// homeDir is the user's home: Config.Home, else (Unix) the home of UID.
func (s *Server) homeDir() string {
	if s.cfg.Home != "" {
		return s.cfg.Home
	}
	if u, err := user.LookupId(strconv.FormatUint(uint64(s.cfg.UID), 10)); err == nil {
		return u.HomeDir
	}
	return ""
}

// getRules is rules.get.
func (s *Server) getRules(w http.ResponseWriter, _ *http.Request) {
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
	writeJSON(w, http.StatusOK, profile.RulesOf(data, s.rulesOptions()))
}

// editRules applies edit under layerMu, writes the file when it changed,
// tells the host, and answers with the card of the id edit returns. A first
// pass only checks: an edit that fails or changes nothing asks for no
// confirmation; the confirmation runs without the lock,
// then the edit runs again on the file as it is then.
func (s *Server) editRules(w http.ResponseWriter, r *http.Request, edit func(data []byte) (out []byte, id string, err error)) {
	opt := s.rulesOptions()
	pass := func(write bool) (out []byte, id string, changed bool, err error) {
		s.layerMu.Lock()
		defer s.layerMu.Unlock()
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("rules edit failed: %v", r)
			}
		}()
		data, err := s.readLayer()
		if err != nil {
			return nil, "", false, err
		}
		if err := validLayer(nonEmpty(data), opt.Home); err != nil {
			return nil, "", false, &invalidLayer{err}
		}
		out, id, err = edit(data)
		if err != nil {
			return nil, "", false, err
		}
		if string(out) == string(data) {
			return out, id, false, nil
		}
		// The whole result, with the home, as the layer compiles it.
		if err := validLayer(out, opt.Home); err != nil {
			return nil, "", false, err
		}
		if !write {
			return out, id, true, nil
		}
		return out, id, true, writeFileAtomic(s.cfg.LayerFile, out)
	}
	out, id, changed, err := pass(false)
	if err == nil && changed {
		detail := ""
		if id != "" {
			detail = "program card " + id
		} else if r.URL.Path == "/v1/rules/all" {
			detail = "the rules for all programs"
		}
		if !s.confirmed(w, r, detail) {
			return
		}
		out, id, changed, err = pass(true)
	}
	if err != nil {
		rulesFail(w, err)
		return
	}
	if changed && s.cfg.OnLayerChanged != nil {
		s.cfg.OnLayerChanged()
	}
	if id == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	c, err := profile.CardFor(out, id, opt)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// validLayer parses a layer file and validates it for home ("" unknown):
// limits and patterns. The safety checks of a card refuse its own save
// (SetRules), not the file.
func validLayer(data []byte, home string) error {
	_, err := profile.ParseLayer(data, home)
	return err
}

type invalidLayer struct{ err error }

func (e *invalidLayer) Error() string {
	return "the local profiles file is not valid; fix it in Profiles first: " + e.err.Error()
}

// rulesFail maps an edit error to its status.
func rulesFail(w http.ResponseWriter, err error) {
	var ce *profile.ChecksError
	var il *invalidLayer
	switch {
	case errors.As(err, &ce):
		writeJSON(w, http.StatusUnprocessableEntity, RulesError{Error: err.Error(), Code: "unsafe_rules", Checks: ce.Checks})
	case errors.As(err, &il):
		fail(w, http.StatusConflict, "invalid_profiles", err)
	case errors.Is(err, profile.ErrInterpreter):
		fail(w, http.StatusUnprocessableEntity, "interpreter", err)
	case errors.Is(err, profile.ErrNotEditable):
		fail(w, http.StatusConflict, "edit_in_profiles", err)
	case errors.Is(err, profile.ErrUnknownProfile):
		fail(w, http.StatusNotFound, "not_found", err)
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", errors.New("no identity stored for this process"))
	case errors.Is(err, errSessionPID):
		fail(w, http.StatusConflict, "conflict", err)
	default:
		fail(w, http.StatusUnprocessableEntity, "invalid_rules", err)
	}
}

func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRulesBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return false
	}
	return true
}

// putRulesAll is rules.all.put.
func (s *Server) putRulesAll(w http.ResponseWriter, r *http.Request) {
	s.putRules(w, r, profile.AllID)
}

// putRulesProgram is rules.programs.put.
func (s *Server) putRulesProgram(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == profile.AllID {
		fail(w, http.StatusNotFound, "not_found", errors.New(`"all" is /v1/rules/all`))
		return
	}
	s.putRules(w, r, id)
}

func (s *Server) putRules(w http.ResponseWriter, r *http.Request, id string) {
	if s.noLayer(w) {
		return
	}
	var put profile.RuleCardPut
	if !decodeStrict(w, r, &put) {
		return
	}
	opt := s.rulesOptions()
	s.editRules(w, r, func(data []byte) ([]byte, string, error) {
		out, err := profile.SetRules(data, id, put, opt)
		return out, id, err
	})
}

var errSessionPID = errors.New("the session belongs to another pid")

// identityFor is the program identity of a rules.programs.post or preview
// target: the stored identity of Session (PID must match), else the given
// fields.
func (s *Server) identityFor(a RulesProgramAdd) (engine.Identity, string, error) {
	if a.Session != "" || a.PID != 0 {
		if a.Session == "" || a.PID <= 0 {
			return engine.Identity{}, "", errors.New("pid and session go together")
		}
		p, err := s.cfg.Store.Identity(a.Session)
		if err != nil {
			return engine.Identity{}, "", err
		}
		if p.PID != a.PID {
			return engine.Identity{}, "", errSessionPID
		}
		return identityOf(p), p.Path[strings.LastIndex(p.Path, "/")+1:], nil
	}
	id := engine.Identity{SigningID: a.SigningID, TeamID: a.TeamID, Path: a.Path}
	if id == (engine.Identity{}) {
		return id, "", errors.New("pid and session, or signing_id, team_id or path, are required")
	}
	for _, v := range []string{a.SigningID, a.TeamID, a.Path, a.Name} {
		if len(v) > profile.MaxStringBytes || strings.ContainsAny(v, "\x00\n\r") {
			return id, "", errors.New("a field is too long or has a control character")
		}
	}
	if a.Path != "" && !strings.HasPrefix(a.Path, "/") {
		return id, "", errors.New("path must be absolute")
	}
	return id, a.Name, nil
}

// postRulesProgram is rules.programs.post: the card of the program's
// profile, added when no user profile owns it.
func (s *Server) postRulesProgram(w http.ResponseWriter, r *http.Request) {
	if s.noLayer(w) {
		return
	}
	var a RulesProgramAdd
	if !decodeStrict(w, r, &a) {
		return
	}
	id, name, err := s.identityFor(a)
	if err != nil {
		rulesFail(w, err)
		return
	}
	if a.Name != "" {
		name = a.Name
	}
	opt := s.rulesOptions()
	s.editRules(w, r, func(data []byte) ([]byte, string, error) {
		out, pid, err := profile.AddProgram(data, id, name, foldPaths)
		if err != nil || a.Card == nil || string(out) == string(data) {
			return out, pid, err
		}
		out, err = profile.SetRules(out, pid, *a.Card, opt)
		return out, pid, err
	})
}

// deleteRulesProgram is rules.programs.delete: the profile's file rules are
// removed (a profile the page added, with nothing else in it, too).
func (s *Server) deleteRulesProgram(w http.ResponseWriter, r *http.Request) {
	if s.noLayer(w) {
		return
	}
	id := r.PathValue("id")
	s.editRules(w, r, func(data []byte) ([]byte, string, error) {
		out, _, err := profile.RemoveRules(data, id)
		return out, "", err
	})
}
