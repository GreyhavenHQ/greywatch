package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// Agent sessions and the agent list.

// SessionPage is one page of agent sessions. Running counts the running
// sessions of the whole filtered result.
type SessionPage struct {
	Items   []store.SessionRow `json:"items"`
	Next    string             `json:"next,omitempty"`
	Total   int                `json:"total"`
	Running int                `json:"running"`
}

// AgentDef is one agent of the list (agents.Def on the wire).
type AgentDef agents.Def

// Agents is agents.get and the answer of agents.put.
type Agents struct {
	Builtin []AgentDef `json:"builtin"`
	Custom  []AgentDef `json:"custom"`
}

// AgentsPut is the agents.put body: the user's entries. An entry keeps its
// id ("custom:<slug>"); one without an id gets one.
type AgentsPut struct {
	Custom []AgentDef `json:"custom"`
}

// sessionQuery reads listQuery and state.
func (s *Server) sessionQuery(r *http.Request) (store.SessionQuery, error) {
	lq, err := listQuery(r)
	if err != nil {
		return store.SessionQuery{}, err
	}
	q := store.SessionQuery{ListQuery: lq, State: r.URL.Query().Get("state"), Alive: s.cfg.Alive, Now: s.cfg.Now().UnixMilli()}
	if q.State != "" && q.State != store.StateRunning && q.State != store.StateEnded {
		return q, errors.New("state: running or ended")
	}
	return q, nil
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	q, err := s.sessionQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, total, running, err := s.cfg.Store.Sessions(q)
	if err != nil {
		listErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, SessionPage{Items: items, Next: nextOffset(q.ListQuery, len(items), total), Total: total, Running: running})
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	q, err := s.sessionQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	d, err := s.cfg.Store.Session(r.PathValue("session"), q)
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

func toWire(defs []agents.Def) []AgentDef {
	out := make([]AgentDef, len(defs))
	for i, d := range defs {
		out[i] = AgentDef(d)
	}
	return out
}

func (s *Server) agentList() Agents {
	return Agents{Builtin: toWire(agents.Builtin()), Custom: toWire(s.cfg.Store.Agents())}
}

func (s *Server) getAgents(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.agentList())
}

// putAgents stores the user's entries; the stored rows are re-tagged in
// the background.
func (s *Server) putAgents(w http.ResponseWriter, r *http.Request) {
	var in AgentsPut
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	custom := make([]agents.Def, len(in.Custom))
	for i, d := range in.Custom {
		custom[i] = agents.Def(d)
	}
	v, err := agents.Validate(custom)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	if reflect.DeepEqual(v, s.cfg.Store.Agents()) || (len(v) == 0 && len(s.cfg.Store.Agents()) == 0) {
		writeJSON(w, http.StatusOK, s.agentList()) // no change: no prompt
		return
	}
	if !s.confirmed(w, r, fmt.Sprintf("save the agent list: %d of your own entries", len(v))) {
		return
	}
	if _, err := s.cfg.Store.SetAgents(v); err != nil {
		if errors.Is(err, agents.ErrInvalid) {
			fail(w, http.StatusBadRequest, "bad_request", err)
			return
		}
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, s.agentList())
}
