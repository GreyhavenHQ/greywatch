//go:build linux

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
)

// The per-user API takes the user's home from the layers (passwdHome), not
// the daemon's own: the rules page's "~", checks and preview used /root
// (device test 2026-11-30: a preview of ~/.ssh found no stored event).
func TestLocalAPIUserHome(t *testing.T) {
	dir := t.TempDir()
	users, err := host.New(host.Options{BaseDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(users.Close)
	layers := &host.Layers{
		BaseDir: dir,
		Home:    func(uint32) (string, error) { return "/home/tester", nil },
	}
	a := &localAPI{users: users, layers: layers, mode: func() string { return "local" }, servers: map[uint32]*api.Server{}}
	s := a.server(4242)
	if s == nil {
		t.Fatal("no server for the uid")
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/rules", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/rules: %d %s", rec.Code, rec.Body)
	}
	var page struct {
		Home string `json:"home"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Home != "/home/tester" {
		t.Fatalf("home %q, want /home/tester", page.Home)
	}
}
