package ctl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServerRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ctl.sock")
	removed := false
	s := &Server{Socket: sock, H: Handlers{
		Status:    func() any { return map[string]string{"phase": "running"} },
		CAStatus:  func() any { return map[string]bool{"installed": true} },
		FsStats:   func() any { return map[string]int{"seen": 1} },
		CAInstall: func() (any, error) { return map[string]bool{"system": true}, nil },
		CARemove:  func() error { removed = true; return os.ErrInvalid },
	}}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	c := Client{Socket: sock}
	body, err := c.Get("/v1/status")
	if err != nil || string(body) != "{\"phase\":\"running\"}\n" {
		t.Fatalf("status: %q %v", body, err)
	}
	if os.Geteuid() != 0 {
		for _, path := range []string{"/v1/ca/install", "/v1/ca/remove"} {
			if _, err := c.Post(path, []byte(`{}`)); err == nil || err.Error() != "this operation requires root" {
				t.Fatalf("unprivileged %s must be forbidden, got %v", path, err)
			}
		}
		if removed {
			t.Fatal("unprivileged call reached the handler")
		}
	} else if _, err := c.Post("/v1/ca/remove", nil); err == nil || !removed {
		t.Fatal("handler error must surface")
	}
	if _, err := (Client{Socket: sock + ".missing"}).Get("/v1/status"); err == nil {
		t.Fatal("missing socket must error")
	}
}
