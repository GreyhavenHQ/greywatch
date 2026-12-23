package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// H1 and H5 on the handler every platform serves.
func TestHandlerDayAndSearchUnlock(t *testing.T) {
	dir := t.TempDir()
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv, err := NewServer(Config{Store: st, Unlock: func(context.Context) error { return errors.New("locked") }})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) int {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code
	}
	for _, day := range []string{"..%2F..%2Fevil", "..%5C..%5Cevil", "2026-11-23%3Fx=1", "2026-11-23%5C..%5C..%5C..%5Cevil"} {
		if code := call("GET", "/v1/http/"+day+"/1/content", ""); code != 400 {
			t.Errorf("day %q: %d", day, code)
		}
	}
	if code := call("PUT", "/v1/settings", `{"conversation_search":true}`); code != 403 || st.Settings().ConversationSearch {
		t.Fatalf("search on while locked: %d", code)
	}
}
