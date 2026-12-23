package api

import (
	"os"
	"testing"
)

// The app's types must match the server: run `go run ./internal/local/api/cmd/tsgen`
// after changing a wire type.
func TestTypeScriptIsCurrent(t *testing.T) {
	b, err := os.ReadFile("../../../app/src/api/types.ts")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != TypeScript() {
		t.Fatal("app/src/api/types.ts is out of date: go run ./internal/local/api/cmd/tsgen")
	}
}
