package procinfo

import (
	"strings"
	"testing"
)

func TestThread(t *testing.T) {
	id := "01a2b944-d820-7c81-a8a8-48a1a3c82829"
	if got := ThreadOf([]string{"PATH=/bin", "X_" + ThreadEnv + "=no", ThreadEnv + "=" + id, "A=b"}); got != id {
		t.Fatalf("ThreadOf = %q", got)
	}
	for _, bad := range []string{"", "a b", "a/b", "x\ny", strings.Repeat("a", threadMax+1)} {
		if got := ThreadOf([]string{ThreadEnv + "=" + bad}); got != "" {
			t.Errorf("%q accepted: %q", bad, got)
		}
	}
	if ThreadOf(nil) != "" || ThreadOf([]string{"PATH=/bin"}) != "" {
		t.Fatal("a thread without the variable")
	}
}
