package logx

import (
	"strings"
	"testing"
)

func TestSafeText(t *testing.T) {
	s := SafeText("server\nmessage\x1b[31m")
	if strings.ContainsAny(s, "\n\x1b") {
		t.Fatalf("control characters survived: %q", s)
	}
	if SafeText("normal café") != "normal café" {
		t.Fatal("changed printable text")
	}
}
