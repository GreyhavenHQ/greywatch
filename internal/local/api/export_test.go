package api

import (
	"fmt"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

func TestAuditExportAll(t *testing.T) {
	e := newEnv(t, nil)
	var evs []audit.Event
	for i := 0; i < 2500; i++ {
		evs = append(evs, audit.Event{TS: ms(t0) + int64(i), Reason: audit.NoCA, Host: fmt.Sprintf("h%d.example", i)})
	}
	if err := e.st.WriteAudit(evs); err != nil {
		t.Fatal(err)
	}
	code, body := e.do(t, "GET", "/v1/audit/export?day="+t0.Format("2006-01-02"), nil)
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	samples := 0
	for _, l := range lines {
		if strings.Contains(l, `"type":"sample"`) {
			samples++
		}
	}
	if code != 200 || samples != 2500 {
		t.Fatalf("export %d: %d samples, %d lines", code, samples, len(lines))
	}
}
