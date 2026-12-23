package writer

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func TestAuditEventsAndQueueFull(t *testing.T) {
	st, w := setup(t, Options{QueueSize: 4, NoDissect: true})
	w.Audit(audit.Event{TS: t0.UnixMilli(), Reason: audit.NoCA, Host: "api.anthropic.com"})
	for i := 0; i < 10; i++ { // 3 fit, 7 dropped
		w.Net(netFrame(i))
	}
	stop := run(w)
	stop()
	counts, err := st.AuditCounts(store.Query{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, c := range counts {
		got[c.Reason] = c.N
	}
	if got["no_ca"] != 1 || got["queue_full"] != 7 {
		t.Fatalf("audit counts = %v", got)
	}
}
