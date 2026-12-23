package writer

import (
	"strings"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// A panic while converting a frame (here in
// dissection) drops that frame and counts it failed; the writer goes on with
// the next frames. The drops of one flush are one audit event with a count,
// and the log has one line per panic.
func TestConvertPanicDropsOneFrame(t *testing.T) {
	st, w := setup(t, Options{})
	var mu sync.Mutex
	var errs []string
	w.opt.OnError = func(err error) {
		mu.Lock()
		errs = append(errs, err.Error())
		mu.Unlock()
	}
	w.roundTrip = func(engine.RoundTrip) *engine.Dissected { panic("dissect fault") }
	stop := run(w)
	for range 3 {
		w.HTTP(anthropicFrame("this one panics in dissection"))
	}
	w.Net(netFrame(1))
	stop()
	s := w.Stats()
	if s.Failed != 3 || s.Written != 1 {
		t.Fatalf("stats = %+v", s)
	}
	net, _, _ := st.Net(store.Query{})
	if len(net) != 1 {
		t.Fatalf("net rows %d", len(net))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(errs) != 3 || !strings.Contains(errs[0], "dissect fault") {
		t.Fatalf("errors %q", errs)
	}
	counts, err := st.AuditCounts(store.Query{})
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, c := range counts {
		if c.Reason == string(audit.WriteFailed) {
			n += c.N
		}
	}
	samples, _, err := st.AuditSamples(store.AuditQuery{Reason: string(audit.WriteFailed)})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || len(samples) != 1 {
		t.Fatalf("write_failed: count %d, %d sample rows; want 3 in one event", n, len(samples))
	}
}
