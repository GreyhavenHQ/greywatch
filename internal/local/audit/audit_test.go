package audit

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Every reason has exactly one kind, and the codes are stable strings: the
// list below is the contract. Adding a reason means adding it
// here; renaming one breaks stored counters and fails this test.
func TestReasonsAreTheContract(t *testing.T) {
	want := map[Reason]Kind{
		"bypass_static": KindNet, "bypass_learned": KindNet, "keylog_dropped": KindNet, "keylog_no_keys": KindNet, "keylog_unsupported": KindNet, "keylog_error": KindNet, "client_alert": KindNet,
		"upstream_reset_after_hello": KindNet, "client_cert_requested": KindNet, "ca_untrusted": KindNet,
		"no_ca": KindNet, "ws_mitm_refused": KindNet, "quic_fallback": KindNet, "identity_unresolved": KindNet, "flow_limit": KindNet, "ca_env_conflict": KindNet,
		"body_content_type": KindHTTP, "body_over_cap": KindHTTP, "no_dissector": KindHTTP, "dissect_error": KindHTTP, "plain_http_stopped": KindHTTP,
		"es_client_error": KindFs, "es_mute_failed": KindFs, "es_dropped": KindFs, "ring_overflow": KindFs,
		"drain_dropped": KindFs, "late_event": KindFs, "tree_overflow": KindFs, "fanotify_overflow": KindFs,
		"bpf_lost": KindFs, "verdict_failopen": KindFs,
		"queue_full": KindWriter, "write_failed": KindWriter, "seal_failed": KindWriter, "audit_dropped": KindWriter,
		"change_applied": KindChange, "change_refused": KindChange, "change_failed": KindChange,
	}
	if len(Reasons()) != len(want) {
		t.Fatalf("%d reasons, contract has %d", len(Reasons()), len(want))
	}
	for r, k := range want {
		if got, ok := KindOf(r); !ok || got != k {
			t.Errorf("%s: kind %q ok=%v, want %q", r, got, ok, k)
		}
	}
}

func TestNormalize(t *testing.T) {
	e := Event{Reason: NoCA, Detail: strings.Repeat("é", MaxDetailBytes)}
	if err := e.Normalize(); err != nil {
		t.Fatal(err)
	}
	if e.Count != 1 || len(e.Detail) > MaxDetailBytes || !utf8.ValidString(e.Detail) {
		t.Fatalf("count=%d detail=%d bytes valid=%v", e.Count, len(e.Detail), utf8.ValidString(e.Detail))
	}
	if e.Kind() != KindNet {
		t.Fatal("kind")
	}
	bad := Event{Reason: "made_up"}
	if err := bad.Normalize(); err == nil {
		t.Fatal("unknown reason accepted")
	}
}
