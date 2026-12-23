package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx"
)

// holdDecision (the request-level hold hook body): a refused request returns
// ErrRequestDenied and reports a synthetic 403 transaction; a passed request,
// and a request on a flow with no rule check, are forwarded with no
// transaction.
func TestHoldDecision(t *testing.T) {
	var captured []Transaction
	e, err := New(Config{OnTransaction: func(tx Transaction) { captured = append(captured, tx) }})
	if err != nil {
		t.Fatal(err)
	}
	hold := func(_, method, uri string) string {
		if method == "DELETE" && strings.HasPrefix(uri, "/admin/") {
			return "local:p/0"
		}
		return ""
	}
	ctx := context.WithValue(context.Background(), localHoldKey{}, hold)

	err = e.holdDecision(ctx, gostx.MitmRequestHoldInfo{Host: "x.com", Method: "DELETE", URI: "/admin/x", SessionID: "boot:42:7"})
	if !errors.Is(err, gostx.ErrRequestDenied) {
		t.Errorf("deny: want ErrRequestDenied, got %v", err)
	}
	if len(captured) != 1 || captured[0].StatusCode != 403 || captured[0].LocalRule != "local:p/0" || captured[0].URI != "/admin/x" || captured[0].SessionID != "boot:42:7" {
		t.Errorf("want one 403 txn for /admin/x session boot:42:7, got %+v", captured)
	}

	captured = nil
	if err := e.holdDecision(ctx, gostx.MitmRequestHoldInfo{Host: "x.com", Method: "GET", URI: "/admin/x"}); err != nil {
		t.Errorf("GET should be allowed, got %v", err)
	}
	if len(captured) != 0 {
		t.Errorf("no txn for an allowed request, got %+v", captured)
	}

	// No rule check on the flow: forwarded.
	if err := e.holdDecision(context.Background(), gostx.MitmRequestHoldInfo{Method: "DELETE", URI: "/admin/x"}); err != nil {
		t.Errorf("a flow with no rule check must be forwarded, got %v", err)
	}
}
