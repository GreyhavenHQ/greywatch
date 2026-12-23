package netcap

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// A passthrough TLS flow's net frames carry its key exchange in the local
// tag: the client's offer and the group the server picked.
func TestPassthroughKex(t *testing.T) {
	for _, tc := range []struct {
		name    string
		curves  []tls.CurveID
		posture string
	}{
		{"post-quantum", nil, tlskex.PosturePQ},
		{"classical", []tls.CurveID{tls.X25519}, tlskex.PostureClassical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
			srv.TLS = &tls.Config{CurvePreferences: tc.curves}
			srv.StartTLS()
			defer srv.Close()

			sink := &recSink{}
			c := localCapture(t, sink, "default")
			raw := intercept(t, c)(srv.Listener.Addr().String())
			conn := tls.Client(raw, &tls.Config{ServerName: "kex.test", InsecureSkipVerify: true}) //nolint:gosec // test server
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}
			want := conn.ConnectionState().CurveID
			_ = conn.Close()
			_ = raw.Close()

			var tag *endpointwire.TLSInfo
			waitFor(t, func() bool {
				sink.mu.Lock()
				defer sink.mu.Unlock()
				for _, f := range sink.net {
					if f.Local != nil {
						tag = f.Local.TLS
						return true
					}
				}
				return false
			})
			if tag == nil || tag.Posture != tc.posture || tag.Group != uint16(want) || tag.Leg != tlskex.LegPassthrough || len(tag.Offered) == 0 {
				t.Fatalf("tls %+v (go picked %v)", tag, want)
			}
		})
	}
}
