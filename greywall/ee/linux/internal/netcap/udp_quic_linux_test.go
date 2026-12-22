package netcap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// Real QUIC through the kernel's packet queue (testing/quic-e2e.sh runs it):
// an HTTP/3 server in one network namespace, this test with the capture in
// another, a veth between them. The server must not be a local address, or
// the rules do not queue its datagrams.
//
//   - TestQUICE2EServer is the server (GREYWATCH_QUIC_E2E_LISTEN).
//   - TestUDPQUICEndToEnd is the client side (GREYWATCH_QUIC_E2E_SERVER).
//
// The server's CA goes to GREYWATCH_QUIC_E2E_DIR/upstream-ca.pem. The script
// gives it to the client side as SSL_CERT_FILE, so the client verifies the
// server against the system roots.

const quicE2EHost = "quic.e2e.test"

func e2eCA(t *testing.T, name string) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	kd, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), cert, key
}

// TestQUICE2EServer serves HTTP/3 on each address in
// GREYWATCH_QUIC_E2E_LISTEN (comma-separated) until the file "stop" is in
// GREYWATCH_QUIC_E2E_DIR. POST echoes the body; GET /blob?n=N sends N bytes.
func TestQUICE2EServer(t *testing.T) {
	listen, dir := os.Getenv("GREYWATCH_QUIC_E2E_LISTEN"), os.Getenv("GREYWATCH_QUIC_E2E_DIR")
	if listen == "" || dir == "" {
		t.Skip("the server side of testing/quic-e2e.sh")
	}
	caPEM, _, caCert, caKey := e2eCA(t, "quic-e2e-upstream-ca")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: quicE2EHost}, DNSNames: []string{quicE2EHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 64<<10)
	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leafKey}}}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/blob" {
				n, _ := strconv.Atoi(r.URL.Query().Get("n"))
				w.Header().Set("Content-Type", "application/octet-stream")
				for n > 0 {
					c := min(n, len(chunk))
					if _, err := w.Write(chunk[:c]); err != nil {
						return
					}
					n -= c
				}
				return
			}
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"echo":` + string(b) + `}`))
		}),
	}
	defer srv.Close()
	for _, addr := range strings.Split(listen, ",") {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatalf("listen %s: %v", addr, err)
		}
		defer pc.Close()
		go func() { _ = srv.Serve(pc) }()
	}
	// The CA file tells the script that the server listens.
	tmp := filepath.Join(dir, "upstream-ca.tmp")
	if err := os.WriteFile(tmp, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "upstream-ca.pem")); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// h3Client is an HTTP/3 client for the test server at addr, with its own
// (unconnected) UDP socket, as quic-go and Go programs use.
func h3Client(t *testing.T, addr string, roots *x509.CertPool) *http3.Transport {
	t.Helper()
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: quicE2EHost, RootCAs: roots, NextProtos: []string{http3.NextProtoH3}},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, qcfg *quicgo.Config) (*quicgo.Conn, error) {
			ua, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			network := "udp4"
			if ua.IP.To4() == nil {
				network = "udp6"
			}
			pc, err := net.ListenUDP(network, nil)
			if err != nil {
				return nil, err
			}
			conn, err := quicgo.DialEarly(ctx, pc, ua, tlsCfg, qcfg)
			if err != nil {
				_ = pc.Close()
				return nil, err
			}
			go func() { <-conn.Context().Done(); _ = pc.Close() }()
			return conn, nil
		},
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func h3Do(t *testing.T, tr *http3.Transport, method, path, body string) (int, []byte, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, method, "https://"+quicE2EHost+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read: %v", method, path, err)
	}
	return resp.StatusCode, b, time.Since(start)
}

const e2eBlob = 64 << 20

// measure does one echo (the handshake is in its time) and one large
// download on a new connection, and logs the two numbers.
func measure(t *testing.T, name string, tr *http3.Transport) {
	t.Helper()
	code, body, first := h3Do(t, tr, http.MethodPost, "/echo", `"x"`)
	if code != 200 || string(body) != `{"echo":"x"}` {
		t.Fatalf("%s: echo %d %q", name, code, body)
	}
	code, blob, d := h3Do(t, tr, http.MethodGet, "/blob?n="+strconv.Itoa(e2eBlob), "")
	if code != 200 || len(blob) != e2eBlob {
		t.Fatalf("%s: blob %d, %d bytes", name, code, len(blob))
	}
	t.Logf("%s: first request %s; %d MiB in %s (%.0f MiB/s)", name, first.Round(100*time.Microsecond), e2eBlob>>20, d.Round(time.Millisecond), float64(e2eBlob>>20)/d.Seconds())
}

func TestUDPQUICEndToEnd(t *testing.T) {
	servers := os.Getenv("GREYWATCH_QUIC_E2E_SERVER")
	if servers == "" {
		t.Skip("the client side of testing/quic-e2e.sh")
	}
	privileged(t)
	requireQueue(t)
	roots, err := x509.SystemCertPool() // SSL_CERT_FILE: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	addrs := strings.Split(servers, ",")

	t.Run("direct", func(t *testing.T) {
		for _, addr := range addrs {
			measure(t, "no capture, "+addr, h3Client(t, addr, roots))
		}
	})

	// A flow the capture hands back: the name comes from the QUIC Initial,
	// the held datagrams continue from the client's socket, and after them
	// the flow does not come through the daemon.
	for _, mode := range []string{"sockdiag", "ebpf"} {
		t.Run("released/"+mode, func(t *testing.T) {
			resolver, err := attrib.New(mode)
			if err != nil {
				t.Fatal(err)
			}
			if closer, ok := resolver.(interface{ Close() error }); ok {
				defer closer.Close()
			}
			sink := &recSink{}
			p := newPlatform(resolver).(*nftPlatform)
			c, err := core.New(core.Options{ProxyPort: 44394, InterceptPorts: []int{1}}, resolver, procs{proc.NewResolver(false)}, p, sink)
			if err != nil {
				t.Fatal(err)
			}
			useDefaultLayer(t, c)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer c.Stop()
			for i, addr := range addrs {
				measure(t, "released, "+addr, h3Client(t, addr, roots))
				waitFor(t, func() bool { return c.Status().UDPReleased == uint64(i+1) })
			}
			st := c.Status()
			if st.UDPFlows != uint64(len(addrs)) || st.Unattributed != 0 || st.MITMRunning {
				t.Fatalf("status %+v", st)
			}
			// 64 MiB is tens of thousands of datagrams each way; only the
			// opening of each flow came through the queue.
			if q := p.udp.d.stats.queued.Load(); q > uint64(10*len(addrs)) {
				t.Fatalf("%d datagrams came through the queue", q)
			}
			c.Stop() // a flow's net event is written when the flow closes
			waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= len(addrs) })
			sink.mu.Lock()
			defer sink.mu.Unlock()
			for _, ev := range sink.net {
				if ev.Payload.Protocol != "udp" || ev.Payload.Domain != quicE2EHost || ev.Payload.DestPort != 443 || ev.Local == nil || ev.Local.Profile != "default" {
					t.Fatalf("net event %+v local %+v", ev, ev.Local)
				}
			}
		})
	}
}
