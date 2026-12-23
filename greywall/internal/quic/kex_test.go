package quic

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// relayHandshake runs a quic-go handshake through a UDP relay that does what
// the passthrough capture does: a classifying Sniffer that stops after
// classifyAfter client datagrams (or at the SNI), then a Kex fed the later
// client datagrams and the server's. retry: the server sends a Retry first.
func relayHandshake(t *testing.T, clientCurves, serverCurves []tls.CurveID, classifyAfter int, retry bool) (*Kex, tls.ConnectionState) {
	t.Helper()
	ca, pool := genTestCA(t)
	leaf, err := ca.Leaf("quic.test")
	if err != nil {
		t.Fatal(err)
	}
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quicgo.Transport{Conn: srvConn}
	if retry {
		tr.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	defer func() { _ = tr.Close() }()
	ln, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{leaf}, NextProtos: []string{"x"}, CurvePreferences: serverCurves,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept(context.Background())
		if err == nil {
			<-c.Context().Done()
		}
	}()

	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	up, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Close() }()

	var (
		mu     sync.Mutex
		cls    = NewSniffer()
		seen   int
		held   [][]byte
		kex    *Kex
		client net.Addr
	)
	go func() { // client -> server
		buf := make([]byte, 2048)
		for {
			n, a, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			client = a
			dg := append([]byte(nil), buf[:n]...)
			if kex != nil {
				kex.Client(dg)
				mu.Unlock()
				_, _ = up.Write(dg)
				continue
			}
			// Classifying: the capture holds the client's datagrams until
			// it has decided (netcap queueLocked, macOS buffered), so the
			// server answers (a Retry too) only once the Kex exists. A relay
			// that sent them on at once lost a Retry that came back before
			// the classification ended (flaky in CI).
			held = append(held, dg)
			seen++
			sni, done := cls.Feed(dg)
			if sni == "" && !done && seen < classifyAfter {
				mu.Unlock()
				continue
			}
			kex = NewKex(cls)
			out := held
			held = nil
			mu.Unlock()
			for _, d := range out {
				_, _ = up.Write(d)
			}
		}
	}()
	go func() { // server -> client
		buf := make([]byte, 2048)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			k, a := kex, client
			mu.Unlock()
			k.Server(buf[:n])
			_, _ = relay.WriteTo(buf[:n], a)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quicgo.DialAddr(ctx, relay.LocalAddr().String(), &tls.Config{
		ServerName: "quic.test", RootCAs: pool, NextProtos: []string{"x"}, CurvePreferences: clientCurves,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState().TLS
	_ = conn.CloseWithError(0, "")
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	return kex, state
}

func TestQUICKexPostQuantum(t *testing.T) {
	k, state := relayHandshake(t, nil, nil, 99, false)
	in := k.Info()
	if in == nil || in.Posture != tlskex.PosturePQ || uint16(state.CurveID) != in.Group {
		t.Fatalf("%+v (go: %v)", in, state.CurveID)
	}
}

func TestQUICKexClassical(t *testing.T) {
	k, _ := relayHandshake(t, []tls.CurveID{tls.X25519}, nil, 99, false)
	in := k.Info()
	if in == nil || in.Posture != tlskex.PostureClassical || in.Group != tlskex.GroupX25519 || tlskex.OffersPQ(in.Offered) {
		t.Fatalf("%+v", in)
	}
}

// Classification can end before the ClientHello is whole (the SNI in the
// first packet): Kex reads the rest from the later client datagrams.
func TestQUICKexHelloAfterClassification(t *testing.T) {
	k, _ := relayHandshake(t, nil, nil, 1, false)
	in := k.Info()
	if in == nil || in.Posture != tlskex.PosturePQ || len(in.Offered) == 0 {
		t.Fatalf("%+v", in)
	}
}

// After a Retry, the server's Initial packets use the client's new DCID.
func TestQUICKexRetry(t *testing.T) {
	k, _ := relayHandshake(t, nil, nil, 99, true)
	in := k.Info()
	if in == nil || in.Posture != tlskex.PosturePQ {
		t.Fatalf("%+v", in)
	}
}

// Server datagrams from two readers at once (an upstream reconnect) are
// safe, and a finished Kex keeps no buffers.
func TestQUICKexConcurrentAndBounded(t *testing.T) {
	s := NewSniffer()
	s.dcid = []byte{1, 2, 3, 4}
	k := NewKex(s)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				k.Server(make([]byte, 1200))
				k.Client(make([]byte, 1200))
			}
		}()
	}
	wg.Wait()
	if !k.serverIdle.Load() || !k.clientIdle.Load() || k.server != nil || k.client != nil {
		t.Fatal("not finished")
	}
	if NewKex(NewSniffer()) != nil || NewServerSniffer(nil) != nil {
		t.Fatal("no Initial: no Kex")
	}
}
