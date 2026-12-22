package engine

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func echoListener(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

// Dial returns a byte-counting conn; close emits a close event with the totals.
func TestDialCountsBytes(t *testing.T) {
	host, port := echoListener(t)
	var mu sync.Mutex
	var events []Event
	eng, _ := New(Config{OnEvent: func(e Event) { mu.Lock(); events = append(events, e); mu.Unlock() }})

	up, err := eng.Dial(context.Background(), Flow{IP: host, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Write([]byte("ping!")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	_ = up.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(up, buf); err != nil {
		t.Fatal(err)
	}
	_ = up.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0].Kind != "open" || events[1].Kind != "close" {
		t.Fatalf("events = %+v", events)
	}
	if events[1].BytesIn != 5 || events[1].BytesOut != 5 {
		t.Fatalf("close bytes = %+v", events[1])
	}
}

func TestDialFailureEmitsError(t *testing.T) {
	var events []Event
	eng, _ := New(Config{
		DialTimeout: 100 * time.Millisecond,
		OnEvent:     func(e Event) { events = append(events, e) },
		Dialer:      func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrClosedPipe },
	})
	if _, err := eng.Dial(context.Background(), Flow{IP: "10.0.0.1", Port: 443}); err == nil {
		t.Fatal("expected dial error")
	}
	if len(events) != 1 || events[0].Kind != "error" {
		t.Fatalf("events = %+v", events)
	}
}

// A flow's own Dialer replaces the engine's for that flow
// only (the host binds a flow's upstream to the interface its client chose).
func TestDialUsesFlowDialer(t *testing.T) {
	host, port := echoListener(t)
	var engineDials, flowDials int
	eng, _ := New(Config{Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		engineDials++
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}})
	own := func(ctx context.Context, network, addr string) (net.Conn, error) {
		flowDials++
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	c, err := eng.Dial(context.Background(), Flow{IP: host, Port: port, Dialer: own})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if flowDials != 1 || engineDials != 0 {
		t.Fatalf("with Flow.Dialer: flow dials %d, engine dials %d; want 1, 0", flowDials, engineDials)
	}

	c, err = eng.Dial(context.Background(), Flow{IP: host, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if flowDials != 1 || engineDials != 1 {
		t.Fatalf("without Flow.Dialer: flow dials %d, engine dials %d; want 1, 1", flowDials, engineDials)
	}
}
