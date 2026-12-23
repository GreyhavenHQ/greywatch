package keylog

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

func chunks(id string, c2s, s2c []byte, size int) []endpointwire.TLSChunkFrame {
	tag := &endpointwire.LocalTag{Profile: "default", Exe: "com.anthropic.claudefordesktop"}
	var out []endpointwire.TLSChunkFrame
	seq := [2]int{}
	add := func(dir int, b []byte) {
		for i := 0; i < len(b); i += size {
			out = append(out, endpointwire.TLSChunkFrame{
				ConnID: id, Dir: dir, Seq: seq[dir], Data: b[i:min(i+size, len(b))],
				Host: "claude.ai", SessionID: "boot:1:1", DestIP: "160.79.104.10", DestPort: 443, Local: tag,
			})
			seq[dir]++
		}
	}
	add(0, c2s)
	add(1, s2c)
	return append(out, endpointwire.TLSChunkFrame{ConnID: id, End: true, Chunks: seq, Local: tag})
}

type sink struct {
	frames []endpointwire.HTTPTxnFrame
	events []audit.Event
}

func newTestCollector(t *testing.T) (*Collector, *sink, string) {
	t.Helper()
	s := &sink{}
	path := filepath.Join(t.TempDir(), "keylog.txt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	k := NewCollector(path, func(f endpointwire.HTTPTxnFrame) { s.frames = append(s.frames, f) },
		func(e audit.Event) { s.events = append(s.events, e) })
	return k, s, path
}

// The keys reach the file only after the first chunks: the collector reads
// the file on ErrNoKeys, decrypts, and empties the file.
func TestCollector(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)
	k, s, path := newTestCollector(t)
	fr := chunks("c1", c2s, s2c, 900)
	k.Ingest(fr[0]) // the ClientHello, no keys yet
	if err := os.WriteFile(path, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range fr[1:] {
		k.Ingest(f)
	}
	if len(s.frames) != 3 || len(s.events) != 0 || k.Len() != 0 {
		t.Fatalf("frames %d events %+v open %d", len(s.frames), s.events, k.Len())
	}
	for _, f := range s.frames {
		if f.Local == nil || f.Local.Exe != "com.anthropic.claudefordesktop" || f.Kind != endpointwire.HTTPTxnKind ||
			f.Payload.StatusCode != 200 || f.Payload.DestPort != 443 {
			t.Fatalf("frame %+v", f)
		}
		// The connection's key exchange (Go offers ML-KEM).
		if in := f.Local.TLS; in == nil || in.Posture != "pq" || in.Version != 0x0304 || len(in.Offered) == 0 {
			t.Fatalf("key exchange %+v", in)
		}
	}
	if st, _ := os.Stat(path); st.Size() != 0 {
		t.Fatalf("key file not emptied: %d bytes", st.Size())
	}
}

func TestCollectorFailures(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)

	// A missing chunk.
	k, s, path := newTestCollector(t)
	_ = os.WriteFile(path, keys, 0o600)
	fr := chunks("c2", c2s, s2c, 900)
	for i, f := range fr {
		if i == 2 {
			continue
		}
		k.Ingest(f)
	}
	if len(s.events) != 1 || s.events[0].Reason != audit.KeylogError || s.events[0].Exe == "" {
		t.Fatalf("gap: %+v", s.events)
	}

	// No keys ever: reported at the end.
	k, s, _ = newTestCollector(t)
	for _, f := range chunks("c3", c2s, s2c, 900) {
		k.Ingest(f)
	}
	if len(s.frames) != 0 || len(s.events) != 1 || s.events[0].Reason != audit.KeylogNoKeys {
		t.Fatalf("no keys: %+v", s.events)
	}

	// TLS 1.2.
	c2s, s2c, keys = record(t, true, tls.VersionTLS12)
	k, s, path = newTestCollector(t)
	_ = os.WriteFile(path, keys, 0o600)
	for _, f := range chunks("c4", c2s, s2c, 900) {
		k.Ingest(f)
	}
	if len(s.events) != 1 || s.events[0].Reason != audit.KeylogUnsupported {
		t.Fatalf("tls12: %+v", s.events)
	}

	// Idle connection that decrypts: kept past Idle, swept after IdleOpen;
	// its exchanges come out, nothing reported.
	c2s, s2c, keys = record(t, true, 0)
	k, s, path = newTestCollector(t)
	_ = os.WriteFile(path, keys, 0o600)
	now := time.Unix(1000, 0)
	k.now = func() time.Time { return now }
	fr = chunks("c5", c2s, s2c, 900)
	for _, f := range fr[:len(fr)-1] {
		k.Ingest(f)
	}
	now = now.Add(3 * time.Minute)
	k.Sweep()
	if k.Len() != 1 {
		t.Fatal("a decrypting connection was swept after Idle")
	}
	now = now.Add(k.IdleOpen)
	k.Sweep()
	if k.Len() != 0 || len(s.frames) != 3 || len(s.events) != 0 {
		t.Fatalf("sweep: open %d frames %d events %+v", k.Len(), len(s.frames), s.events)
	}
}

// A decrypting connection idle for longer than Idle (an HTTP/2
// connection between two requests) still decrypts when it goes on.
func TestIdleConnectionResumes(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)
	k, s, path := newTestCollector(t)
	_ = os.WriteFile(path, keys, 0o600)
	now := time.Unix(1000, 0)
	k.now = func() time.Time { return now }
	fr := chunks("c6", c2s, s2c, 300)
	i := 0
	for ; i < len(fr)-1; i++ {
		k.Ingest(fr[i])
		if rc := k.conns["c6"]; rc != nil && rc.c != nil && rc.c.Established() && fr[i].Dir == 1 {
			break
		}
	}
	if i == len(fr)-1 {
		t.Fatal("never established")
	}
	now = now.Add(10 * time.Minute)
	k.Sweep()
	for _, f := range fr[i+1:] {
		k.Ingest(f)
	}
	if len(s.frames) != 3 || len(s.events) != 0 || k.Len() != 0 {
		t.Fatalf("frames %d events %+v open %d", len(s.frames), s.events, k.Len())
	}
}

// Open replaces the path open (Linux: the root daemon's safe opener): the
// collector reads and empties only what Open returns, and an Open error
// reads nothing.
func TestCollectorOpenHook(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)
	k, s, path := newTestCollector(t)
	if err := os.WriteFile(path, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	refuse := true
	opened := 0
	t.Cleanup(k.Close) // the kept file is closed before TempDir removes it
	k.Open = func() (*os.File, error) {
		opened++
		if refuse {
			return nil, os.ErrPermission
		}
		return os.OpenFile(path, os.O_RDWR, 0)
	}
	fr := chunks("c1", c2s, s2c, 900)
	for _, f := range fr[:len(fr)-1] {
		k.Ingest(f)
	}
	if len(s.frames) != 0 || opened == 0 {
		t.Fatalf("refused open: frames %d opened %d", len(s.frames), opened)
	}
	if st, _ := os.Stat(path); st.Size() == 0 {
		t.Fatal("refused open emptied the file")
	}
	refuse = false
	k.ReadKeys()
	k.Ingest(fr[len(fr)-1])
	if len(s.frames) != 3 {
		t.Fatalf("frames %d events %+v", len(s.frames), s.events)
	}
	if st, _ := os.Stat(path); st.Size() != 0 {
		t.Fatal("key file not emptied through Open")
	}
}

// The key file is the user's (on Linux the reader is root): a sparse or
// endless file is emptied unread and reported, never read whole; a line
// after a writer's sparse hole (no O_APPEND) is still read.
func TestCollectorBoundsTheKeyFile(t *testing.T) {
	line := "CLIENT_TRAFFIC_SECRET_0 " + strings.Repeat("ab", 32) + " " + strings.Repeat("cd", 32) + "\n"
	for _, tc := range []struct {
		name    string
		write   func(f *os.File) error
		keys    int
		dropped bool
	}{
		{"huge sparse, no line end", func(f *os.File) error { return f.Truncate(200 << 30) }, 0, true},
		{"1 MiB without a line end", func(f *os.File) error { _, err := f.Write(bytes.Repeat([]byte("x"), maxRead+10)); return err }, 0, true},
		{"over 64 MiB on disk", func(f *os.File) error {
			_, err := f.Write(bytes.Repeat([]byte(line), (maxFile/len(line))+10))
			return err
		}, 0, true},
		{"line after an 8 MiB hole", func(f *os.File) error { _, err := f.WriteAt([]byte(line), 8<<20); return err }, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, s, path := newTestCollector(t)
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.write(f); err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			start := time.Now()
			k.ReadKeys()
			if time.Since(start) > 2*time.Second {
				t.Fatal("read took too long")
			}
			if got := k.ix.Len(); got != tc.keys {
				t.Fatalf("keys %d, want %d", got, tc.keys)
			}
			dropped := len(s.events) > 0 && s.events[0].Reason == audit.KeylogDropped
			if dropped != tc.dropped {
				t.Fatalf("dropped %v, events %+v", dropped, s.events)
			}
			if st, _ := os.Stat(path); st.Size() != 0 {
				t.Fatalf("file not emptied: %d", st.Size())
			}
		})
	}
}

// With Open set (keylogctl: a user lookup and a checked
// open each), a flow whose app writes no keys must not open the key file
// per chunk.
func TestCollectorOpenIsNotPerChunk(t *testing.T) {
	c2s, s2c, _ := record(t, true, 0)
	k, _, path := newTestCollector(t)
	opened := 0
	k.Open = func() (*os.File, error) {
		opened++
		return os.OpenFile(path, os.O_RDWR, 0)
	}
	fr := chunks("c1", c2s, s2c, 100)
	for _, f := range fr {
		k.Ingest(f)
	}
	k.ReadKeys()
	if opened > 2 {
		t.Fatalf("key file opened %d times for %d chunks", opened, len(fr))
	}
	k.Close()
}

// The kept file is opened again on ReadKeys after reopenEvery: a key file
// replaced (deleted and made again) is read from its start.
func TestCollectorReopensAReplacedFile(t *testing.T) {
	k, _, path := newTestCollector(t)
	now := time.Unix(1000, 0)
	k.now = func() time.Time { return now }
	k.Open = func() (*os.File, error) { return os.OpenFile(path, os.O_RDWR, 0) }
	k.ReadKeys()
	line := "CLIENT_TRAFFIC_SECRET_0 " + strings.Repeat("ab", 32) + " " + strings.Repeat("cd", 32) + "\n"
	_ = os.Remove(path)
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	k.ReadKeys()
	if k.ix.Len() != 0 {
		t.Fatal("read the new file before reopenEvery")
	}
	now = now.Add(reopenEvery)
	k.ReadKeys()
	if k.ix.Len() != 1 {
		t.Fatal("replaced key file not read")
	}
	k.Close()
}

// Safe recovers a panicking step, ends the frame's
// connection (audited once), returns the panic, and leaves the collector
// usable.
func TestCollectorSafe(t *testing.T) {
	var evs []audit.Event
	k := NewCollector(filepath.Join(t.TempDir(), "keylog.txt"), nil, func(e audit.Event) { evs = append(evs, e) })
	k.Ingest(endpointwire.TLSChunkFrame{ConnID: "c1", Host: "a.test", Data: []byte{0x16, 0x03, 0x01}})
	p, stack := k.Safe("c1", func() { panic("step fault") })
	if p != "step fault" || !strings.Contains(string(stack), "TestCollectorSafe.func") {
		t.Fatalf("returned %v, stack does not show the panic site:\n%s", p, stack)
	}
	if p, _ := k.Safe("", func() { panic("sweep fault") }); p == nil {
		t.Fatal("a panic without a connection was not returned")
	}
	if p, stack := k.Safe("c1", func() { k.Ingest(endpointwire.TLSChunkFrame{ConnID: "c1", Seq: 1, Data: []byte{1}}) }); p != nil || stack != nil {
		t.Fatalf("a normal step returned %v", p)
	}
	if len(evs) != 1 || evs[0].Reason != audit.KeylogError || evs[0].Host != "a.test" || k.Len() != 1 {
		t.Fatalf("audit %+v, %d connections", evs, k.Len())
	}
}
