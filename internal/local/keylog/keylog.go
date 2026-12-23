// Package keylog is the key-log capture tier: the
// endpoint records the raw TLS bytes of a flow it does not intercept (a
// pinned client on the learned bypass), and decrypts them afterwards with the
// session keys the app itself wrote to SSLKEYLOGFILE. No CA, no forged
// certificate, pinning keeps working.
//
// Scope: TLS 1.3 (what Chromium, Electron and Node negotiate), HTTP/1.1 and
// HTTP/2. TLS 1.2 and QUIC are reported as unsupported.
package keylog

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
)

// Secrets are one TLS 1.3 session's traffic secrets from the key log.
type Secrets struct {
	ClientHandshake, ServerHandshake []byte
	ClientTraffic, ServerTraffic     []byte
	seen                             time.Time
	random                           [32]byte
	// TLS12 marks a CLIENT_RANDOM (TLS 1.2 master secret) line: unsupported.
	TLS12 bool
}

func (s *Secrets) complete() bool {
	return len(s.ClientHandshake) > 0 && len(s.ServerHandshake) > 0 && len(s.ClientTraffic) > 0 && len(s.ServerTraffic) > 0
}

// Index maps client randoms to secrets. Entries age out after TTL, so the
// host keeps keys only as long as a recorded flow may still need them.
type Index struct {
	mu  sync.Mutex
	m   map[[32]byte]*Secrets
	ttl time.Duration
	now func() time.Time
	gen uint64 // counts Adds that stored a line
}

// NewIndex makes an index whose entries live for ttl after they were read.
func NewIndex(ttl time.Duration) *Index {
	return &Index{m: map[[32]byte]*Secrets{}, ttl: ttl, now: time.Now}
}

// maxLine bounds one key-log line (label + 64 + secret hex). maxEntries
// bounds the index: the key file is written by the user's programs, so a
// flood of random client randoms must not grow it without end.
const (
	maxLine    = 512
	maxEntries = 1 << 16
)

// Add reads NSS key-log lines ("LABEL <client_random hex> <secret hex>")
// and returns how many it stored. Unknown labels and bad lines are skipped,
// over-long lines too (only that line). NUL bytes are dropped: a writer
// without O_APPEND keeps its offset after the collector empties the file,
// so its next line lands after a hole of NULs.
func (ix *Index) Add(r io.Reader) int {
	br := bufio.NewReaderSize(r, maxLine)
	now := ix.now()
	n := 0
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// Too long for a key line: skip to its end.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			if err != nil {
				break
			}
			continue
		}
		if len(line) > 0 && ix.addLineLocked(bytes.ReplaceAll(line, []byte{0}, nil), now) {
			n++
		}
		if err != nil {
			break
		}
	}
	ix.pruneLocked(now)
	if n > 0 {
		ix.gen++
	}
	return n
}

// Gen changes whenever Add stores a line.
func (ix *Index) Gen() uint64 {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	return ix.gen
}

func (ix *Index) addLineLocked(line []byte, now time.Time) bool {
	f := bytes.Fields(line)
	if len(f) != 3 || len(f[1]) != 64 {
		return false
	}
	var rnd [32]byte
	if _, err := hex.Decode(rnd[:], f[1]); err != nil {
		return false
	}
	secret := make([]byte, hex.DecodedLen(len(f[2])))
	if _, err := hex.Decode(secret, f[2]); err != nil {
		return false
	}
	switch string(f[0]) {
	case "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
		"CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "CLIENT_RANDOM":
	default:
		return false
	}
	s := ix.m[rnd]
	if s == nil {
		if len(ix.m) >= maxEntries {
			return false
		}
		s = &Secrets{random: rnd}
		ix.m[rnd] = s
	}
	s.seen = now
	switch string(f[0]) {
	case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
		s.ClientHandshake = secret
	case "SERVER_HANDSHAKE_TRAFFIC_SECRET":
		s.ServerHandshake = secret
	case "CLIENT_TRAFFIC_SECRET_0":
		s.ClientTraffic = secret
	case "SERVER_TRAFFIC_SECRET_0":
		s.ServerTraffic = secret
	case "CLIENT_RANDOM":
		s.TLS12 = true
	default:
		return false
	}
	return true
}

// Get returns the secrets for a client random once all four TLS 1.3 secrets
// are in.
func (ix *Index) Get(random [32]byte) (*Secrets, bool) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	s := ix.m[random]
	if s == nil || !s.complete() {
		return s, false
	}
	return s, true
}

// Recent returns up to n complete TLS 1.3 sessions read since since,
// newest first (the candidates for an ECH connection).
func (ix *Index) Recent(since time.Time, n int) []*Secrets {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	var out []*Secrets
	for _, s := range ix.m {
		if s.complete() && !s.TLS12 && !s.seen.Before(since) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b *Secrets) int { return b.seen.Compare(a.seen) })
	return out[:min(len(out), n)]
}

// Forget drops a session a connection has taken its keys from: no other
// connection needs them, so they need not stay in memory for the TTL.
func (ix *Index) Forget(s *Secrets) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.m[s.random] == s {
		delete(ix.m, s.random)
	}
}

// Len is the number of sessions held.
func (ix *Index) Len() int {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	return len(ix.m)
}

func (ix *Index) pruneLocked(now time.Time) {
	for k, s := range ix.m {
		if now.Sub(s.seen) > ix.ttl {
			delete(ix.m, k)
		}
	}
}
