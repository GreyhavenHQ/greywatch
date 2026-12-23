package tls

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The forged-leaf cache holds at most its bound,
// dropping the least recently used name first.
func TestMemoryCertPoolBounded(t *testing.T) {
	caCert, caKey := testCA(t)
	leaf, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	p := newMemoryCertPool(3, time.Hour)
	p.Put("a", leaf)
	p.Put("b", leaf)
	p.Put("c", leaf)
	if _, err := p.Get("a"); err != nil { // a is now the most recent
		t.Fatal(err)
	}
	p.Put("d", leaf) // drops b, the least recently used
	if p.len() != 3 {
		t.Fatalf("len %d", p.len())
	}
	if _, err := p.Get("b"); !errors.Is(err, ErrCertNotFound) {
		t.Fatal("b was kept")
	}
	for _, n := range []string{"a", "c", "d"} {
		if _, err := p.Get(n); err != nil {
			t.Fatalf("%s dropped", n)
		}
	}
	p.Put("a", leaf) // a known name replaces, it does not grow
	if p.len() != 3 {
		t.Fatalf("len after re-put %d", p.len())
	}

	big := NewMemoryCertPool().(*memoryCertPool)
	for i := range maxLeaves + 1000 {
		big.Put("h"+strconv.Itoa(i)+".example", leaf)
	}
	if big.len() != maxLeaves {
		t.Fatalf("default pool holds %d, want %d", big.len(), maxLeaves)
	}
}

// An entry past its time is gone.
func TestMemoryCertPoolExpiry(t *testing.T) {
	caCert, caKey := testCA(t)
	leaf, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p := newMemoryCertPool(10, time.Minute)
	p.now = func() time.Time { return now }
	p.Put("a", leaf)
	now = now.Add(time.Minute)
	if _, err := p.Get("a"); !errors.Is(err, ErrCertNotFound) {
		t.Fatal("expired leaf returned")
	}
	if p.len() != 0 {
		t.Fatalf("expired entry kept: len %d", p.len())
	}
	p.Put("nil", nil)
	if p.len() != 0 {
		t.Fatal("nil leaf cached")
	}
}

// No leaf is forged for a name longer than a DNS name can be.
func TestGenerateLeafLongName(t *testing.T) {
	caCert, caKey := testCA(t)
	ok := strings.Repeat("a", 61) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) // 253
	if _, err := GenerateLeaf(ok, LeafOptions{}, time.Hour, caCert, caKey); err != nil {
		t.Fatalf("253-byte name: %v", err)
	}
	if _, err := GenerateLeaf(ok+"e", LeafOptions{}, time.Hour, caCert, caKey); !errors.Is(err, errServerNameTooLong) {
		t.Fatalf("254-byte name: %v", err)
	}
	if _, err := GenerateLeaf(ok+":443", LeafOptions{}, time.Hour, caCert, caKey); err != nil {
		t.Fatalf("253-byte name with a port: %v", err)
	}
}

// A ":port" part must be a port; "host:<garbage>" passed
// the name check and was cached under its full length.
func TestGenerateLeafPort(t *testing.T) {
	caCert, caKey := testCA(t)
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"a.example:443", true},
		{"a.example:65535", true},
		{"[::1]:8443", true},
		{"a.example", true},
		{"a.example:" + strings.Repeat("x", 2000), false},
		{"a.example:0", false},
		{"a.example:65536", false},
		{"a.example:44x", false},
		{"a.example:-1", false},
	} {
		_, err := GenerateLeaf(c.name, LeafOptions{}, time.Hour, caCert, caKey)
		if (err == nil) != c.ok {
			t.Errorf("%.40q: err %v, want ok=%v", c.name, err, c.ok)
		}
		if !c.ok && !errors.Is(err, errBadPort) {
			t.Errorf("%.40q: err %v, want errBadPort", c.name, err)
		}
	}
}

// The cache keeps no key longer than a host name with a port.
func TestMemoryCertPoolKeyLength(t *testing.T) {
	caCert, caKey := testCA(t)
	leaf, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	p := newMemoryCertPool(10, time.Hour)
	longest := "[" + strings.Repeat("a", maxServerName) + "]:65535"
	p.Put(longest, leaf)
	p.Put(longest+"x", leaf)
	if p.len() != 1 {
		t.Fatalf("len %d, want only the %d-byte key", p.len(), len(longest))
	}
	if _, err := p.Get(longest + "x"); !errors.Is(err, ErrCertNotFound) {
		t.Fatal("an over-long key was found")
	}
	if _, err := p.Get(longest); err != nil {
		t.Fatalf("the longest valid key: %v", err)
	}
}
