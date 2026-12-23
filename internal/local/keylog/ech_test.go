package keylog

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
)

// echConfig makes an ECH config (draft-ietf-tls-esni, DHKEM X25519,
// HKDF-SHA256, AES-128-GCM) and its server key.
func echConfig(t *testing.T) (list []byte, key tls.EncryptedClientHelloKey) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u16 := func(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
	pub := priv.PublicKey().Bytes()
	var c []byte
	c = append(c, 1)      // config_id
	c = u16(c, 0x0020)    // kem
	c = u16(c, len(pub))  //
	c = append(c, pub...) //
	c = u16(c, 4)         // cipher suites
	c = u16(c, 0x0001)    // HKDF-SHA256
	c = u16(c, 0x0001)    // AES-128-GCM
	c = append(c, 0)      // maximum_name_length
	name := "public.example"
	c = append(c, byte(len(name)))
	c = append(c, name...)
	c = u16(c, 0) // extensions
	cfg := u16(u16(nil, 0xfe0d), len(c))
	cfg = append(cfg, c...)
	list = append(u16(nil, len(cfg)), cfg...)
	return list, tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: priv.Bytes()}
}

func recordECH(t *testing.T) (c2s, s2c, keys []byte) {
	t.Helper()
	list, key := echConfig(t)
	return record(t, true, 0, func(srv, cli *tls.Config) {
		srv.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{key}
		cli.EncryptedClientHelloConfigList = list
		cli.ServerName = "example.com"
		cli.MinVersion = tls.VersionTLS13
	})
}

// With ECH accepted, the key log names the session by the inner
// ClientHello's random, which is encrypted on the wire: the collector finds
// the session's keys among the recent ones by opening the first record.
func TestDecryptECH(t *testing.T) {
	c2s, s2c, keys := recordECH(t)
	// The wire carries the outer random only.
	wire := hex.EncodeToString(c2s[11:43])
	if bytes.Contains(keys, []byte(wire)) {
		t.Fatal("ECH not accepted: the key log names the outer random")
	}
	k, s, path := newTestCollector(t)
	// Another session's keys are in the index too.
	_, _, other := record(t, true, 0)
	if err := os.WriteFile(path, append(other, keys...), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range chunks("ech", c2s, s2c, 700) {
		k.Ingest(f)
	}
	if len(s.frames) != 3 || len(s.events) != 0 {
		t.Fatalf("frames %d events %+v", len(s.frames), s.events)
	}
	if k.ix.Len() != 1 {
		t.Fatalf("index holds %d sessions; the used one must go", k.ix.Len())
	}
}

// The ECH session's keys reach the file only after its first records.
func TestDecryptECHKeysLate(t *testing.T) {
	c2s, s2c, keys := recordECH(t)
	k, s, path := newTestCollector(t)
	fr := chunks("ech", c2s, s2c, 700)
	n := len(fr) / 2
	for _, f := range fr[:n] {
		k.Ingest(f)
	}
	if len(s.frames) != 0 {
		t.Fatal("decrypted without keys")
	}
	if err := os.WriteFile(path, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	k.ReadKeys()
	for _, f := range fr[n:] {
		k.Ingest(f)
	}
	if len(s.frames) != 3 || len(s.events) != 0 {
		t.Fatalf("frames %d events %+v", len(s.frames), s.events)
	}
}
