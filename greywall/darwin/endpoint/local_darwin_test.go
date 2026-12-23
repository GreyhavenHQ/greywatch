package main

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// testPrivs holds each test store's private key (the Keychain's part).
var testPrivs = map[string][]byte{}

// startTestLocal opens a local store in a temp dir for the test.
func startTestLocal(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	priv, pub, err := seal.GenerateBox()
	if err != nil {
		t.Fatal(err)
	}
	testPrivs[dir] = priv
	if err := startLocal(filepath.Join(dir, "local"), pub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(endpoint_local_stop)
	return dir
}

// readLocal flushes the writer and reopens the store read-side.
func readLocal(t *testing.T, dir string) *store.Store {
	t.Helper()
	endpoint_local_stop()
	priv := testPrivs[dir]
	k, err := seal.NewBoxKey(publicOf(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Unlock(priv, time.Hour); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "local"), store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func publicOf(t *testing.T, priv []byte) []byte {
	t.Helper()
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return p.PublicKey().Bytes()
}

func TestStartLocalRejectsBadKey(t *testing.T) {
	if err := startLocal(filepath.Join(t.TempDir(), "local"), []byte("short")); err == nil {
		endpoint_local_stop()
		t.Fatal("started with a bad public key")
	}
}

func TestUnlockLocal(t *testing.T) {
	priv, pub, _ := seal.GenerateBox()
	k, _ := seal.NewBoxKey(pub)
	lockLocal(k)()
	endpoint_set_local_unlock_cb(nil)
	if err := unlockLocal(k)(context.Background()); err == nil {
		t.Fatal("unlocked with no handler")
	}
	t.Cleanup(lockLocal(k))

	reply, _ := json.Marshal(map[string]any{"local": priv})
	if err := installUnlock(k, reply, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !k.Unlocked() || !isUnlocked() {
		t.Fatal("unlock")
	}
	if err := unlockLocal(k)(context.Background()); err != nil {
		t.Fatalf("already unlocked: %v", err)
	}
	lockLocal(k)()
	if k.Unlocked() || isUnlocked() {
		t.Fatal("lock")
	}

	// A wrong local key is refused.
	_, other, _ := seal.GenerateBox()
	bad, _ := json.Marshal(map[string]any{"local": other})
	if err := installUnlock(k, bad, time.Now()); err == nil || isUnlocked() {
		t.Fatal("foreign key accepted")
	}
}

// A lock racing an unlock install never leaves the key locked
// while isUnlocked() reports true.
func TestLockRacesUnlock(t *testing.T) {
	priv, pub, _ := seal.GenerateBox()
	k, _ := seal.NewBoxKey(pub)
	t.Cleanup(lockLocal(k))
	reply, _ := json.Marshal(map[string]any{"local": priv})
	for i := 0; i < 500; i++ {
		done := make(chan struct{})
		go func() { _ = installUnlock(k, reply, time.Now()); close(done) }()
		lockLocal(k)()
		<-done
		if isUnlocked() && !k.Unlocked() {
			t.Fatalf("iteration %d: isUnlocked with the key locked", i)
		}
		lockLocal(k)()
	}
}

// taggedNet is a net frame with a local tag.
func taggedNet(domain string) []byte {
	b, _ := json.Marshal(taggedNetFrame(domain))
	return append(b, '\n')
}

func taggedNetFrame(domain string) endpointwire.NetEventFrame {
	return endpointwire.NetEventFrame{
		TS: time.Now().UnixMilli(), Kind: "net", SessionID: "uuid:2:0",
		Payload: endpointwire.NetEventPayload{DestIP: "1.1.1.1", DestPort: 443, Domain: domain, Protocol: "tcp", Result: "observe"},
		Local:   &endpointwire.LocalTag{Profile: "default", Exe: "com.example.editor"},
	}
}

// Audit events drained from an extension reach the store's counters.
func TestAuditIngest(t *testing.T) {
	dir := startTestLocal(t)
	ingestAudit([]byte(`{"ts":` + strconv.FormatInt(time.Now().UnixMilli(), 10) + `,"reason":"es_dropped","count":40}
not json
{"ts":` + strconv.FormatInt(time.Now().UnixMilli(), 10) + `,"reason":"no_ca","host":"api.anthropic.com"}
`))
	st := readLocal(t, dir)
	counts, err := st.AuditCounts(store.Query{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, c := range counts {
		got[c.Reason] = c.N
	}
	if got["es_dropped"] != 40 || got["no_ca"] != 1 {
		t.Fatalf("counts = %v", got)
	}
}

// A newly learned bypass (code 1) reported by the NE is persisted for the
// next local-layer push; a plain hit (code 0) is not.
func TestLearnedBypassPersisted(t *testing.T) {
	dir := startTestLocal(t)
	now := strconv.FormatInt(time.Now().UnixMilli(), 10)
	ingestAudit([]byte(`{"ts":` + now + `,"reason":"bypass_learned","code":1,"exe":"com.app","host":"api.pinned.com","detail":"learned: client_alert"}
{"ts":` + now + `,"reason":"bypass_learned","code":1,"exe":"/py","host":"api.vars.com","detail":"learned: ca_untrusted (with the certificate variables)"}
{"ts":` + now + `,"reason":"bypass_learned","exe":"com.app","host":"hit.only.com"}
`))
	b, err := os.ReadFile(filepath.Join(dir, "local", "learned-bypass.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 2 {
		t.Fatalf("learned file = %s, %v", b, err)
	}
	for _, e := range got { // in any order
		if v := e["host"] == "api.vars.com"; v != (e["vars"] == true) || v != (e["reason"] == "ca_untrusted") {
			t.Fatalf("learned file = %s", b)
		}
	}
}

func TestRetireRecovery(t *testing.T) {
	dir := t.TempDir()
	if err := retireRecovery(dir); err != nil {
		t.Fatalf("no file: %v", err)
	}
	priv, pub, _ := seal.GenerateBox()
	if err := seal.WriteRecovery(recoveryPath(dir), priv, "a b c"); err != nil {
		t.Fatal(err)
	}
	if err := retireRecovery(dir); err != nil {
		t.Fatal(err)
	}
	k, _ := seal.NewBoxKey(pub)
	old := filepath.Join(dir, "recovery-"+strings.ReplaceAll(k.ID(), ":", "-")+".json")
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("retired file: %v", err)
	}
	if _, err := os.Stat(recoveryPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("current file still there: %v", err)
	}
}

// Frames are stored locally, nothing errors.
func TestLocalModeStores(t *testing.T) {
	localOnly(t)

	dir := startTestLocal(t)
	if err := ingestNetEvents(taggedNet("example.com")); err != nil {
		t.Fatal(err)
	}
	st := readLocal(t, dir)
	evs, _, err := st.Net(store.Query{})
	if err != nil || len(evs) != 1 || evs[0].Domain != "example.com" || evs[0].Profile != "default" {
		t.Fatalf("local rows = %+v, %v", evs, err)
	}
}

// A frame tagged with another user's uid never lands in this
// user's store; this user's (or an untagged / uid-less) frame does.
func TestOtherUsersFramesNotStored(t *testing.T) {
	localOnly(t)

	dir := startTestLocal(t)
	withUID := func(domain string, uid uint32) []byte {
		var f endpointwire.NetEventFrame
		_ = json.Unmarshal(taggedNet(domain), &f)
		f.Local.UID = uid
		b, _ := json.Marshal(f)
		return append(b, '\n')
	}
	batch := append(append(withUID("mine.example", selfUID), withUID("other.example", selfUID+1)...), taggedNet("old-ne.example")...)
	if err := ingestNetEvents(batch); err != nil {
		t.Fatal(err)
	}
	st := readLocal(t, dir)
	evs, _, _ := st.Net(store.Query{})
	got := map[string]bool{}
	for _, e := range evs {
		got[e.Domain] = true
	}
	if len(evs) != 2 || !got["mine.example"] || !got["old-ne.example"] || got["other.example"] {
		t.Fatalf("local rows = %+v", evs)
	}
}

// Frames drained while the store is closed are counted, and the
// count is audited when the store opens.
func TestClosedStoreDropsAudited(t *testing.T) {
	localOnly(t)
	closedDrops.Store(0)

	if err := ingestNetEvents(append(taggedNet("a.example"), taggedNet("b.example")...)); err != nil {
		t.Fatal(err)
	}
	ingestAudit([]byte(`{"ts":1,"reason":"no_ca"}` + "\n"))
	if n := closedDrops.Load(); n != 3 {
		t.Fatalf("counted %d, want 3", n)
	}
	dir := startTestLocal(t)
	st := readLocal(t, dir)
	counts, err := st.AuditCounts(store.Query{})
	if err != nil {
		t.Fatal(err)
	}
	var got int64
	for _, c := range counts {
		if c.Reason == "write_failed" {
			got = c.N
		}
	}
	if got != 3 || closedDrops.Load() != 0 {
		t.Fatalf("write_failed = %d (counts %+v), left %d", got, counts, closedDrops.Load())
	}
}

// fs in local mode: the batch is accepted (so the extension gets its ack),
// stored, and a redelivery of the same batch is not stored twice.
func TestFsLocalModeAcksAndDedupes(t *testing.T) {
	localOnly(t)

	dir := startTestLocal(t)
	hdr, _ := json.Marshal(drainHeader{DrainID: 7, Incarnation: "inc-1"})
	fr := endpointwire.FsEventFrame{
		TS: time.Now().UnixMilli(), Kind: "fs", SessionID: "uuid:3:0",
		Payload: endpointwire.FsEventPayload{Path: "/Users/dev/a.txt", Op: "write", Result: "observe"},
		Local:   &endpointwire.LocalTag{Profile: "default"},
	}
	line, _ := json.Marshal(fr)
	batch := append(append(hdr, '\n'), append(line, '\n')...)
	for i := 0; i < 2; i++ {
		if err := ingestFsEvents(batch); err != nil {
			t.Fatalf("ingest %d: %v", i, err)
		}
	}
	st := readLocal(t, dir)
	evs, _, _ := st.Fs(store.Query{})
	if len(evs) != 1 || evs[0].Path != "/Users/dev/a.txt" {
		t.Fatalf("fs rows = %+v (redelivery stored twice?)", evs)
	}
}
