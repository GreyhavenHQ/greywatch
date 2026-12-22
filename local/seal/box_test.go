package seal

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestBoxKey(t *testing.T) {
	priv, pub, err := GenerateBox()
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewBoxKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	k.now = func() time.Time { return now }
	r := NewKeyring(k)

	id, blob, err := r.Seal([]byte("secret body"), []byte("row1"))
	if err != nil || id != k.ID() {
		t.Fatalf("seal: %v %q", err, id)
	}
	if _, err := r.Open(id, blob, []byte("row1")); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked open: %v", err)
	}

	_, other, _ := GenerateBox()
	if err := k.Unlock(other, time.Minute); err == nil {
		t.Fatal("unlock with a foreign key passed")
	}
	if err := k.Unlock(priv, time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := r.Open(id, blob, []byte("row1"))
	if err != nil || !bytes.Equal(got, []byte("secret body")) {
		t.Fatalf("open: %v %q", err, got)
	}
	if _, err := r.Open(id, blob, []byte("row2")); err == nil {
		t.Fatal("open with another row's AAD passed")
	}
	blob[len(blob)-1] ^= 1
	if _, err := r.Open(id, blob, []byte("row1")); err == nil {
		t.Fatal("open of a changed blob passed")
	}

	now = now.Add(time.Minute)
	if k.Unlocked() {
		t.Fatal("still unlocked after the ttl")
	}
	_ = k.Unlock(priv, time.Minute)
	k.Lock()
	if k.Unlocked() {
		t.Fatal("still unlocked after Lock")
	}
}
