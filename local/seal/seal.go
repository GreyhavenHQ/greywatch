// Package seal encrypts the local store's content columns:
// HTTP headers and bodies, conversation turns and system prompts. Metadata
// stays in clear so the desktop app can filter without the key.
//
// The store holds a Keyring: one active Key seals new data, and every key
// ever used stays available to open old rows (the key id is stored next to
// each blob). The local key is a random 256-bit key. The macOS
// Keychain holder implements the same Key interface.
package seal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// ErrLocked is returned by Open when the key is present but not unlocked
// (the user-presence check has not passed yet).
var ErrLocked = errors.New("seal: key is locked")

// ErrUnknownKey is returned when a blob names a key the keyring lacks.
var ErrUnknownKey = errors.New("seal: unknown key")

// Key seals and opens one blob. aad binds the blob to its row, so a blob
// moved to another row fails to open.
type Key interface {
	ID() string
	Seal(plain, aad []byte) ([]byte, error)
	Open(sealed, aad []byte) ([]byte, error)
}

const version byte = 1

// LocalKey is an XChaCha20-Poly1305 key held in memory.
type LocalKey struct {
	id   string
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
}

// NewLocalKey wraps a 32-byte key.
func NewLocalKey(raw []byte) (*LocalKey, error) {
	aead, err := chacha20poly1305.NewX(raw)
	if err != nil {
		return nil, err
	}
	// The id names the key without revealing it.
	sum := sha256.Sum256(append([]byte("greywatch-local-key-id\x00"), raw...))
	return &LocalKey{id: "local:" + hex.EncodeToString(sum[:8]), aead: aead}, nil
}

// ID is "local:<16 hex>".
func (k *LocalKey) ID() string { return k.id }

// Seal returns version || nonce || ciphertext.
func (k *LocalKey) Seal(plain, aad []byte) ([]byte, error) {
	out := make([]byte, 1+chacha20poly1305.NonceSizeX, 1+chacha20poly1305.NonceSizeX+len(plain)+chacha20poly1305.Overhead)
	out[0] = version
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, err
	}
	return k.aead.Seal(out, out[1:], plain, aad), nil
}

// Open reverses Seal.
func (k *LocalKey) Open(sealed, aad []byte) ([]byte, error) {
	if len(sealed) < 1+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || sealed[0] != version {
		return nil, errors.New("seal: malformed blob")
	}
	nonce := sealed[1 : 1+chacha20poly1305.NonceSizeX]
	return k.aead.Open(nil, nonce, sealed[1+chacha20poly1305.NonceSizeX:], aad)
}

// LoadOrCreateFileKey reads a 32-byte key from path, or creates one (mode
// 0600, parent 0700). It is the Linux local key and the test
// key. On Unix it refuses a key file that group or others can read.
func LoadOrCreateFileKey(path string) (*LocalKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path is the store's own key file
	if errors.Is(err, os.ErrNotExist) {
		raw = make([]byte, chacha20poly1305.KeySize)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // see above
		if err != nil {
			return nil, err
		}
		_, werr := f.Write(raw)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(path)
			return nil, werr
		}
		return NewLocalKey(raw)
	}
	if err != nil {
		return nil, err
	}
	{
		st, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("seal: key file %s is readable by others (mode %v)", path, st.Mode().Perm())
		}
	}
	if len(raw) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("seal: key file %s has %d bytes, want %d", path, len(raw), chacha20poly1305.KeySize)
	}
	return NewLocalKey(raw)
}

// Keyring holds the active key and every older key still needed to open
// existing rows.
type Keyring struct {
	mu     sync.RWMutex
	active Key
	byID   map[string]Key
	// resolve makes a key for an id the keyring has not seen (for example
	// an older key version after a restart). nil: unknown ids fail.
	resolve func(id string) Key
}

// SetResolver sets the fallback for unknown key ids.
func (r *Keyring) SetResolver(f func(id string) Key) {
	r.mu.Lock()
	r.resolve = f
	r.mu.Unlock()
}

// Active returns the sealing key.
func (r *Keyring) Active() Key {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active
}

// NewKeyring makes active the sealing key. More keys can be added for
// opening old data.
func NewKeyring(active Key, older ...Key) *Keyring {
	r := &Keyring{active: active, byID: map[string]Key{}}
	for _, k := range append([]Key{active}, older...) {
		if k != nil {
			r.byID[k.ID()] = k
		}
	}
	return r
}

// SetActive switches the sealing key and keeps the old one for opening.
func (r *Keyring) SetActive(k Key) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = k
	r.byID[k.ID()] = k
}

// Seal seals with the active key and returns the key id to store with the
// blob.
func (r *Keyring) Seal(plain, aad []byte) (keyID string, blob []byte, err error) {
	r.mu.RLock()
	k := r.active
	r.mu.RUnlock()
	if k == nil {
		return "", nil, errors.New("seal: no active key")
	}
	blob, err = k.Seal(plain, aad)
	return k.ID(), blob, err
}

// Open opens a blob sealed under keyID.
func (r *Keyring) Open(keyID string, blob, aad []byte) ([]byte, error) {
	r.mu.RLock()
	k, resolve := r.byID[keyID], r.resolve
	r.mu.RUnlock()
	if k == nil && resolve != nil {
		if k = resolve(keyID); k != nil {
			r.mu.Lock()
			r.byID[keyID] = k
			r.mu.Unlock()
		}
	}
	if k == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
	}
	return k.Open(blob, aad)
}
