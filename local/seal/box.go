package seal

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const boxVersion byte = 2

// BoxKey seals to an X25519 public key. The writer holds only
// the public key, so it seals without a prompt. Opening needs the private
// key, which the host keeps in the Keychain behind a user-presence check and
// hands over with Unlock for a short time.
//
// Blob: version(2) || ephemeral public key (32) || nonce (24) || ciphertext.
// The blob key is HKDF-SHA256(ECDH(eph, pub), salt = eph || pub).
type BoxKey struct {
	id  string
	pub *ecdh.PublicKey

	mu    sync.Mutex
	priv  *ecdh.PrivateKey
	until time.Time
	now   func() time.Time
}

// GenerateBox returns a new X25519 key pair (raw 32-byte keys).
func GenerateBox() (priv, pub []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicOf returns the X25519 public key of a raw private key.
func PublicOf(priv []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return p.PublicKey().Bytes(), nil
}

// NewBoxKey wraps a 32-byte X25519 public key. The key starts locked.
func NewBoxKey(pub []byte) (*BoxKey, error) {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("greywatch-local-box-id\x00"), pub...))
	return &BoxKey{id: "box:" + hex.EncodeToString(sum[:8]), pub: p, now: time.Now}, nil
}

// ID is "box:<16 hex>".
func (k *BoxKey) ID() string { return k.id }

// Unlock installs the private key for ttl. It fails when priv does not
// belong to this public key. The caller zeroes its copy of priv.
func (k *BoxKey) Unlock(priv []byte, ttl time.Duration) error {
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(p.PublicKey().Bytes(), k.pub.Bytes()) != 1 {
		return errors.New("seal: private key does not match the public key")
	}
	k.mu.Lock()
	k.priv, k.until = p, k.now().Add(ttl)
	k.mu.Unlock()
	return nil
}

// Lock drops the private key.
func (k *BoxKey) Lock() {
	k.mu.Lock()
	k.priv = nil
	k.mu.Unlock()
}

// Unlocked reports whether Open works now.
func (k *BoxKey) Unlocked() bool { return k.private() != nil }

func (k *BoxKey) private() *ecdh.PrivateKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.priv != nil && !k.now().Before(k.until) {
		k.priv = nil
	}
	return k.priv
}

func boxAEAD(shared, eph, pub []byte) (cipherAEAD, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	salt := append(append([]byte{}, eph...), pub...)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte("greywatch-local seal v2")), key); err != nil {
		return nil, err
	}
	return chacha20poly1305.NewX(key)
}

type cipherAEAD interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

const boxHeader = 1 + 32 + chacha20poly1305.NonceSizeX

// Seal never needs the private key.
func (k *BoxKey) Seal(plain, aad []byte) ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(k.pub)
	if err != nil {
		return nil, err
	}
	ephPub := eph.PublicKey().Bytes()
	a, err := boxAEAD(shared, ephPub, k.pub.Bytes())
	if err != nil {
		return nil, err
	}
	out := make([]byte, boxHeader, boxHeader+len(plain)+chacha20poly1305.Overhead)
	out[0] = boxVersion
	copy(out[1:33], ephPub)
	if _, err := rand.Read(out[33:boxHeader]); err != nil {
		return nil, err
	}
	return a.Seal(out, out[33:boxHeader], plain, aad), nil
}

// Open returns ErrLocked while the private key is not unlocked.
func (k *BoxKey) Open(sealed, aad []byte) ([]byte, error) {
	if len(sealed) < boxHeader+chacha20poly1305.Overhead || sealed[0] != boxVersion {
		return nil, errors.New("seal: malformed blob")
	}
	priv := k.private()
	if priv == nil {
		return nil, ErrLocked
	}
	eph, err := ecdh.X25519().NewPublicKey(sealed[1:33])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return nil, err
	}
	a, err := boxAEAD(shared, sealed[1:33], k.pub.Bytes())
	if err != nil {
		return nil, err
	}
	return a.Open(nil, sealed[33:boxHeader], sealed[boxHeader:], aad)
}
