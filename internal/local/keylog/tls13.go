package keylog

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// TLS 1.3 record protection (RFC 8446 §5.2).

type suite struct {
	keyLen int
	hash   func() hash.Hash
	aead   func(key []byte) (cipher.AEAD, error)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

var suites = map[uint16]suite{
	0x1301: {16, sha256.New, gcm},                  // TLS_AES_128_GCM_SHA256
	0x1302: {32, sha512.New384, gcm},               // TLS_AES_256_GCM_SHA384
	0x1303: {32, sha256.New, chacha20poly1305.New}, // TLS_CHACHA20_POLY1305_SHA256
}

// ErrUnsupported is a session this tier cannot decrypt (TLS 1.2, an
// unknown cipher suite).
var ErrUnsupported = errors.New("keylog: unsupported TLS session")

func expandLabel(h func() hash.Hash, secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.Expand(h, secret, info), out); err != nil {
		panic(err) // n is far below HKDF's limit
	}
	return out
}

// recordKey protects one direction under one traffic secret.
type recordKey struct {
	s      suite
	secret []byte
	aead   cipher.AEAD
	iv     []byte
	seq    uint64
}

func newRecordKey(s suite, secret []byte) (*recordKey, error) {
	a, err := s.aead(expandLabel(s.hash, secret, "key", s.keyLen))
	if err != nil {
		return nil, err
	}
	return &recordKey{s: s, secret: secret, aead: a, iv: expandLabel(s.hash, secret, "iv", 12)}, nil
}

// next is the key after a KeyUpdate (RFC 8446 §7.2).
func (k *recordKey) next() (*recordKey, error) {
	return newRecordKey(k.s, expandLabel(k.s.hash, k.secret, "traffic upd", k.s.hash().Size()))
}

// open decrypts one record (header = its 5-byte header) and returns the
// inner content type and content.
func (k *recordKey) open(header, body []byte) (byte, []byte, error) {
	nonce := make([]byte, 12)
	copy(nonce, k.iv)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], k.seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seq[i]
	}
	pt, err := k.aead.Open(nil, nonce, body, header)
	if err != nil {
		return 0, nil, fmt.Errorf("keylog: record %d: %w", k.seq, err)
	}
	k.seq++
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errors.New("keylog: record without content type")
	}
	return pt[i], pt[:i], nil
}
