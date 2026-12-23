package seal

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Recovery file: the store's private key sealed under a key
// derived from a recovery code that the app generates and shows once. With
// the code, the key is restored on a new Mac or after a Keychain reset.
// Without the code, the file is useless: each guess costs one Argon2id run.

// ErrRecoveryCode is returned when the code does not open the file.
var ErrRecoveryCode = errors.New("seal: wrong recovery code")

// Argon2id cost: about 0.3 s and 64 MiB per guess on a current Mac.
const (
	recoveryTime    = 3
	recoveryMemory  = 64 * 1024 // KiB
	recoveryThreads = 4
	// maxRecoveryMemory refuses a file that asks for more (a changed file
	// must not make the app allocate without bound).
	maxRecoveryMemory = 1024 * 1024
)

type recoveryFile struct {
	Version int    `json:"version"`
	KeyID   string `json:"key_id"`
	Pub     []byte `json:"pub"`
	KDF     string `json:"kdf"`
	Time    uint32 `json:"t"`
	Memory  uint32 `json:"m"`
	Threads uint8  `json:"p"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Sealed  []byte `json:"sealed"`
}

// NormalizeCode lowercases the code and joins its words with one space, so
// case and spacing do not matter when the user types it.
func NormalizeCode(code string) string {
	return strings.Join(strings.Fields(strings.ToLower(code)), " ")
}

func recoveryKey(code string, salt []byte, t, m uint32, p uint8) []byte {
	return argon2.IDKey([]byte(NormalizeCode(code)), salt, t, m, p, chacha20poly1305.KeySize)
}

// WriteRecovery seals priv under code and writes it to path (mode 0600,
// replaced atomically).
func WriteRecovery(path string, priv []byte, code string) error {
	if NormalizeCode(code) == "" {
		return errors.New("seal: empty recovery code")
	}
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return err
	}
	pub := p.PublicKey().Bytes()
	bk, err := NewBoxKey(pub)
	if err != nil {
		return err
	}
	f := recoveryFile{
		Version: 1, KeyID: bk.ID(), Pub: pub, KDF: "argon2id",
		Time: recoveryTime, Memory: recoveryMemory, Threads: recoveryThreads,
		Salt: make([]byte, 16), Nonce: make([]byte, chacha20poly1305.NonceSizeX),
	}
	if _, err := rand.Read(f.Salt); err != nil {
		return err
	}
	if _, err := rand.Read(f.Nonce); err != nil {
		return err
	}
	a, err := chacha20poly1305.NewX(recoveryKey(code, f.Salt, f.Time, f.Memory, f.Threads))
	if err != nil {
		return err
	}
	f.Sealed = a.Seal(nil, f.Nonce, priv, pub)
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".recovery-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(raw)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp.Name(), 0o600)
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// ReadRecovery opens the recovery file at path with code and returns the
// private key and its key id. A wrong code gives ErrRecoveryCode.
func ReadRecovery(path, code string) (priv []byte, keyID string, err error) {
	f, err := loadRecovery(path)
	if err != nil {
		return nil, "", err
	}
	a, err := chacha20poly1305.NewX(recoveryKey(code, f.Salt, f.Time, f.Memory, f.Threads))
	if err != nil {
		return nil, "", err
	}
	priv, err = a.Open(nil, f.Nonce, f.Sealed, f.Pub)
	if err != nil {
		return nil, "", ErrRecoveryCode
	}
	bk, err := NewBoxKey(f.Pub)
	if err != nil {
		return nil, "", err
	}
	if err := bk.Unlock(priv, 0); err != nil { // checks priv belongs to pub
		return nil, "", err
	}
	return priv, bk.ID(), nil
}

// RecoveryKeyID returns the key id a recovery file restores, without the code.
func RecoveryKeyID(path string) (string, error) {
	f, err := loadRecovery(path)
	if err != nil {
		return "", err
	}
	return f.KeyID, nil
}

func loadRecovery(path string) (*recoveryFile, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the store's own recovery file
	if err != nil {
		return nil, err
	}
	var f recoveryFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("seal: recovery file: %w", err)
	}
	switch {
	case f.Version != 1 || f.KDF != "argon2id":
		return nil, fmt.Errorf("seal: recovery file version %d / %q not supported", f.Version, f.KDF)
	case f.Time == 0 || f.Time > 10 || f.Memory < 8*1024 || f.Memory > maxRecoveryMemory || f.Threads == 0:
		return nil, errors.New("seal: recovery file has bad Argon2id parameters")
	case len(f.Salt) < 16 || len(f.Nonce) != chacha20poly1305.NonceSizeX || len(f.Pub) != 32:
		return nil, errors.New("seal: malformed recovery file")
	}
	return &f, nil
}
