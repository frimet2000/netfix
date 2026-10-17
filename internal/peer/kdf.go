package peer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DeriveKey turns the shared pairing secret into a 32-byte AES key. Both
// ends must derive the same key without an extra round-trip, so the
// derivation depends only on the shared secret (node IDs are accepted for
// signature stability but not mixed in — the peer that dials may not know
// the remote node ID yet).
func DeriveKey(secret string, nodeA, nodeB string) []byte {
	if secret == "" {
		return nil // plaintext mode (development)
	}
	_ = nodeA
	_ = nodeB
	r := hkdf.New(sha256.New, []byte(secret), []byte("netfix-v1"), []byte("netfix-peer-v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil
	}
	return key
}

func seal(key []byte, plain []byte) []byte {
	if len(key) == 0 {
		return plain
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return plain
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return plain
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return plain
	}
	// [nonce][ciphertext+tag]
	return gcm.Seal(nonce, nonce, plain, nil)
}

func unseal(key []byte, data []byte) ([]byte, error) {
	if len(key) == 0 {
		return data, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, data[:ns], data[ns:], nil)
}