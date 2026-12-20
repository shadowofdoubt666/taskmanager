package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	KeySize   = 32
	NonceSize = 12
)

var (
	ErrInvalidKeySize = errors.New("encryption key must be exactly 32 bytes")
	ErrDecryptFailed  = errors.New("decryption or authentication failed")
)

// TaskCipher encrypts and authenticates task titles using AES-256-GCM
// with per-row 96-bit random nonces and AAD bound to (userID, taskID).
type TaskCipher struct {
	primary cipher.AEAD
	prev    cipher.AEAD
}

func NewTaskCipher(primaryKey, prevKey []byte) (*TaskCipher, error) {
	p, err := newGCM(primaryKey)
	if err != nil {
		return nil, err
	}
	var prev cipher.AEAD
	if len(prevKey) > 0 {
		prev, err = newGCM(prevKey)
		if err != nil {
			return nil, fmt.Errorf("previous key: %w", err)
		}
	}
	return &TaskCipher{
		primary: p,
		prev:    prev,
	}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func taskAAD(userID, taskID string) []byte {
	return []byte("taskmanager:v1:task:" + userID + ":" + taskID)
}

// Encrypt seals plaintext under the primary AES-256-GCM key using a fresh random nonce
// and AAD bound to userID and taskID.
func (tc *TaskCipher) Encrypt(userID, taskID, plaintext string) (nonce []byte, ciphertext []byte, err error) {
	if userID == "" || taskID == "" {
		return nil, nil, errors.New("userID and taskID are required for AAD")
	}
	nonce = make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	aad := taskAAD(userID, taskID)
	ciphertext = tc.primary.Seal(nil, nonce, []byte(plaintext), aad)
	return nonce, ciphertext, nil
}

// Decrypt authenticates and decrypts ciphertext using primaryKey, falling back to
// prevKey if configured (for seamless key rotation).
func (tc *TaskCipher) Decrypt(userID, taskID string, nonce, ciphertext []byte) (string, bool, error) {
	if userID == "" || taskID == "" || len(nonce) != NonceSize || len(ciphertext) < tc.primary.Overhead() {
		return "", false, ErrDecryptFailed
	}
	aad := taskAAD(userID, taskID)
	if pt, err := tc.primary.Open(nil, nonce, ciphertext, aad); err == nil {
		return string(pt), false, nil
	}
	if tc.prev != nil {
		if pt, err := tc.prev.Open(nil, nonce, ciphertext, aad); err == nil {
			return string(pt), true, nil
		}
	}
	return "", false, ErrDecryptFailed
}
