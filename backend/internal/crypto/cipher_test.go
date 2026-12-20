package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func randomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	c, err := NewTaskCipher(randomKey(t), nil)
	if err != nil {
		t.Fatalf("NewTaskCipher failed: %v", err)
	}

	titles := []string{
		"Buy milk",
		"Починить прокси и проверить бэкап 🚀",
		"A task with \"quotes\", 'apostrophes', <script>alert(1)</script>",
	}

	for _, want := range titles {
		nonce, ct, err := c.Encrypt("u1", "t1", want)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		if len(nonce) != NonceSize {
			t.Fatalf("expected nonce len %d, got %d", NonceSize, len(nonce))
		}
		if bytes.Contains(ct, []byte(want)) {
			t.Fatalf("ciphertext leaked plaintext %q", want)
		}
		got, usedPrev, err := c.Decrypt("u1", "t1", nonce, ct)
		if err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if usedPrev {
			t.Fatal("expected primary key, got prev")
		}
		if got != want {
			t.Fatalf("want %q, got %q", want, got)
		}
	}
}

func TestUniqueNoncesPerEncrypt(t *testing.T) {
	c, err := NewTaskCipher(randomKey(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	n1, ct1, err := c.Encrypt("u1", "t1", "same text")
	if err != nil {
		t.Fatal(err)
	}
	n2, ct2, err := c.Encrypt("u1", "t1", "same text")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(n1, n2) {
		t.Fatal("nonce was reused")
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("ciphertext should differ with random nonce")
	}
}

func TestAADPreventsCrossUserAndCrossTaskSwap(t *testing.T) {
	c, err := NewTaskCipher(randomKey(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, err := c.Encrypt("userA", "task1", "secret task")
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := c.Decrypt("userB", "task1", nonce, ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on user swap, got %v", err)
	}
	if _, _, err := c.Decrypt("userA", "task2", nonce, ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on task swap, got %v", err)
	}

	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xff
	if _, _, err := c.Decrypt("userA", "task1", nonce, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ciphertext, got %v", err)
	}
}

func TestKeyRotationFallback(t *testing.T) {
	oldKey := randomKey(t)
	newKey := randomKey(t)

	oldCipher, err := NewTaskCipher(oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, err := oldCipher.Encrypt("u1", "t1", "legacy task")
	if err != nil {
		t.Fatal(err)
	}

	rotatedCipher, err := NewTaskCipher(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	got, usedPrev, err := rotatedCipher.Decrypt("u1", "t1", nonce, ct)
	if err != nil {
		t.Fatalf("fallback decrypt failed: %v", err)
	}
	if !usedPrev {
		t.Fatal("expected usedPrev=true for old key ciphertext")
	}
	if got != "legacy task" {
		t.Fatalf("want %q, got %q", "legacy task", got)
	}
}

func TestInvalidKeyLengthRejected(t *testing.T) {
	if _, err := NewTaskCipher([]byte("short"), nil); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}
