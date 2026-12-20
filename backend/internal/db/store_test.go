package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	tmcrypto "github.com/shadowofdoubt666/taskmanager/internal/crypto"
)

func newTestStore(t *testing.T) (*Store, *DB, []byte) {
	t.Helper()
	key := make([]byte, tmcrypto.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := tmcrypto.NewTaskCipher(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Open(filepath.Join(t.TempDir(), "tasks.db"), 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return NewStore(d, cipher), d, key
}

func TestEncryptedAtRestAndCRUD(t *testing.T) {
	store, d, _ := newTestStore(t)
	ctx := context.Background()

	u, created, err := store.UpsertGoogleUser(ctx, "sub-1", "alice@example.com", "Alice", true, false, 100)
	if err != nil || !created {
		t.Fatalf("UpsertGoogleUser failed: err=%v created=%v", err, created)
	}

	secretTitle := "Top Secret Launch Codes 99421"
	task1, v2, err := store.CreateTask(ctx, u.ID, secretTitle, 500)
	if err != nil {
		t.Fatalf("CreateTask failed: %v", err)
	}
	if v2 != 2 || task1.Title != secretTitle || task1.Completed {
		t.Fatalf("unexpected task1=%+v v=%d", task1, v2)
	}

	// Verify raw SQLite ciphertext does not contain plaintext.
	var rawCT []byte
	if err := d.sql.QueryRowContext(ctx, "SELECT title_ciphertext FROM tasks WHERE id = ?", task1.ID).Scan(&rawCT); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawCT, []byte("Launch Codes")) {
		t.Fatal("plaintext leaked into SQLite column")
	}

	// Second task should appear first (newest on top).
	time.Sleep(2 * time.Millisecond)
	task2, v3, err := store.CreateTask(ctx, u.ID, "Second task", 500)
	if err != nil {
		t.Fatal(err)
	}
	if v3 != 3 {
		t.Fatalf("expected version 3, got %d", v3)
	}

	ver, list, err := store.ListTasks(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ver != 3 || len(list) != 2 || list[0].ID != task2.ID || list[1].ID != task1.ID {
		t.Fatalf("unexpected list order: ver=%d list=%+v", ver, list)
	}

	// Complete task2 and edit title.
	done := true
	edited := "Second task edited"
	updated, v4, err := store.UpdateTask(ctx, u.ID, task2.ID, &edited, &done)
	if err != nil {
		t.Fatal(err)
	}
	if v4 != 4 || !updated.Completed || updated.Title != edited {
		t.Fatalf("unexpected updated task: %+v v=%d", updated, v4)
	}

	// Active tasks come before completed tasks.
	_, list, err = store.ListTasks(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if list[0].ID != task1.ID || list[0].Completed || list[1].ID != task2.ID || !list[1].Completed {
		t.Fatalf("expected active first then completed: %+v", list)
	}

	// Clear completed.
	cleared, v5, err := store.ClearCompletedTasks(ctx, u.ID)
	if err != nil || cleared != 1 || v5 != 5 {
		t.Fatalf("ClearCompletedTasks: cleared=%d v=%d err=%v", cleared, v5, err)
	}

	// Delete remaining task.
	v6, err := store.DeleteTask(ctx, u.ID, task1.ID)
	if err != nil || v6 != 6 {
		t.Fatalf("DeleteTask: v=%d err=%v", v6, err)
	}
}

func TestIDORIsolationAndQuotas(t *testing.T) {
	store, _, _ := newTestStore(t)
	ctx := context.Background()

	u1, _, err := store.UpsertGoogleUser(ctx, "sub-a", "a@example.com", "A", true, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	u2, _, err := store.UpsertGoogleUser(ctx, "sub-b", "b@example.com", "B", true, false, 100)
	if err != nil {
		t.Fatal(err)
	}

	task, _, err := store.CreateTask(ctx, u1.ID, "User A task", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateTask(ctx, u1.ID, "User A task 2", 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateTask(ctx, u1.ID, "Over quota", 2); !errors.Is(err, ErrTaskQuotaExceeded) {
		t.Fatalf("expected ErrTaskQuotaExceeded, got %v", err)
	}

	// User B cannot update or delete User A's task.
	done := true
	if _, _, err := store.UpdateTask(ctx, u2.ID, task.ID, nil, &done); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-user update, got %v", err)
	}
	if _, err := store.DeleteTask(ctx, u2.ID, task.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-user delete, got %v", err)
	}
}

func TestSessionsEvictionLogoutAllAndDeleteUser(t *testing.T) {
	store, _, _ := newTestStore(t)
	ctx := context.Background()

	u, _, err := store.UpsertGoogleUser(ctx, "sub-s", "s@example.com", "S", true, false, 100)
	if err != nil {
		t.Fatal(err)
	}

	var tokens []string
	base := time.Now()
	for i := 0; i < 4; i++ {
		store.now = func() time.Time { return base.Add(time.Duration(i) * time.Second) }
		tok, _, _, err := store.CreateSession(ctx, u.ID, 2)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, tok)
	}
	store.now = func() time.Time { return base.Add(10 * time.Second) }

	// Oldest two sessions must be evicted; newest two must remain valid.
	for i := 0; i < 2; i++ {
		info, _, err := store.GetSessionUser(ctx, tokens[i])
		if err != nil || info != nil {
			t.Fatalf("expected session %d to be evicted, got info=%+v err=%v", i, info, err)
		}
	}
	for i := 2; i < 4; i++ {
		info, _, err := store.GetSessionUser(ctx, tokens[i])
		if err != nil || info == nil || info.User.ID != u.ID {
			t.Fatalf("expected session %d to be valid, got info=%+v err=%v", i, info, err)
		}
	}

	// Logout all revokes remaining sessions.
	revoked, err := store.DeleteAllSessions(ctx, u.ID)
	if err != nil || revoked != 2 {
		t.Fatalf("expected 2 revoked sessions, got %d err=%v", revoked, err)
	}

	// Create task + session then delete user -> everything cascades cleanly.
	if _, _, err := store.CreateTask(ctx, u.ID, "to be wiped", 10); err != nil {
		t.Fatal(err)
	}
	tok, _, _, err := store.CreateSession(ctx, u.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	info, _, err := store.GetSessionUser(ctx, tok)
	if err != nil || info != nil {
		t.Fatalf("expected session gone after DeleteUser, got %+v err=%v", info, err)
	}
}

func TestRekeyAndBackup(t *testing.T) {
	store, d, oldKey := newTestStore(t)
	ctx := context.Background()

	u, _, err := store.UpsertGoogleUser(ctx, "sub-r", "r@example.com", "R", true, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateTask(ctx, u.ID, "rotate me", 10); err != nil {
		t.Fatal(err)
	}

	newKey := make([]byte, tmcrypto.KeySize)
	if _, err := rand.Read(newKey); err != nil {
		t.Fatal(err)
	}
	rotCipher, err := tmcrypto.NewTaskCipher(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	rotStore := NewStore(d, rotCipher)
	total, rekeyed, err := rotStore.RekeyAllTasks(ctx)
	if err != nil || total != 1 || rekeyed != 1 {
		t.Fatalf("RekeyAllTasks: total=%d rekeyed=%d err=%v", total, rekeyed, err)
	}

	// Now open with ONLY newKey (no oldKey) and confirm task decrypts cleanly.
	newOnlyCipher, err := tmcrypto.NewTaskCipher(newKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	newOnlyStore := NewStore(d, newOnlyCipher)
	_, tasks, err := newOnlyStore.ListTasks(ctx, u.ID)
	if err != nil || len(tasks) != 1 || tasks[0].Title != "rotate me" {
		t.Fatalf("ListTasks after rekey failed: tasks=%+v err=%v", tasks, err)
	}

	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := newOnlyStore.Backup(ctx, backupPath); err != nil {
		t.Fatalf("Backup failed: %v", err)
	}
}
