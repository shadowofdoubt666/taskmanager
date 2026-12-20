package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	tmcrypto "github.com/shadowofdoubt666/taskmanager/internal/crypto"
)

const (
	SessionTTL            = 30 * 24 * time.Hour
	SessionRefreshWindow  = 24 * time.Hour
)

var (
	ErrNotFound           = errors.New("not found")
	ErrRegistrationClosed = errors.New("registration is currently disabled")
	ErrMaxUsersReached    = errors.New("maximum number of users reached")
	ErrTaskQuotaExceeded  = errors.New("maximum number of tasks reached")
)

type User struct {
	ID           string `json:"id"`
	GoogleSub    string `json:"-"`
	Email        string `json:"email"`
	DisplayName  string `json:"displayName"`
	TasksVersion int64  `json:"-"`
}

type SessionInfo struct {
	TokenHash  []byte
	User       User
	IsAPIToken bool
}

type Task struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Completed bool   `json:"completed"`
}

type Store struct {
	db     *DB
	cipher *tmcrypto.TaskCipher
	now    func() time.Time
}

func NewStore(d *DB, cipher *tmcrypto.TaskCipher) *Store {
	return &Store{
		db:     d,
		cipher: cipher,
		now:    time.Now,
	}
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.Ping(ctx)
}

func (s *Store) Backup(ctx context.Context, destPath string) error {
	return s.db.Backup(ctx, destPath)
}

func (s *Store) UpsertGoogleUser(
	ctx context.Context,
	googleSub, email, displayName string,
	allowRegistration, isAdmin bool,
	maxTotalUsers int,
) (user User, created bool, err error) {
	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return User{}, false, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	nowSec := s.now().Unix()
	err = tx.QueryRowContext(
		ctx,
		"SELECT id, google_sub, email, display_name, tasks_version FROM users WHERE google_sub = ?",
		googleSub,
	).Scan(&user.ID, &user.GoogleSub, &user.Email, &user.DisplayName, &user.TasksVersion)

	if err == nil {
		if displayName == "" {
			displayName = user.DisplayName
		}
		if _, err = tx.ExecContext(
			ctx,
			"UPDATE users SET email = ?, display_name = ?, updated_at = ? WHERE id = ?",
			email, displayName, nowSec, user.ID,
		); err != nil {
			return User{}, false, err
		}
		user.Email = email
		user.DisplayName = displayName
		if err = tx.Commit(); err != nil {
			return User{}, false, err
		}
		return user, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return User{}, false, err
	}

	// New user sign-up path.
	if !allowRegistration && !isAdmin {
		err = ErrRegistrationClosed
		return User{}, false, err
	}
	if err = s.db.CheckDiskCeiling(); err != nil {
		return User{}, false, err
	}

	var totalUsers int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(1) FROM users").Scan(&totalUsers); err != nil {
		return User{}, false, err
	}
	if totalUsers >= maxTotalUsers && !isAdmin {
		err = ErrMaxUsersReached
		return User{}, false, err
	}

	id, err := randomHexID()
	if err != nil {
		return User{}, false, err
	}
	if displayName == "" {
		displayName = email
	}

	if _, err = tx.ExecContext(
		ctx,
		`INSERT INTO users (id, google_sub, email, display_name, tasks_version, created_at, updated_at)
		 VALUES (?, ?, ?, ?, 1, ?, ?)`,
		id, googleSub, email, displayName, nowSec, nowSec,
	); err != nil {
		return User{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return User{}, false, err
	}
	return User{
		ID:           id,
		GoogleSub:    googleSub,
		Email:        email,
		DisplayName:  displayName,
		TasksVersion: 1,
	}, true, nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	var u User
	err := s.db.sql.QueryRowContext(
		ctx,
		"SELECT id, google_sub, email, display_name, tasks_version FROM users WHERE lower(email) = lower(?) LIMIT 1",
		email,
	).Scan(&u.ID, &u.GoogleSub, &u.Email, &u.DisplayName, &u.TasksVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) CreateSession(ctx context.Context, userID string, maxSessionsPerUser int) (rawToken string, tokenHash []byte, expiresAt time.Time, err error) {
	if err = s.db.CheckDiskCeiling(); err != nil {
		return "", nil, time.Time{}, err
	}

	rawBytes := make([]byte, 32)
	if _, err = rand.Read(rawBytes); err != nil {
		return "", nil, time.Time{}, err
	}
	rawToken = base64.RawURLEncoding.EncodeToString(rawBytes)
	sum := sha256.Sum256([]byte(rawToken))
	tokenHash = sum[:]

	now := s.now()
	nowSec := now.Unix()
	expiresAt = now.Add(SessionTTL)
	expSec := expiresAt.Unix()

	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	// Prune already expired sessions for this user first.
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?", userID, nowSec); err != nil {
		return "", nil, time.Time{}, err
	}

	if _, err = tx.ExecContext(
		ctx,
		"INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		tokenHash, userID, nowSec, nowSec, expSec,
	); err != nil {
		return "", nil, time.Time{}, err
	}

	// Enforce per-user active session ceiling (LRU eviction by last_seen_at, created_at).
	if maxSessionsPerUser > 0 {
		if _, err = tx.ExecContext(
			ctx,
			`DELETE FROM sessions
			 WHERE user_id = ?
			   AND token_hash NOT IN (
			       SELECT token_hash FROM sessions
			       WHERE user_id = ?
			       ORDER BY last_seen_at DESC, created_at DESC, rowid DESC
			       LIMIT ?
			   )`,
			userID, userID, maxSessionsPerUser,
		); err != nil {
			return "", nil, time.Time{}, err
		}
	}

	if err = tx.Commit(); err != nil {
		return "", nil, time.Time{}, err
	}
	return rawToken, tokenHash, expiresAt, nil
}

func (s *Store) GetSessionUser(ctx context.Context, rawToken string) (*SessionInfo, bool, error) {
	if rawToken == "" {
		return nil, false, nil
	}
	sum := sha256.Sum256([]byte(rawToken))
	tokenHash := sum[:]

	now := s.now()
	nowSec := now.Unix()

	var info SessionInfo
	info.TokenHash = tokenHash
	var lastSeen, expiresAt int64

	err := s.db.sql.QueryRowContext(
		ctx,
		`SELECT u.id, u.google_sub, u.email, u.display_name, u.tasks_version, s.last_seen_at, s.expires_at
		 FROM sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ?`,
		tokenHash,
	).Scan(
		&info.User.ID,
		&info.User.GoogleSub,
		&info.User.Email,
		&info.User.DisplayName,
		&info.User.TasksVersion,
		&lastSeen,
		&expiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if expiresAt <= nowSec {
		_, _ = s.db.sql.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = ?", tokenHash)
		return nil, false, nil
	}

	refreshed := false
	if nowSec-lastSeen >= int64(SessionRefreshWindow.Seconds()) {
		newExp := now.Add(SessionTTL).Unix()
		if _, err := s.db.sql.ExecContext(
			ctx,
			"UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?",
			nowSec, newExp, tokenHash,
		); err == nil {
			refreshed = true
		}
	}
	return &info, refreshed, nil
}

func (s *Store) DeleteSession(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(rawToken))
	_, err := s.db.sql.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = ?", sum[:])
	return err
}

func (s *Store) DeleteAllSessions(ctx context.Context, userID string) (int64, error) {
	res, err := s.db.sql.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	// Explicit deletes in addition to ON DELETE CASCADE for defense in depth.
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM tasks WHERE user_id = ?", userID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = ?", userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		err = ErrNotFound
		return err
	}
	return tx.Commit()
}

func (s *Store) CleanupExpiredSessions(ctx context.Context) (int64, error) {
	res, err := s.db.sql.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", s.now().Unix())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) GetTasksVersion(ctx context.Context, userID string) (int64, error) {
	var ver int64
	err := s.db.sql.QueryRowContext(ctx, "SELECT tasks_version FROM users WHERE id = ?", userID).Scan(&ver)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return ver, err
}

func (s *Store) ListTasks(ctx context.Context, userID string) (int64, []Task, error) {
	tx, err := s.db.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var version int64
	if err := tx.QueryRowContext(ctx, "SELECT tasks_version FROM users WHERE id = ?", userID).Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, ErrNotFound
		}
		return 0, nil, err
	}

	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, title_nonce, title_ciphertext, completed
		 FROM tasks
		 WHERE user_id = ?
		 ORDER BY
		   completed ASC,
		   CASE WHEN completed = 0 THEN created_at ELSE COALESCE(completed_at, created_at) END DESC,
		   rowid DESC`,
		userID,
	)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()

	tasks := make([]Task, 0)
	for rows.Next() {
		var (
			id         string
			nonce      []byte
			ciphertext []byte
			completed  int
		)
		if err := rows.Scan(&id, &nonce, &ciphertext, &completed); err != nil {
			return 0, nil, err
		}
		title, _, err := s.cipher.Decrypt(userID, id, nonce, ciphertext)
		if err != nil {
			return 0, nil, fmt.Errorf("decrypt task %s: %w", id, err)
		}
		tasks = append(tasks, Task{
			ID:        id,
			Title:     title,
			Completed: completed == 1,
		})
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	return version, tasks, nil
}

func (s *Store) CreateTask(ctx context.Context, userID, title string, maxTasksPerUser int) (Task, int64, error) {
	if err := s.db.CheckDiskCeiling(); err != nil {
		return Task{}, 0, err
	}

	taskID, err := randomHexID()
	if err != nil {
		return Task{}, 0, err
	}
	nonce, ciphertext, err := s.cipher.Encrypt(userID, taskID, title)
	if err != nil {
		return Task{}, 0, err
	}

	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return Task{}, 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(1) FROM tasks WHERE user_id = ?", userID).Scan(&count); err != nil {
		return Task{}, 0, err
	}
	if count >= maxTasksPerUser {
		err = ErrTaskQuotaExceeded
		return Task{}, 0, err
	}

	nowMs := s.now().UnixMilli()
	if _, err = tx.ExecContext(
		ctx,
		`INSERT INTO tasks (id, user_id, enc_version, title_nonce, title_ciphertext, completed, created_at, completed_at, updated_at)
		 VALUES (?, ?, 1, ?, ?, 0, ?, NULL, ?)`,
		taskID, userID, nonce, ciphertext, nowMs, nowMs,
	); err != nil {
		return Task{}, 0, err
	}

	version, err := bumpTasksVersion(ctx, tx, userID)
	if err != nil {
		return Task{}, 0, err
	}
	if err = tx.Commit(); err != nil {
		return Task{}, 0, err
	}
	return Task{
		ID:        taskID,
		Title:     title,
		Completed: false,
	}, version, nil
}

func (s *Store) UpdateTask(ctx context.Context, userID, taskID string, newTitle *string, newCompleted *bool) (Task, int64, error) {
	if err := s.db.CheckDiskCeiling(); err != nil {
		return Task{}, 0, err
	}

	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return Task{}, 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	var (
		nonce       []byte
		ciphertext  []byte
		completed   int
		completedAt sql.NullInt64
	)
	err = tx.QueryRowContext(
		ctx,
		`SELECT title_nonce, title_ciphertext, completed, completed_at
		 FROM tasks
		 WHERE id = ? AND user_id = ?`,
		taskID, userID,
	).Scan(&nonce, &ciphertext, &completed, &completedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
		return Task{}, 0, err
	}
	if err != nil {
		return Task{}, 0, err
	}

	currentTitle, usedPrev, err := s.cipher.Decrypt(userID, taskID, nonce, ciphertext)
	if err != nil {
		return Task{}, 0, fmt.Errorf("decrypt task %s: %w", taskID, err)
	}

	finalTitle := currentTitle
	reencrypt := usedPrev
	if newTitle != nil {
		finalTitle = *newTitle
		reencrypt = true
	}
	if reencrypt {
		nonce, ciphertext, err = s.cipher.Encrypt(userID, taskID, finalTitle)
		if err != nil {
			return Task{}, 0, err
		}
	}

	nowMs := s.now().UnixMilli()
	finalCompleted := completed == 1
	var finalCompletedAt any
	if completedAt.Valid {
		finalCompletedAt = completedAt.Int64
	}
	if newCompleted != nil {
		if *newCompleted && !finalCompleted {
			finalCompleted = true
			finalCompletedAt = nowMs
		} else if !*newCompleted && finalCompleted {
			finalCompleted = false
			finalCompletedAt = nil
		}
	}

	completedInt := 0
	if finalCompleted {
		completedInt = 1
	}

	if _, err = tx.ExecContext(
		ctx,
		`UPDATE tasks
		 SET enc_version = 1, title_nonce = ?, title_ciphertext = ?, completed = ?, completed_at = ?, updated_at = ?
		 WHERE id = ? AND user_id = ?`,
		nonce, ciphertext, completedInt, finalCompletedAt, nowMs, taskID, userID,
	); err != nil {
		return Task{}, 0, err
	}

	version, err := bumpTasksVersion(ctx, tx, userID)
	if err != nil {
		return Task{}, 0, err
	}
	if err = tx.Commit(); err != nil {
		return Task{}, 0, err
	}
	return Task{
		ID:        taskID,
		Title:     finalTitle,
		Completed: finalCompleted,
	}, version, nil
}

func (s *Store) DeleteTask(ctx context.Context, userID, taskID string) (int64, error) {
	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx, "DELETE FROM tasks WHERE id = ? AND user_id = ?", taskID, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		err = ErrNotFound
		return 0, err
	}

	version, err := bumpTasksVersion(ctx, tx, userID)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return version, nil
}

func (s *Store) ClearCompletedTasks(ctx context.Context, userID string) (deletedCount int64, version int64, err error) {
	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx, "DELETE FROM tasks WHERE user_id = ? AND completed = 1", userID)
	if err != nil {
		return 0, 0, err
	}
	deletedCount, _ = res.RowsAffected()

	if deletedCount > 0 {
		version, err = bumpTasksVersion(ctx, tx, userID)
		if err != nil {
			return 0, 0, err
		}
	} else {
		if err = tx.QueryRowContext(ctx, "SELECT tasks_version FROM users WHERE id = ?", userID).Scan(&version); err != nil {
			return 0, 0, err
		}
	}

	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return deletedCount, version, nil
}

// RekeyAllTasks re-encrypts every task row under the current primary key with fresh nonces.
func (s *Store) RekeyAllTasks(ctx context.Context) (total int, rekeyed int, err error) {
	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	type rowData struct {
		id         string
		userID     string
		nonce      []byte
		ciphertext []byte
	}
	rows, err := tx.QueryContext(ctx, "SELECT id, user_id, title_nonce, title_ciphertext FROM tasks")
	if err != nil {
		return 0, 0, err
	}
	var all []rowData
	for rows.Next() {
		var r rowData
		if err = rows.Scan(&r.id, &r.userID, &r.nonce, &r.ciphertext); err != nil {
			rows.Close()
			return 0, 0, err
		}
		all = append(all, r)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()

	for _, r := range all {
		total++
		pt, usedPrev, decErr := s.cipher.Decrypt(r.userID, r.id, r.nonce, r.ciphertext)
		if decErr != nil {
			err = fmt.Errorf("rekey decrypt task %s: %w", r.id, decErr)
			return total, rekeyed, err
		}
		if !usedPrev {
			continue
		}
		newNonce, newCT, encErr := s.cipher.Encrypt(r.userID, r.id, pt)
		if encErr != nil {
			err = encErr
			return total, rekeyed, err
		}
		if _, err = tx.ExecContext(
			ctx,
			"UPDATE tasks SET enc_version = 1, title_nonce = ?, title_ciphertext = ? WHERE id = ? AND user_id = ?",
			newNonce, newCT, r.id, r.userID,
		); err != nil {
			return total, rekeyed, err
		}
		rekeyed++
	}

	if err = tx.Commit(); err != nil {
		return total, rekeyed, err
	}
	return total, rekeyed, nil
}

func bumpTasksVersion(ctx context.Context, tx *sql.Tx, userID string) (int64, error) {
	var ver int64
	err := tx.QueryRowContext(
		ctx,
		"UPDATE users SET tasks_version = tasks_version + 1, updated_at = unixepoch() WHERE id = ? RETURNING tasks_version",
		userID,
	).Scan(&ver)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return ver, err
}

func randomHexID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
