package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrDBFull = errors.New("database storage ceiling reached")
)

type DB struct {
	sql       *sql.DB
	path      string
	maxSizeMB int64

	sizeMu        sync.Mutex
	lastSizeCheck time.Time
	lastSizeBytes int64
}

func Open(path string, maxSizeMB int64) (*DB, error) {
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	dsn := path
	if path != ":memory:" && !strings.Contains(path, "?") {
		dsn = path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	}

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite WAL works best with a single writer connection pool in pure-Go modernc.org/sqlite.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA synchronous = NORMAL",
	}
	if path != ":memory:" {
		pragmas = append([]string{"PRAGMA journal_mode = WAL"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := sqlDB.ExecContext(ctx, p); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	d := &DB{
		sql:       sqlDB,
		path:      path,
		maxSizeMB: maxSizeMB,
	}
	if err := d.migrate(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return d, nil
}

func (d *DB) Close() error {
	return d.sql.Close()
}

func (d *DB) Ping(ctx context.Context) error {
	var one int
	return d.sql.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

func (d *DB) CheckDiskCeiling() error {
	if d.maxSizeMB <= 0 || d.path == ":memory:" || strings.HasPrefix(d.path, "file:") {
		return nil
	}
	d.sizeMu.Lock()
	defer d.sizeMu.Unlock()

	now := time.Now()
	if now.Sub(d.lastSizeCheck) < 5*time.Second && d.lastSizeBytes > 0 {
		if d.lastSizeBytes >= d.maxSizeMB*1024*1024 {
			return ErrDBFull
		}
		return nil
	}

	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(d.path + suffix); err == nil {
			total += st.Size()
		}
	}
	d.lastSizeBytes = total
	d.lastSizeCheck = now
	if total >= d.maxSizeMB*1024*1024 {
		return ErrDBFull
	}
	return nil
}

// Backup performs a consistent online SQLite backup using VACUUM INTO.
func (d *DB) Backup(ctx context.Context, destPath string) error {
	destPath = strings.TrimSpace(destPath)
	if destPath == "" {
		return errors.New("backup destination path is required")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(destPath); err == nil {
		if err := os.Remove(destPath); err != nil {
			return err
		}
	}
	_, err := d.sql.ExecContext(ctx, "VACUUM INTO ?", destPath)
	return err
}
