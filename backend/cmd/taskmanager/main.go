package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shadowofdoubt666/taskmanager/internal/api"
	"github.com/shadowofdoubt666/taskmanager/internal/auth"
	"github.com/shadowofdoubt666/taskmanager/internal/config"
	tmcrypto "github.com/shadowofdoubt666/taskmanager/internal/crypto"
	"github.com/shadowofdoubt666/taskmanager/internal/db"
	"github.com/shadowofdoubt666/taskmanager/internal/web"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	switch cmd {
	case "serve":
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "taskmanager: %v\n", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := runHealthcheck(); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
	case "backup":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: taskmanager backup <destination-path>")
			os.Exit(2)
		}
		if err := runBackup(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "backup failed: %v\n", err)
			os.Exit(1)
		}
	case "rekey":
		if err := runRekey(); err != nil {
			fmt.Fprintf(os.Stderr, "rekey failed: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (expected serve, healthcheck, backup, rekey)\n", cmd)
		os.Exit(2)
	}
}

func runServe() error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	cipher, err := tmcrypto.NewTaskCipher(cfg.DataEncryptionKey, cfg.DataEncryptionPrev)
	if err != nil {
		return fmt.Errorf("cipher: %w", err)
	}
	database, err := db.Open(cfg.DBPath, cfg.DBMaxSizeMB)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer func() { _ = database.Close() }()

	store := db.NewStore(database, cipher)
	oidc := auth.NewGoogleOIDC(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.OAuthRedirectURI(), cfg.SessionSecret)
	webHandler := web.NewHandler(cfg.BasePath)
	srvHandler := api.NewServer(cfg, store, oidc, webHandler, logger)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Background expired session reaper.
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				if n, err := store.CleanupExpiredSessions(cleanCtx); err == nil && n > 0 {
					logger.Info("expired_sessions_pruned", slog.Int64("count", n))
				}
				cancel()
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server_starting",
			slog.String("addr", cfg.ListenAddr),
			slog.String("base_path", cfg.BasePath),
			slog.Bool("allow_registration", cfg.AllowRegistration),
		)
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		logger.Info("server_shutting_down")
		return httpServer.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func runHealthcheck() error {
	addr := os.Getenv("APP_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func runBackup(destPath string) error {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "/data/tasks.db"
	}
	database, err := db.Open(dbPath, 0)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return database.Backup(ctx, destPath)
}

func runRekey() error {
	cfg, err := config.LoadForKeyOp()
	if err != nil {
		return err
	}
	if len(cfg.DataEncryptionPrev) == 0 {
		return errors.New("DATA_ENCRYPTION_KEY_OLD must be set for rekey")
	}
	cipher, err := tmcrypto.NewTaskCipher(cfg.DataEncryptionKey, cfg.DataEncryptionPrev)
	if err != nil {
		return err
	}
	database, err := db.Open(cfg.DBPath, 0)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()

	store := db.NewStore(database, cipher)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	total, rekeyed, err := store.RekeyAllTasks(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("rekey complete: scanned=%d rekeyed=%d\n", total, rekeyed)
	return nil
}
