package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.LoadFromEnv()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	masterKey, err := crypto.LoadOrGenerateMasterKey(cfg.MasterKeyFile, cfg.MasterKeyHex)
	if err != nil {
		logger.Error("failed to initialize master key", "err", err)
		os.Exit(1)
	}
	keyRing, err := crypto.NewKeyRing(masterKey)
	if err != nil {
		logger.Error("failed to create keyring", "err", err)
		os.Exit(1)
	}

	store, err := db.Open(ctx, cfg.DBPath)
	if err != nil {
		logger.Error("failed to open sqlite database", "path", cfg.DBPath, "err", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, keyRing, cfg)
	hub := ws.NewHub(store.DB, keyRing, logger)
	srv := api.NewServer(cfg, authSvc, auditSvc, hub)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	logger.Info("lite-panel starting", "addr", cfg.ListenAddr, "db", cfg.DBPath, "version", api.Version)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("http server exited with error", "err", err)
		os.Exit(1)
	}
}
