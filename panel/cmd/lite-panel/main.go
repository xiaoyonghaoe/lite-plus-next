package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/app"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/tlsutil"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.LoadFromEnv()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	inst, err := app.BuildServer(ctx, app.Options{
		Config:   cfg,
		Logger:   logger,
		PanelURL: os.Getenv("LITE_PANEL_URL"),
	})
	if err != nil {
		logger.Error("failed to assemble lite-panel", "err", err)
		os.Exit(1)
	}
	defer inst.Shutdown()

	inst.Start(ctx)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           inst.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var redirectServer *http.Server
	if cfg.TLSEnabled {
		tlsMgr, err := tlsutil.NewManager(ctx, tlsutil.Options{
			Config: cfg,
			DB:     inst.Store.DB,
			Keys:   inst.KeyRing,
			Logger: logger,
		})
		if err != nil {
			logger.Error("failed to initialize panel TLS manager", "err", err)
			os.Exit(1)
		}
		tlsMgr.StartAutoReload(ctx)
		httpServer.TLSConfig = tlsMgr.TLSConfig()

		if cfg.HTTPRedirectAddr != "" {
			acmeWebroot := filepath.Join(cfg.DataDir, "acme-webroot")
			_ = os.MkdirAll(filepath.Join(acmeWebroot, ".well-known", "acme-challenge"), 0o755)
			redirectServer = &http.Server{
				Addr:              cfg.HTTPRedirectAddr,
				Handler:           tlsutil.NewHTTPRedirectHandler(cfg.ListenAddr, acmeWebroot),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       15 * time.Second,
				WriteTimeout:      15 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			go func() {
				logger.Info("http redirect & acme webroot server starting", "addr", cfg.HTTPRedirectAddr, "target", cfg.ListenAddr)
				if err := redirectServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Warn("http redirect server exited", "addr", cfg.HTTPRedirectAddr, "err", err)
				}
			}()
		}
	}

	go func() {
		<-ctx.Done()
		inst.Ops.SetPanelShuttingDown(true)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if redirectServer != nil {
			_ = redirectServer.Shutdown(shutdownCtx)
		}
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	if cfg.TLSEnabled {
		logger.Info("lite-panel starting (HTTPS/WSS)", "url", cfg.StartupURL(), "addr", cfg.ListenAddr, "domain", cfg.TLSDomain, "public_ip", cfg.TLSPublicIP, "db", cfg.DBPath, "version", api.Version)
		if err := httpServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("https server exited with error", "err", err)
			os.Exit(1)
		}
		return
	}

	logger.Info("lite-panel starting (local loopback HTTP)", "url", cfg.StartupURL(), "addr", cfg.ListenAddr, "db", cfg.DBPath, "version", api.Version)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("http server exited with error", "err", err)
		os.Exit(1)
	}
}
