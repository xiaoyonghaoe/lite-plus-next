package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/lite-plus/lite-plus-next/agent/internal/wsclient"
)

const agentVersion = "2.0.0-m1"

func main() {
	var (
		endpoint    = flag.String("endpoint", os.Getenv("LITE_AGENT_ENDPOINT"), "Panel WSS endpoint (e.g. wss://panel.example.com/api/agent/ws)")
		token       = flag.String("token", os.Getenv("LITE_AGENT_TOKEN"), "Agent Bearer token")
		dataDir     = flag.String("data-dir", envOr("AGENT_DATA_DIR", "/opt/lite-plus-agent"), "Agent state directory")
		showVersion = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("lite-agent %s\n", agentVersion)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if *endpoint == "" || *token == "" {
		logger.Error("both --endpoint and --token (or LITE_AGENT_ENDPOINT/LITE_AGENT_TOKEN) are required")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("lite-agent starting (non-root sandbox ready)", "version", agentVersion, "data_dir", *dataDir)
	client := wsclient.New(wsclient.Config{
		Endpoint:         *endpoint,
		BearerToken:      *token,
		CFAccessClientID: os.Getenv("CF_ACCESS_CLIENT_ID"),
		CFAccessSecret:   os.Getenv("CF_ACCESS_CLIENT_SECRET"),
		Logger:           logger,
	})
	if err := client.Run(ctx); err != nil && err != context.Canceled {
		logger.Error("lite-agent stopped with error", "err", err)
		os.Exit(1)
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
