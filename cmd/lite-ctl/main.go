package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const cliVersion = "2.0.0-m1"

func main() {
	var (
		serverURL = flag.String("server", envOr("LITE_SERVER", "http://127.0.0.1:8080"), "Panel base URL")
		token     = flag.String("token", os.Getenv("LITE_TOKEN"), "Scoped AI Bearer token (ai:read / ai:operate / ai:admin)")
		jsonOut   = flag.Bool("json", false, "Output machine-readable JSON")
		dryRun    = flag.Bool("dry-run", false, "Preview mutating operations without applying")
	)
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		printUsage()
		os.Exit(2)
	}

	switch args[0] {
	case "version":
		if *jsonOut {
			emitJSON(map[string]any{"version": cliVersion, "dry_run": *dryRun})
		} else {
			fmt.Printf("lite-ctl %s\n", cliVersion)
		}
	case "health":
		runGet(*serverURL, *token, "/api/v1/health", *jsonOut)
	case "auth":
		if len(args) >= 2 && args[1] == "whoami" {
			runGet(*serverURL, *token, "/api/v1/auth/me", *jsonOut)
		} else {
			printUsage()
			os.Exit(2)
		}
	default:
		printUsage()
		os.Exit(2)
	}
}

func runGet(serverURL, token, path string, jsonOut bool) {
	base := strings.TrimRight(serverURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		fatalError(jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	req.Header.Set("X-Lite-Client", "lite-ctl/"+cliVersion)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fatalError(jsonOut, apierr.Internal("request failed: "+err.Error()))
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var apiErr apierr.Error
		if err := json.Unmarshal(body, &apiErr); err == nil && apiErr.Code != "" {
			fatalError(jsonOut, &apiErr)
		}
		fatalError(jsonOut, apierr.New(resp.StatusCode, apierr.CodeInternalError, strings.TrimSpace(string(body))))
	}

	if jsonOut {
		fmt.Println(string(body))
		return
	}
	var pretty map[string]any
	if err := json.Unmarshal(body, &pretty); err == nil {
		b, _ := json.MarshalIndent(pretty, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println(string(body))
}

func emitJSON(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func fatalError(jsonOut bool, err *apierr.Error) {
	if jsonOut {
		b, _ := json.Marshal(err)
		fmt.Fprintln(os.Stderr, string(b))
	} else {
		fmt.Fprintf(os.Stderr, "error: %s\n", err.Error())
		if err.Suggestion != "" {
			fmt.Fprintf(os.Stderr, "suggestion: %s\n", err.Suggestion)
		}
	}
	os.Exit(1)
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: lite-ctl [--server URL] [--token TOKEN] [--json] [--dry-run] <command>")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  version       Show CLI version")
	fmt.Fprintln(os.Stderr, "  health        Query panel /api/v1/health")
	fmt.Fprintln(os.Stderr, "  auth whoami   Inspect current token/admin identity via /api/v1/auth/me")
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
