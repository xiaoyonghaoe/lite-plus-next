package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/pkg/migrate"
	"github.com/lite-plus/lite-plus-next/panel/pkg/seed"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const cliVersion = "3.0.0"

type globalOpts struct {
	serverURL      string
	token          string
	caCert         string
	insecureTLS    bool
	jsonOut        bool
	jsonFile       string
	dryRun         bool
	idempotencyKey string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, rest, err := extractGlobalFlags(args)
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	if len(rest) == 0 {
		printUsage(stderr)
		return 2
	}

	client, err := buildHTTPClient(opts)
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	switch rest[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0

	case "version":
		if opts.jsonOut {
			return writeJSON(stdout, map[string]any{"version": cliVersion})
		}
		fmt.Fprintf(stdout, "lite-ctl %s\n", cliVersion)
		return 0

	case "health":
		return doRequest(client, opts, http.MethodGet, "/api/v1/health", nil, stdout, stderr)

	case "auth":
		if len(rest) >= 2 && rest[1] == "whoami" {
			return doRequest(client, opts, http.MethodGet, "/api/v1/auth/me", nil, stdout, stderr)
		}
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl auth whoami"))

	case "servers":
		return cmdServers(client, opts, rest[1:], stdout, stderr)

	case "inbounds", "inbound":
		return cmdInbounds(client, opts, rest[1:], stdin, stdout, stderr)

	case "outbounds", "outbound":
		return cmdOutbounds(client, opts, rest[1:], stdin, stdout, stderr)

	case "routes", "route":
		return cmdRoutes(client, opts, rest[1:], stdin, stdout, stderr)

	case "users", "user":
		return cmdUsers(client, opts, rest[1:], stdin, stdout, stderr)

	case "stats":
		return cmdStats(client, opts, rest[1:], stdout, stderr)

	case "billing":
		return cmdBilling(client, opts, rest[1:], stdout, stderr)

	case "alerts":
		return cmdAlerts(client, opts, rest[1:], stdout, stderr)

	case "firewall":
		return cmdFirewall(client, opts, rest[1:], stdin, stdout, stderr)

	case "ssh":
		return cmdSSH(client, opts, rest[1:], stdin, stdout, stderr)

	case "audit":
		return cmdAudit(client, opts, rest[1:], stdout, stderr)

	case "migrate-legacy-subs":
		return cmdMigrateLegacySubs(opts, rest[1:], stdout, stderr)

	case "seed-demo-nodes":
		return cmdSeedDemoNodes(opts, rest[1:], stdout, stderr)

	default:
		printUsage(stderr)
		return 2
	}
}

// extractGlobalFlags parses global flags anywhere in args (before or after subcommands)
// so AI agents can write either `lite-ctl --json servers list` or `lite-ctl servers list --json`.
func extractGlobalFlags(args []string) (globalOpts, []string, error) {
	insecureEnv := firstEnv("", "LITE_INSECURE_TLS")
	opts := globalOpts{
		serverURL:   firstEnv("http://127.0.0.1:8080", "LITE_SERVER", "LITE_PANEL_URL"),
		token:       firstEnv("", "LITE_TOKEN", "LITE_API_TOKEN"),
		caCert:      firstEnv("", "LITE_CA_CERT"),
		insecureTLS: strings.EqualFold(insecureEnv, "true") || insecureEnv == "1",
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		takeVal := func(name string) (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", name)
			}
			i++
			return args[i], nil
		}
		switch {
		case a == "--server" || a == "--panel":
			v, err := takeVal(a)
			if err != nil {
				return opts, nil, err
			}
			opts.serverURL = v
		case strings.HasPrefix(a, "--server="):
			opts.serverURL = strings.TrimPrefix(a, "--server=")
		case strings.HasPrefix(a, "--panel="):
			opts.serverURL = strings.TrimPrefix(a, "--panel=")
		case a == "--token":
			v, err := takeVal(a)
			if err != nil {
				return opts, nil, err
			}
			opts.token = v
		case strings.HasPrefix(a, "--token="):
			opts.token = strings.TrimPrefix(a, "--token=")
		case a == "--ca-cert":
			v, err := takeVal(a)
			if err != nil {
				return opts, nil, err
			}
			opts.caCert = v
		case strings.HasPrefix(a, "--ca-cert="):
			opts.caCert = strings.TrimPrefix(a, "--ca-cert=")
		case a == "--insecure-tls":
			opts.insecureTLS = true
		case strings.HasPrefix(a, "--insecure-tls="):
			v := strings.TrimPrefix(a, "--insecure-tls=")
			opts.insecureTLS = strings.EqualFold(v, "true") || v == "1"
		case a == "--json":
			opts.jsonOut = true
		case strings.HasPrefix(a, "--json="):
			opts.jsonOut = strings.EqualFold(strings.TrimPrefix(a, "--json="), "true")
		case a == "--json-file":
			v, err := takeVal(a)
			if err != nil {
				return opts, nil, err
			}
			opts.jsonFile = v
		case strings.HasPrefix(a, "--json-file="):
			opts.jsonFile = strings.TrimPrefix(a, "--json-file=")
		case a == "--dry-run":
			opts.dryRun = true
		case strings.HasPrefix(a, "--dry-run="):
			opts.dryRun = strings.EqualFold(strings.TrimPrefix(a, "--dry-run="), "true")
		case a == "--idempotency-key":
			v, err := takeVal(a)
			if err != nil {
				return opts, nil, err
			}
			opts.idempotencyKey = v
		case strings.HasPrefix(a, "--idempotency-key="):
			opts.idempotencyKey = strings.TrimPrefix(a, "--idempotency-key=")
		default:
			rest = append(rest, a)
		}
	}
	return opts, rest, nil
}

func cmdServers(client *http.Client, opts globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl servers <list|get>"))
	}
	switch args[0] {
	case "list":
		fs := newFlagSet("servers list")
		search := fs.String("search", "", "Filter by name/IP")
		tag := fs.String("tag", "", "Filter by tag")
		region := fs.String("region", "", "Filter by region")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		q := url.Values{}
		if *search != "" {
			q.Set("search", *search)
		}
		if *tag != "" {
			q.Set("tag", *tag)
		}
		if *region != "" {
			q.Set("region", *region)
		}
		return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/servers", q), nil, stdout, stderr)

	case "get":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeValidationFailed, "server UUID is required").WithField("uuid"))
		}
		return doRequest(client, opts, http.MethodGet, "/api/v1/servers/"+url.PathEscape(args[1]), nil, stdout, stderr)

	default:
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "unknown servers subcommand: "+args[0]))
	}
}

func cmdInbounds(client *http.Client, opts globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl inbounds <list|upsert>"))
	}
	switch args[0] {
	case "list":
		fs := newFlagSet("inbounds list")
		node := fs.String("node", "", "Filter by node_uuid")
		proto := fs.String("protocol", "", "Filter by protocol")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		q := url.Values{}
		if *node != "" {
			q.Set("node_uuid", *node)
		}
		if *proto != "" {
			q.Set("protocol", *proto)
		}
		return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/inbounds", q), nil, stdout, stderr)

	case "upsert":
		payload, err := loadJSONPayload(opts.jsonFile, stdin)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		fs := newFlagSet("inbounds upsert")
		id := fs.String("id", "", "Existing inbound ID (updates when set)")
		node := fs.String("node", "", "Node UUID")
		name := fs.String("name", "", "Inbound name")
		proto := fs.String("protocol", "", "Protocol")
		core := fs.String("core", "", "Core (sing-box|xray)")
		port := fs.Int("port", 0, "Listen port")
		security := fs.String("security", "", "Security (none|tls|reality)")
		transport := fs.String("transport", "", "Transport (tcp|ws|grpc|xhttp|httpupgrade)")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		setIfNonEmpty(payload, "node_uuid", *node)
		setIfNonEmpty(payload, "name", *name)
		setIfNonEmpty(payload, "protocol", *proto)
		setIfNonEmpty(payload, "core", *core)
		setIfNonEmpty(payload, "security", *security)
		setIfNonEmpty(payload, "transport", *transport)
		if *port > 0 {
			payload["port"] = *port
		}
		if opts.dryRun {
			payload["dry_run"] = true
		}
		targetID := *id
		if targetID == "" {
			if s, ok := payload["id"].(string); ok {
				targetID = strings.TrimSpace(s)
			}
		}
		if targetID != "" {
			return doRequest(client, opts, http.MethodPut, "/api/v1/inbounds/"+url.PathEscape(targetID), payload, stdout, stderr)
		}
		return doRequest(client, opts, http.MethodPost, "/api/v1/inbounds", payload, stdout, stderr)

	default:
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "unknown inbounds subcommand: "+args[0]))
	}
}

func cmdOutbounds(client *http.Client, opts globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl outbounds <list|upsert|probe>"))
	}
	switch args[0] {
	case "list":
		fs := newFlagSet("outbounds list")
		node := fs.String("node", "", "Filter by node_uuid")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		q := url.Values{}
		if *node != "" {
			q.Set("node_uuid", *node)
		}
		return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/outbounds", q), nil, stdout, stderr)

	case "upsert":
		payload, err := loadJSONPayload(opts.jsonFile, stdin)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		fs := newFlagSet("outbounds upsert")
		id := fs.String("id", "", "Existing outbound ID")
		tag := fs.String("tag", "", "Outbound tag")
		proto := fs.String("protocol", "", "Protocol")
		address := fs.String("address", "", "Remote address")
		port := fs.Int("port", 0, "Remote port")
		node := fs.String("node", "", "Comma-separated node UUIDs")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		setIfNonEmpty(payload, "tag", *tag)
		setIfNonEmpty(payload, "protocol", *proto)
		setIfNonEmpty(payload, "address", *address)
		if *port > 0 {
			payload["port"] = *port
		}
		if *node != "" {
			payload["node_uuids"] = splitCSV(*node)
		}
		if opts.dryRun {
			payload["dry_run"] = true
		}
		targetID := *id
		if targetID == "" {
			if s, ok := payload["id"].(string); ok {
				targetID = strings.TrimSpace(s)
			}
		}
		if targetID != "" {
			return doRequest(client, opts, http.MethodPut, "/api/v1/outbounds/"+url.PathEscape(targetID), payload, stdout, stderr)
		}
		return doRequest(client, opts, http.MethodPost, "/api/v1/outbounds", payload, stdout, stderr)

	case "probe":
		payload, err := loadJSONPayload(opts.jsonFile, stdin)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		fs := newFlagSet("outbounds probe")
		id := fs.String("id", "", "Outbound ID")
		node := fs.String("node", "", "Comma-separated node UUIDs")
		testURL := fs.String("test-url", "", "Probe test URL")
		timeoutSec := fs.Int("timeout", 0, "Timeout in seconds")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		setIfNonEmpty(payload, "outbound_id", *id)
		if *node != "" {
			payload["node_uuids"] = splitCSV(*node)
		}
		setIfNonEmpty(payload, "test_url", *testURL)
		if *timeoutSec > 0 {
			payload["timeout_sec"] = *timeoutSec
		}
		return doRequest(client, opts, http.MethodPost, "/api/v1/outbounds/probe", payload, stdout, stderr)

	default:
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "unknown outbounds subcommand: "+args[0]))
	}
}

func cmdRoutes(client *http.Client, opts globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl routes <list|upsert|test>"))
	}
	switch args[0] {
	case "list":
		fs := newFlagSet("routes list")
		node := fs.String("node", "", "Filter by node_uuid")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		q := url.Values{}
		if *node != "" {
			q.Set("node_uuid", *node)
		}
		return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/routes", q), nil, stdout, stderr)

	case "upsert":
		payload, err := loadJSONPayload(opts.jsonFile, stdin)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		fs := newFlagSet("routes upsert")
		id := fs.String("id", "", "Existing route ID")
		name := fs.String("name", "", "Route name")
		target := fs.String("target-outbound", "", "Target outbound tag")
		node := fs.String("node", "", "Comma-separated node UUIDs")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		setIfNonEmpty(payload, "name", *name)
		setIfNonEmpty(payload, "target_outbound_tag", *target)
		if *node != "" {
			payload["node_uuids"] = splitCSV(*node)
		}
		if opts.dryRun {
			payload["dry_run"] = true
		}
		targetID := *id
		if targetID == "" {
			if s, ok := payload["id"].(string); ok {
				targetID = strings.TrimSpace(s)
			}
		}
		if targetID != "" {
			return doRequest(client, opts, http.MethodPut, "/api/v1/routes/"+url.PathEscape(targetID), payload, stdout, stderr)
		}
		return doRequest(client, opts, http.MethodPost, "/api/v1/routes", payload, stdout, stderr)

	case "test":
		payload, err := loadJSONPayload(opts.jsonFile, stdin)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		fs := newFlagSet("routes test")
		node := fs.String("node", "", "Node UUID")
		inbound := fs.String("inbound", "", "Inbound ID")
		target := fs.String("target", "", "Target domain/URL/IP")
		port := fs.Int("port", 0, "Target port")
		network := fs.String("network", "", "Network (tcp|udp)")
		userID := fs.String("user", "", "Optional proxy user ID")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		setIfNonEmpty(payload, "node_uuid", *node)
		setIfNonEmpty(payload, "inbound_id", *inbound)
		setIfNonEmpty(payload, "target", *target)
		if *port > 0 {
			payload["port"] = *port
		}
		setIfNonEmpty(payload, "network", *network)
		setIfNonEmpty(payload, "user_id", *userID)
		return doRequest(client, opts, http.MethodPost, "/api/v1/routes/test", payload, stdout, stderr)

	default:
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "unknown routes subcommand: "+args[0]))
	}
}

func cmdUsers(client *http.Client, opts globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl users <list|grant>"))
	}
	switch args[0] {
	case "list":
		return doRequest(client, opts, http.MethodGet, "/api/v1/users", nil, stdout, stderr)

	case "grant":
		payload, err := loadJSONPayload(opts.jsonFile, stdin)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		fs := newFlagSet("users grant")
		userID := fs.String("user-id", "", "Proxy user UUID")
		action := fs.String("action", "", "grant|revoke|replace")
		inboundID := fs.String("inbound-id", "", "Inbound UUID")
		virtID := fs.Int64("virtual-inbound-id", 0, "Optional virtual inbound ID")
		if err := fs.Parse(args[1:]); err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		setIfNonEmpty(payload, "user_id", *userID)
		setIfNonEmpty(payload, "action", *action)
		setIfNonEmpty(payload, "inbound_id", *inboundID)
		if *virtID > 0 {
			payload["virtual_inbound_id"] = *virtID
		}
		if opts.dryRun {
			payload["dry_run"] = true
		}
		setIfNonEmpty(payload, "idempotency_key", opts.idempotencyKey)
		return doRequest(client, opts, http.MethodPost, "/api/v1/ai/tools/manage_user_grant", payload, stdout, stderr)

	default:
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "unknown users subcommand: "+args[0]))
	}
}

func cmdStats(client *http.Client, opts globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "query" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl stats query [--range 1d|3d|7d] [--window 30m|24h|7d]"))
	}
	fs := newFlagSet("stats query")
	rng := fs.String("range", "7d", "Node usage range (1d|3d|7d)")
	window := fs.String("window", "24h", "Domain window (30m|24h|7d|custom)")
	node := fs.String("node", "", "Optional node_uuid")
	user := fs.String("user", "", "Optional user_id")
	domain := fs.String("domain", "", "Optional root domain substring")
	if err := fs.Parse(args[1:]); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	payload := map[string]any{
		"range":         *rng,
		"window":        *window,
		"node_uuid":     *node,
		"user_id":       *user,
		"domain_search": *domain,
	}
	return doRequest(client, opts, http.MethodPost, "/api/v1/ai/tools/query_traffic_stats", payload, stdout, stderr)
}

func cmdBilling(client *http.Client, opts globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "renewal-plan" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl billing renewal-plan [--month YYYY-MM] [--currency CNY|USD]"))
	}
	fs := newFlagSet("billing renewal-plan")
	month := fs.String("month", "", "Target Beijing month YYYY-MM")
	currency := fs.String("currency", "CNY", "Display currency")
	if err := fs.Parse(args[1:]); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	q := url.Values{}
	if *month != "" {
		q.Set("month", *month)
	}
	if *currency != "" {
		q.Set("currency", *currency)
	}
	return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/billing/renewal-plan", q), nil, stdout, stderr)
}

func cmdAlerts(client *http.Client, opts globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "list" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl alerts list [--kind ...] [--limit 50]"))
	}
	fs := newFlagSet("alerts list")
	kind := fs.String("kind", "", "Optional alert kind")
	limit := fs.Int("limit", 50, "Max results")
	if err := fs.Parse(args[1:]); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	q := url.Values{}
	if *kind != "" {
		q.Set("kind", *kind)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/monitor/alerts/events", q), nil, stdout, stderr)
}

func cmdFirewall(client *http.Client, opts globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "rule" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl firewall rule --node <uuid> --action allow|deny --protocol tcp|udp|both --port <port> --stack v4|v6"))
	}
	payload, err := loadJSONPayload(opts.jsonFile, stdin)
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	fs := newFlagSet("firewall rule")
	op := fs.String("operation", "", "create|update|delete")
	node := fs.String("node", "", "Node UUID")
	ruleID := fs.String("rule-id", "", "Rule ID (for update/delete)")
	action := fs.String("action", "", "allow|deny")
	proto := fs.String("protocol", "", "tcp|udp|both")
	port := fs.String("port", "", "Port (*, 443, 8000-8080)")
	source := fs.String("source", "", "Source IP/CIDR")
	stack := fs.String("stack", "", "v4|v6")
	prio := fs.Int("priority", 0, "Priority 2..9999")
	comment := fs.String("comment", "", "Comment")
	if err := fs.Parse(args[1:]); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	setIfNonEmpty(payload, "operation", *op)
	setIfNonEmpty(payload, "node_uuid", *node)
	setIfNonEmpty(payload, "rule_id", *ruleID)
	setIfNonEmpty(payload, "action", *action)
	setIfNonEmpty(payload, "protocol", *proto)
	setIfNonEmpty(payload, "port", *port)
	setIfNonEmpty(payload, "source", *source)
	setIfNonEmpty(payload, "stack", *stack)
	if *prio > 0 {
		payload["priority"] = *prio
	}
	setIfNonEmpty(payload, "comment", *comment)
	if opts.dryRun {
		payload["dry_run"] = true
	}
	setIfNonEmpty(payload, "idempotency_key", opts.idempotencyKey)
	return doRequest(client, opts, http.MethodPost, "/api/v1/ai/tools/manage_firewall_rule", payload, stdout, stderr)
}

func cmdSSH(client *http.Client, opts globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "toggle" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl ssh toggle --node <uuid> --action open|close [--scope my_ip|all] [--ttl 1800]"))
	}
	payload, err := loadJSONPayload(opts.jsonFile, stdin)
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	fs := newFlagSet("ssh toggle")
	node := fs.String("node", "", "Node UUID")
	action := fs.String("action", "", "open|close")
	scope := fs.String("scope", "", "my_ip|all")
	clientIP := fs.String("client-ip", "", "Client IP for my_ip scope")
	ttl := fs.Int("ttl", 0, "TTL seconds (default 1800)")
	if err := fs.Parse(args[1:]); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	setIfNonEmpty(payload, "node_uuid", *node)
	setIfNonEmpty(payload, "action", *action)
	setIfNonEmpty(payload, "scope", *scope)
	setIfNonEmpty(payload, "client_ip", *clientIP)
	if *ttl > 0 {
		payload["ttl_sec"] = *ttl
	}
	if opts.dryRun {
		payload["dry_run"] = true
	}
	setIfNonEmpty(payload, "idempotency_key", opts.idempotencyKey)
	return doRequest(client, opts, http.MethodPost, "/api/v1/ai/tools/toggle_ssh_access", payload, stdout, stderr)
}

func cmdAudit(client *http.Client, opts globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "list" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, "usage: lite-ctl audit list [--actor-type ai|admin|system|cf_edge] [--limit 50]"))
	}
	fs := newFlagSet("audit list")
	actorType := fs.String("actor-type", "", "Actor type filter")
	action := fs.String("action", "", "Action substring filter")
	status := fs.String("status", "", "Status filter (ok|denied|error)")
	limit := fs.Int("limit", 50, "Max results")
	offset := fs.Int("offset", 0, "Offset")
	if err := fs.Parse(args[1:]); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	q := url.Values{}
	if *actorType != "" {
		q.Set("actor_type", *actorType)
	}
	if *action != "" {
		q.Set("action", *action)
	}
	if *status != "" {
		q.Set("status", *status)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	if *offset > 0 {
		q.Set("offset", strconv.Itoa(*offset))
	}
	return doRequest(client, opts, http.MethodGet, appendQuery("/api/v1/audit-logs", q), nil, stdout, stderr)
}

func cmdMigrateLegacySubs(opts globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("migrate-legacy-subs")
	legacyDB := fs.String("legacy-db", "", "Path to legacy lite.db (opened strictly read-only)")
	legacyKey := fs.String("legacy-key", "", "Path to legacy lite-instance.key")
	targetDB := fs.String("target-db", "", "Path to Lite-Plus Next panel.db")
	masterKeyFile := fs.String("master-key-file", "", "Path to Lite-Plus Next master.key")
	masterKeyHex := fs.String("master-key-hex", os.Getenv("LITE_MASTER_KEY_HEX"), "Optional 64-hex MasterKey override")
	syncCFKV := fs.Bool("sync-cf-kv", false, "Sync migrated subscriptions to Cloudflare PUBLIC_KV")
	if err := fs.Parse(args); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	if strings.TrimSpace(*legacyDB) == "" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeValidationFailed, "--legacy-db is required").WithField("legacy_db"))
	}
	if strings.TrimSpace(*targetDB) == "" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeValidationFailed, "--target-db is required").WithField("target_db"))
	}
	if strings.TrimSpace(*masterKeyFile) == "" && strings.TrimSpace(*masterKeyHex) == "" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeValidationFailed, "--master-key-file or --master-key-hex is required").WithField("master_key_file"))
	}

	res, err := migrate.RunLegacySubs(context.Background(), migrate.Options{
		LegacyDBPath:  *legacyDB,
		LegacyKeyPath: *legacyKey,
		TargetDBPath:  *targetDB,
		MasterKeyFile: *masterKeyFile,
		MasterKeyHex:  *masterKeyHex,
		SyncCFKV:      *syncCFKV,
		DryRun:        opts.dryRun,
	})
	if err != nil {
		var ae *apierr.Error
		if errors.As(err, &ae) {
			return writeError(stderr, opts.jsonOut, ae)
		}
		return writeError(stderr, opts.jsonOut, apierr.Internal(err.Error()))
	}
	if opts.jsonOut {
		return writeJSON(stdout, res)
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return 0
}

func cmdSeedDemoNodes(opts globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("seed-demo-nodes")
	dbPath := fs.String("db", firstEnv("/data/panel.db", "LITE_DB_PATH"), "Path to Lite-Plus Next panel.db")
	masterKeyFile := fs.String("master-key-file", firstEnv("/data/master.key", "LITE_MASTER_KEY_FILE"), "Path to Lite-Plus Next master.key")
	masterKeyHex := fs.String("master-key-hex", os.Getenv("LITE_MASTER_KEY_HEX"), "Optional 64-hex MasterKey override")
	agent1Token := fs.String("agent1-token", os.Getenv("LITE_AGENT_1_TOKEN"), "22-char Base62 token for Demo Node 1 (东京-中转-01)")
	agent2Token := fs.String("agent2-token", os.Getenv("LITE_AGENT_2_TOKEN"), "22-char Base62 token for Demo Node 2 (芝加哥-落地-02)")
	if err := fs.Parse(args); err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	if strings.TrimSpace(*agent1Token) == "" || strings.TrimSpace(*agent2Token) == "" {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeValidationFailed, "both --agent1-token and --agent2-token (or LITE_AGENT_1_TOKEN / LITE_AGENT_2_TOKEN) are required"))
	}

	res, err := seed.EnsureDemoNodes(context.Background(), seed.Options{
		DBPath:        *dbPath,
		MasterKeyFile: *masterKeyFile,
		MasterKeyHex:  *masterKeyHex,
		Nodes:         seed.DefaultDemoNodes(*agent1Token, *agent2Token),
	})
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.Internal(err.Error()))
	}
	if opts.jsonOut {
		return writeJSON(stdout, res)
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return 0
}

func buildHTTPClient(opts globalOpts) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caPath := strings.TrimSpace(opts.caCert); caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read --ca-cert %q: %w", caPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse --ca-cert %q: no valid PEM certificates found", caPath)
		}
		tlsCfg.RootCAs = pool
	}
	if opts.insecureTLS {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit operator opt-in via --insecure-tls
	}
	tr.TLSClientConfig = tlsCfg
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
	}, nil
}

func doRequest(client *http.Client, opts globalOpts, method, path string, body any, stdout, stderr io.Writer) int {
	base := strings.TrimRight(opts.serverURL, "/")
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, base+path, reader)
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.BadRequest(apierr.CodeInvalidArgument, err.Error()))
	}
	req.Header.Set("X-Lite-Client", "lite-ctl/"+cliVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if opts.token != "" {
		req.Header.Set("Authorization", "Bearer "+opts.token)
	}
	if opts.idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", opts.idempotencyKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		return writeError(stderr, opts.jsonOut, apierr.Internal("request failed: "+err.Error()))
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 400 {
		var apiErr apierr.Error
		if err := json.Unmarshal(respBytes, &apiErr); err == nil && apiErr.Code != "" {
			return writeError(stderr, opts.jsonOut, &apiErr)
		}
		return writeError(stderr, opts.jsonOut, apierr.New(resp.StatusCode, apierr.CodeInternalError, strings.TrimSpace(string(respBytes))))
	}

	if opts.jsonOut {
		trimmed := strings.TrimSpace(string(respBytes))
		fmt.Fprintln(stdout, trimmed)
		return 0
	}
	var pretty any
	if err := json.Unmarshal(respBytes, &pretty); err == nil {
		b, _ := json.MarshalIndent(pretty, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	fmt.Fprintln(stdout, strings.TrimSpace(string(respBytes)))
	return 0
}

func loadJSONPayload(path string, stdin io.Reader) (map[string]any, error) {
	out := make(map[string]any)
	path = strings.TrimSpace(path)
	if path == "" {
		return out, nil
	}
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, 2<<20))
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("read --json-file: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse --json-file JSON: %w", err)
	}
	return out, nil
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func appendQuery(path string, q url.Values) string {
	enc := q.Encode()
	if enc == "" {
		return path
	}
	return path + "?" + enc
}

func setIfNonEmpty(m map[string]any, k, v string) {
	if strings.TrimSpace(v) != "" {
		m[k] = strings.TrimSpace(v)
	}
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) int {
	b, _ := json.Marshal(v)
	fmt.Fprintln(w, string(b))
	return 0
}

func writeError(w io.Writer, jsonOut bool, err *apierr.Error) int {
	if jsonOut {
		b, _ := json.Marshal(err)
		fmt.Fprintln(w, string(b))
	} else {
		fmt.Fprintf(w, "error: %s\n", err.Error())
		if err.Suggestion != "" {
			fmt.Fprintf(w, "suggestion: %s\n", err.Suggestion)
		}
	}
	return 1
}

func firstEnv(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: lite-ctl [--server URL] [--token TOKEN] [--ca-cert PATH] [--insecure-tls] [--json] [--json-file PATH] [--dry-run] [--idempotency-key KEY] <command>

Commands:
  version                          Show CLI version
  health                           Query /api/v1/health
  auth whoami                      Inspect authenticated token/session identity
  servers list|get                 List or inspect managed servers
  inbounds list|upsert             List or create/update proxy inbounds
  outbounds list|upsert|probe      List, upsert, or run real-protocol 204+TCP latency probes
  routes list|upsert|test          List, upsert, or run offline route hit-tester
  users list|grant                 List proxy users or grant/revoke inbound access
  stats query                      Query 3-tier node usage and Top-20 root domain stats
  billing renewal-plan             Compute Beijing calendar-month renewal bill plan
  alerts list                      List recent alert events
  firewall rule                    Create/update/delete Tab-1 port firewall rules
  ssh toggle                       Open or close temporary kernel-TTL SSH access
  audit list                       Query structured audit logs
  migrate-legacy-subs              Read-only migration of legacy user tokens & sub_path
  seed-demo-nodes                  Idempotently register local Docker demo agent nodes`)
}
