package seed

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// DemoNodeSpec describes a demo server node to idempotently register into panel.db.
type DemoNodeSpec struct {
	Name               string
	RawToken           string
	Region             string
	Tags               string
	BandwidthText      string
	IPv4               string
	SSHPort            int
	BillingPriceMicros int64
	BillingCurrency    string
	BillingCycleDays   int
	ExpiresInDays      int
	PublicRemark       string
}

// Options configures idempotent demo node seeding against an existing panel.db and master.key.
type Options struct {
	DBPath        string
	MasterKeyFile string
	MasterKeyHex  string
	Nodes         []DemoNodeSpec
	Now           func() time.Time
}

// NodeOutcome summarizes the idempotent registration result for one node (never exposing raw tokens).
type NodeOutcome struct {
	UUID   string `json:"uuid"`
	Name   string `json:"name"`
	Region string `json:"region"`
	IPv4   string `json:"ipv4"`
	Action string `json:"action"` // created | existing | skipped_name_exists
}

// Result reports all node outcomes from EnsureDemoNodes.
type Result struct {
	Nodes []NodeOutcome `json:"nodes"`
}

// DefaultDemoNodes returns the two realistic local Docker Compose demo nodes
// wired to the provided 22-char Base62 raw agent tokens.
func DefaultDemoNodes(agent1Token, agent2Token string) []DemoNodeSpec {
	return []DemoNodeSpec{
		{
			Name:               "东京-中转-01",
			RawToken:           strings.TrimSpace(agent1Token),
			Region:             "JP",
			Tags:               "中转;东京",
			BandwidthText:      "1000 Mbps",
			IPv4:               "198.51.100.11",
			SSHPort:            22,
			BillingPriceMicros: 8500000, // $8.50 USD
			BillingCurrency:    "USD",
			BillingCycleDays:   30,
			ExpiresInDays:      18,
			PublicRemark:       "Tokyo JP Relay Demo Node (Docker Agent)",
		},
		{
			Name:               "芝加哥-落地-02",
			RawToken:           strings.TrimSpace(agent2Token),
			Region:             "US",
			Tags:               "落地;家宽",
			BandwidthText:      "500 Mbps",
			IPv4:               "198.51.100.22",
			SSHPort:            22,
			BillingPriceMicros: 12000000, // $12.00 USD
			BillingCurrency:    "USD",
			BillingCycleDays:   30,
			ExpiresInDays:      25,
			PublicRemark:       "Chicago US Landing Demo Node (Docker Agent)",
		},
	}
}

// EnsureDemoNodes idempotently registers demo nodes into an existing Lite-Plus Next SQLite database
// using the live MasterKey and exact PurposeAgentTokenHMAC derivation. Existing servers and admin
// records are never overwritten.
func EnsureDemoNodes(ctx context.Context, opts Options) (*Result, error) {
	if strings.TrimSpace(opts.DBPath) == "" {
		return nil, errors.New("db path is required")
	}
	if strings.TrimSpace(opts.MasterKeyHex) == "" {
		if strings.TrimSpace(opts.MasterKeyFile) == "" {
			return nil, errors.New("master key file or hex is required")
		}
		if _, err := os.Stat(opts.MasterKeyFile); err != nil {
			return nil, fmt.Errorf("existing master key file required at %s: %w", opts.MasterKeyFile, err)
		}
	}

	masterKey, err := crypto.LoadOrGenerateMasterKey(opts.MasterKeyFile, opts.MasterKeyHex)
	if err != nil {
		return nil, fmt.Errorf("load master key: %w", err)
	}
	keyRing, err := crypto.NewKeyRing(masterKey)
	if err != nil {
		return nil, fmt.Errorf("create keyring: %w", err)
	}

	store, err := db.Open(ctx, opts.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open panel db: %w", err)
	}
	defer func() { _ = store.Close() }()

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = db.NowUTC
	}
	now := nowFn().UTC()
	nowStr := db.FormatUTC(now)

	res := &Result{Nodes: make([]NodeOutcome, 0, len(opts.Nodes))}
	for _, spec := range opts.Nodes {
		name := strings.TrimSpace(spec.Name)
		rawToken := strings.TrimSpace(spec.RawToken)
		if name == "" {
			return nil, errors.New("demo node name is required")
		}
		if len(rawToken) < 16 {
			return nil, fmt.Errorf("demo node %q requires a valid agent token (recommended 22-char Base62)", name)
		}

		tokenHash, err := keyRing.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
		if err != nil {
			return nil, fmt.Errorf("hmac token for %q: %w", name, err)
		}

		// 1. Check if a server already exists with this exact token_hash (idempotent re-run).
		var existingUUID, existingName, existingRegion, existingIPv4 string
		err = store.DB.QueryRowContext(ctx, `
			SELECT uuid, name, region, ipv4 FROM servers WHERE token_hash = ?
		`, tokenHash).Scan(&existingUUID, &existingName, &existingRegion, &existingIPv4)
		if err == nil {
			res.Nodes = append(res.Nodes, NodeOutcome{
				UUID:   existingUUID,
				Name:   existingName,
				Region: existingRegion,
				IPv4:   existingIPv4,
				Action: "existing",
			})
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("lookup server by token_hash: %w", err)
		}

		// 2. Check if a server already exists with the same name (do NOT overwrite existing rows).
		err = store.DB.QueryRowContext(ctx, `
			SELECT uuid, name, region, ipv4 FROM servers WHERE name = ?
		`, name).Scan(&existingUUID, &existingName, &existingRegion, &existingIPv4)
		if err == nil {
			res.Nodes = append(res.Nodes, NodeOutcome{
				UUID:   existingUUID,
				Name:   existingName,
				Region: existingRegion,
				IPv4:   existingIPv4,
				Action: "skipped_name_exists",
			})
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("lookup server by name: %w", err)
		}

		// 3. Insert new server + default deployment profile + default firewall policy + default monitor bindings.
		srvUUID, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		sshPort := spec.SSHPort
		if sshPort <= 0 {
			sshPort = 22
		}
		currency := strings.ToUpper(strings.TrimSpace(spec.BillingCurrency))
		if currency == "" {
			currency = "USD"
		}
		cycleDays := spec.BillingCycleDays
		if cycleDays <= 0 {
			cycleDays = 30
		}
		var expSQL sql.NullString
		if spec.ExpiresInDays > 0 {
			expSQL = sql.NullString{
				String: db.FormatUTC(now.Add(time.Duration(spec.ExpiresInDays) * 24 * time.Hour)),
				Valid:  true,
			}
		}

		tx, err := store.DB.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}

		var maxWeight sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT MAX(weight) FROM servers`).Scan(&maxWeight); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		weight := 1
		if maxWeight.Valid {
			weight = int(maxWeight.Int64) + 1
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO servers (
				uuid, name, token_hash, tags, weight, region, region_override,
				public_remark, private_remark, hidden, bandwidth_text, ipv4, ipv6,
				dial_stack, ssh_port, ssh_whitelist_enabled,
				traffic_limit_bytes, traffic_limit_type, traffic_reset_day,
				billing_price_micros, billing_currency, billing_cycle_days, billing_expired_at,
				auto_renewal, online, capabilities_json, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, '', ?, '', 0, ?, ?, '', 'dual', ?, 0, 0, 'sum', 1, ?, ?, ?, ?, 0, 0, '{}', ?, ?)
		`,
			srvUUID, name, tokenHash, strings.TrimSpace(spec.Tags), weight, strings.TrimSpace(spec.Region),
			strings.TrimSpace(spec.PublicRemark), strings.TrimSpace(spec.BandwidthText), strings.TrimSpace(spec.IPv4),
			sshPort, spec.BillingPriceMicros, currency, cycleDays, expSQL, nowStr, nowStr,
		); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("insert demo server %q: %w", name, err)
		}

		depCfg := map[string]any{
			"platform":            "docker",
			"install_dir":         "/opt/lite-plus-agent",
			"service_name":        "lite-plus-agent",
			"run_user":            "lite-agent",
			"enable_swap":         true,
			"report_interval_sec": 10,
			"fast_interval_sec":   2,
			"traffic_reset_day":   1,
			"traffic_reset_time":  "00:00:00",
			"traffic_reset_tz":    "Asia/Shanghai",
			"enable_ping":         true,
			"enable_traceroute":   true,
		}
		depJSON, _ := json.Marshal(depCfg)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO server_deployment_profiles(server_uuid, revision, platform, config_json, apply_status, updated_at)
			VALUES(?, 1, 'docker', ?, 'saved', ?)
		`, srvUUID, string(depJSON), nowStr); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("insert deployment profile for %q: %w", name, err)
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO firewall_node_policies(node_uuid, revision, default_deny_v4, default_deny_v6, block_ping_v4, block_ping_v6, updated_at)
			VALUES(?, 1, 0, 0, 0, 0, ?)
		`, srvUUID, nowStr); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("insert firewall policy for %q: %w", name, err)
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
			SELECT id, ?, 0, ? FROM monitor_targets WHERE default_on = 1 OR apply_to_new = 1
		`, srvUUID, nowStr); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("bind default monitors for %q: %w", name, err)
		}

		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit demo server %q: %w", name, err)
		}

		res.Nodes = append(res.Nodes, NodeOutcome{
			UUID:   srvUUID,
			Name:   name,
			Region: strings.TrimSpace(spec.Region),
			IPv4:   strings.TrimSpace(spec.IPv4),
			Action: "created",
		})
	}

	return res, nil
}
