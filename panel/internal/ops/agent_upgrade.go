package ops

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	UpgradeModeManual     = "manual"
	UpgradeModeIdle       = "idle"
	UpgradeModeWindow     = "window"
	UpgradeModeWindowIdle = "window_idle"
	UpgradeModeImmediate  = "immediate"

	DefaultUpgradeIdleSeconds = 180
	DefaultUpgradeWindowStart = "03:00"
	DefaultUpgradeWindowEnd   = "05:00"
	DefaultUpgradeTimezone    = "Asia/Shanghai"

	defaultAgentReleaseRepo  = "xiaoyonghaoe/lite-plus-next"
	releaseChecksumCacheTTL  = 10 * time.Minute
	maxCachedAgentBinarySize = 200 * 1024 * 1024
)

var (
	safeVersionTagRe = regexp.MustCompile(`^[vV]?[0-9A-Za-z._-]{1,64}$`)
	safeAgentAssetRe = regexp.MustCompile(`^lite-agent-linux-(amd64|arm64)$`)
)

type cachedChecksums struct {
	entries   map[string]string
	fetchedAt time.Time
}

// ValidUpgradeModes returns all supported per-server agent upgrade modes.
func ValidUpgradeModes() []string {
	return []string{
		UpgradeModeManual,
		UpgradeModeIdle,
		UpgradeModeWindow,
		UpgradeModeWindowIdle,
		UpgradeModeImmediate,
	}
}

// IsValidUpgradeMode checks whether m is a supported upgrade policy mode.
func IsValidUpgradeMode(m string) bool {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case UpgradeModeManual, UpgradeModeIdle, UpgradeModeWindow, UpgradeModeWindowIdle, UpgradeModeImmediate:
		return true
	default:
		return false
	}
}

func isValidHHMM(raw string) bool {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	return err1 == nil && err2 == nil && h >= 0 && h <= 23 && m >= 0 && m <= 59
}

// PanelVersion returns the current Panel build version (target version for managed Agents).
func (s *Service) PanelVersion() string {
	if s.panelVersionFn != nil {
		if v := strings.TrimSpace(s.panelVersionFn()); v != "" {
			return v
		}
	}
	return buildinfo.Version
}

func (s *Service) agentReleaseRepo() string {
	if env := strings.TrimSpace(os.Getenv("LITE_AGENT_RELEASE_REPO")); env != "" {
		return env
	}
	if s.upgradeReleaseRepo != "" {
		return s.upgradeReleaseRepo
	}
	return defaultAgentReleaseRepo
}

func (s *Service) releaseCacheDir() string {
	base := strings.TrimSpace(s.dataDir)
	if base == "" {
		base = filepath.Join(os.TempDir(), "lite-plus-next-releases")
	}
	return filepath.Join(base, "releases")
}

// TriggerUpgradeRequest is the body of POST /api/v1/servers/{uuid}/upgrade.
type TriggerUpgradeRequest struct {
	Action        string `json:"action"`                   // stage | apply | cancel
	Force         bool   `json:"force,omitempty"`          // apply immediately regardless of policy
	TargetVersion string `json:"target_version,omitempty"` // defaults to PanelVersion()
}

// TriggerUpgradeResponse returns the Agent's structured ack for a single-node upgrade RPC.
type TriggerUpgradeResponse struct {
	ServerUUID    string                         `json:"server_uuid"`
	Action        string                         `json:"action"`
	TargetVersion string                         `json:"target_version"`
	Ack           wsproto.AgentUpgradeAckResponse `json:"ack"`
}

// BatchUpgradeRequest is the body of POST /api/v1/servers/upgrade-batch.
type BatchUpgradeRequest struct {
	UUIDs         []string `json:"uuids,omitempty"`          // empty => all online outdated self-upgradeable nodes
	Action        string   `json:"action"`                   // stage | apply | cancel
	Force         bool     `json:"force,omitempty"`
	TargetVersion string   `json:"target_version,omitempty"`
}

// BatchUpgradeItem summarizes one server's result inside a batch operation.
type BatchUpgradeItem struct {
	ServerUUID string `json:"server_uuid"`
	ServerName string `json:"server_name"`
	OK         bool   `json:"ok"`
	State      string `json:"state,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type releaseAssetInfo struct {
	Tag       string
	Version   string
	Asset     string
	SHA256    string
	ProxyURL  string
	DirectURL string
}

// TriggerServerUpgrade executes Stage, Apply, or Cancel on one server via WSS RPC.
func (s *Service) TriggerServerUpgrade(ctx context.Context, uuid string, req TriggerUpgradeRequest, reqHost string) (*TriggerUpgradeResponse, error) {
	srv, err := s.GetServer(ctx, uuid)
	if err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "apply"
	}
	switch action {
	case "stage", "apply", "cancel":
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "action must be stage, apply, or cancel").
			WithField("action").
			WithAllowedValues("stage", "apply", "cancel")
	}

	targetVer := strings.TrimSpace(req.TargetVersion)
	if targetVer == "" {
		targetVer = s.PanelVersion()
	}
	if !safeVersionTagRe.MatchString(targetVer) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid target_version").WithField("target_version")
	}

	if action == "cancel" {
		if s.hub == nil {
			return nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable")
		}
		rpcCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeCancel, wsproto.AgentUpgradeCancelPayload{
			Reason: "admin_cancelled",
		})
		if rpcErr != nil {
			return nil, rpcErr
		}
		var ack wsproto.AgentUpgradeAckResponse
		_ = reply.DecodePayload(&ack)
		s.persistServerUpgradeState(ctx, uuid, "idle", "", "")
		return &TriggerUpgradeResponse{
			ServerUUID:    uuid,
			Action:        action,
			TargetVersion: targetVer,
			Ack:           ack,
		}, nil
	}

	if !srv.Capabilities.SelfUpgrade {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "该节点当前不支持非 root 在线自升级，请先在节点执行一次 install-agent.sh --upgrade 迁移目录结构")
	}
	if s.hub == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable")
	}

	// Stage first when action == "stage", OR when action == "apply" and targetVer is not yet staged.
	needStage := action == "stage" ||
		(srv.UpgradeStatus != "staged" && srv.UpgradeStatus != "waiting_idle") ||
		buildinfo.CompareVersions(srv.UpgradeStagedVersion, targetVer) != 0

	if needStage {
		info, rerr := s.resolveReleaseAsset(ctx, srv, targetVer, reqHost)
		if rerr != nil {
			s.persistServerUpgradeState(ctx, uuid, "failed", srv.UpgradeStagedVersion, rerr.Error())
			return nil, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "获取发布版本清单失败: "+rerr.Error())
		}
		s.persistServerUpgradeState(ctx, uuid, "staging", "", "")

		rpcCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeStage, wsproto.AgentUpgradeStagePayload{
			TargetVersion: info.Version,
			DownloadURL:   info.ProxyURL,
			FallbackURL:   info.DirectURL,
			SHA256:        info.SHA256,
		})
		cancel()
		if rpcErr != nil {
			s.persistServerUpgradeState(ctx, uuid, "failed", "", rpcErr.Error())
			return nil, rpcErr
		}
		var stageAck wsproto.AgentUpgradeAckResponse
		_ = reply.DecodePayload(&stageAck)
		if !stageAck.OK {
			s.persistServerUpgradeState(ctx, uuid, "failed", "", stageAck.Detail)
			return &TriggerUpgradeResponse{
				ServerUUID:    uuid,
				Action:        action,
				TargetVersion: info.Version,
				Ack:           stageAck,
			}, nil
		}
		s.persistServerUpgradeState(ctx, uuid, stageAck.State, stageAck.StagedVersion, "")
		if action == "stage" {
			return &TriggerUpgradeResponse{
				ServerUUID:    uuid,
				Action:        action,
				TargetVersion: info.Version,
				Ack:           stageAck,
			}, nil
		}
	}

	// Phase 2: Apply
	applyMode := srv.UpgradeMode
	if req.Force || applyMode == "" || applyMode == UpgradeModeManual {
		applyMode = UpgradeModeImmediate
	}
	rpcCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeApply, wsproto.AgentUpgradeApplyPayload{
		TargetVersion: buildinfo.NormalizeVersion(targetVer),
		Mode:          applyMode,
		IdleSeconds:   srv.UpgradeIdleSeconds,
		WindowStart:   srv.UpgradeWindowStart,
		WindowEnd:     srv.UpgradeWindowEnd,
		Timezone:      srv.UpgradeTimezone,
		Force:         req.Force || applyMode == UpgradeModeImmediate,
	})
	if rpcErr != nil {
		return nil, rpcErr
	}
	var applyAck wsproto.AgentUpgradeAckResponse
	_ = reply.DecodePayload(&applyAck)
	if applyAck.OK {
		s.persistServerUpgradeState(ctx, uuid, applyAck.State, applyAck.StagedVersion, "")
	} else {
		s.persistServerUpgradeState(ctx, uuid, "failed", srv.UpgradeStagedVersion, applyAck.Detail)
	}
	return &TriggerUpgradeResponse{
		ServerUUID:    uuid,
		Action:        action,
		TargetVersion: buildinfo.NormalizeVersion(targetVer),
		Ack:           applyAck,
	}, nil
}

func (s *Service) persistServerUpgradeState(ctx context.Context, uuid, status, stagedVer, errMsg string) {
	nowStr := db.FormatUTC(s.now().UTC())
	_, _ = s.db.ExecContext(ctx, `
		UPDATE servers
		SET upgrade_status = ?, upgrade_staged_version = ?, upgrade_error = ?, updated_at = ?
		WHERE uuid = ?
	`, status, stagedVer, errMsg, nowStr, uuid)
}

// handleAgentUpgradeResultEvent updates SQLite, records alert_events, and dispatches Telegram notification
// when an Agent reports upgrade success or automatic rollback.
func (s *Service) handleAgentUpgradeResultEvent(ctx context.Context, nodeUUID string, ev wsproto.EventNotifyPayload) {
	outcome := ""
	fromVer := ""
	toVer := ""
	detail := strings.TrimSpace(ev.Message)
	if ev.Meta != nil {
		if v, ok := ev.Meta["outcome"].(string); ok {
			outcome = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := ev.Meta["from_version"].(string); ok {
			fromVer = strings.TrimSpace(v)
		}
		if v, ok := ev.Meta["to_version"].(string); ok {
			toVer = strings.TrimSpace(v)
		}
		if v, ok := ev.Meta["detail"].(string); ok && strings.TrimSpace(v) != "" {
			detail = strings.TrimSpace(v)
		}
	}

	now := s.now().UTC()
	nowStr := db.FormatUTC(now)
	srvName := s.lookupServerName(ctx, nodeUUID)
	if srvName == "" {
		srvName = nodeUUID
	}

	switch outcome {
	case "succeeded":
		_, _ = s.db.ExecContext(ctx, `
			UPDATE servers
			SET agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
			    upgrade_status = 'idle',
			    upgrade_staged_version = '',
			    upgrade_error = '',
			    updated_at = ?
			WHERE uuid = ?
		`, toVer, toVer, nowStr, nodeUUID)

		title := "节点 Agent 升级成功"
		body := fmt.Sprintf("节点: %s\n版本变更: %s → %s", srvName, fromVer, toVer)
		if detail != "" {
			body += "\n说明: " + detail
		}
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO alert_events(kind, node_uuid, severity, title, body, created_at)
			VALUES('offline', ?, 'recovery', ?, ?, ?)
		`, nodeUUID, title, body, nowStr)

		if s.notifier != nil {
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventNodeOnlineOffline,
				Severity:   notify.SeverityRecovery,
				IsRecovery: true,
				NodeUUID:   nodeUUID,
				NodeName:   srvName,
				Title:      title,
				Body:       body,
				OccurredAt: now,
			})
		}

	case "rolled_back", "failed":
		status := "rolled_back"
		if outcome == "failed" {
			status = "failed"
		}
		_, _ = s.db.ExecContext(ctx, `
			UPDATE servers
			SET upgrade_status = ?,
			    upgrade_staged_version = '',
			    upgrade_error = ?,
			    updated_at = ?
			WHERE uuid = ?
		`, status, detail, nowStr, nodeUUID)

		title := "节点 Agent 升级异常已自动回滚"
		if outcome == "failed" {
			title = "节点 Agent 升级失败"
		}
		body := fmt.Sprintf("节点: %s\n目标版本: %s（已回滚至 %s）", srvName, toVer, fromVer)
		if detail != "" {
			body += "\n原因: " + detail
		}
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO alert_events(kind, node_uuid, severity, title, body, created_at)
			VALUES('offline', ?, 'critical', ?, ?, ?)
		`, nodeUUID, title, body, nowStr)

		if s.notifier != nil {
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventNodeOnlineOffline,
				Severity:   notify.SeverityCritical,
				IsRecovery: false,
				NodeUUID:   nodeUUID,
				NodeName:   srvName,
				Title:      title,
				Body:       body,
				OccurredAt: now,
			})
		}
	}
}

func (s *Service) resolveReleaseAsset(ctx context.Context, srv *Server, version string, reqHost string) (*releaseAssetInfo, error) {
	arch := strings.ToLower(strings.TrimSpace(srv.Arch))
	switch arch {
	case "arm64", "aarch64":
		arch = "arm64"
	default:
		arch = "amd64"
	}
	asset := "lite-agent-linux-" + arch
	tag := buildinfo.TagVersion(version)
	normVer := buildinfo.NormalizeVersion(version)

	ghProxy := strings.TrimSpace(os.Getenv("GITHUB_PROXY"))
	if prof, err := s.GetDeploymentProfile(ctx, srv.UUID); err == nil && strings.TrimSpace(prof.Config.GitHubProxy) != "" {
		ghProxy = strings.TrimSpace(prof.Config.GitHubProxy)
	}

	checksums, err := s.fetchReleaseChecksums(ctx, tag, ghProxy)
	if err != nil {
		return nil, err
	}
	wantSHA, ok := checksums[asset]
	if !ok || len(wantSHA) != 64 {
		return nil, fmt.Errorf("checksums.txt for %s missing asset %s", tag, asset)
	}

	directURL := s.buildGitHubReleaseURL(tag, asset, ghProxy)
	customPanelURL := ""
	if prof, err := s.GetDeploymentProfile(ctx, srv.UUID); err == nil {
		customPanelURL = prof.Config.CustomPanelURL
	}
	panelBase := enforceHTTPSPanelBase(s.resolveInstallPanelURL(ctx, customPanelURL, reqHost))
	proxyURL := fmt.Sprintf("%s/api/agent/releases/%s/%s", panelBase, tag, asset)

	return &releaseAssetInfo{
		Tag:       tag,
		Version:   normVer,
		Asset:     asset,
		SHA256:    wantSHA,
		ProxyURL:  proxyURL,
		DirectURL: directURL,
	}, nil
}

func (s *Service) buildGitHubReleaseURL(tag, asset, ghProxy string) string {
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", s.agentReleaseRepo(), tag, asset)
	if p := strings.TrimRight(strings.TrimSpace(ghProxy), "/"); p != "" {
		return p + "/" + base
	}
	return base
}

func (s *Service) fetchReleaseChecksums(ctx context.Context, tag, ghProxy string) (map[string]string, error) {
	now := s.now().UTC()
	s.upgradeMu.Lock()
	if cached, ok := s.releaseChecksums[tag]; ok && now.Sub(cached.fetchedAt) < releaseChecksumCacheTTL {
		copied := make(map[string]string, len(cached.entries))
		for k, v := range cached.entries {
			copied[k] = v
		}
		s.upgradeMu.Unlock()
		return copied, nil
	}
	s.upgradeMu.Unlock()

	// Check local disk cache first (allows offline/pre-populated Panel releases dir).
	localFile := filepath.Join(s.releaseCacheDir(), tag, "checksums.txt")
	if raw, err := os.ReadFile(localFile); err == nil && len(raw) > 0 {
		parsed := parseChecksumsTxt(string(raw))
		if len(parsed) > 0 {
			s.cacheChecksums(tag, parsed, now)
			return parsed, nil
		}
	}

	rawURL := s.buildGitHubReleaseURL(tag, "checksums.txt", ghProxy)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.upgradeHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download checksums.txt HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}
	parsed := parseChecksumsTxt(string(body))
	if len(parsed) == 0 {
		return nil, fmt.Errorf("empty or malformed checksums.txt for %s", tag)
	}

	// Best-effort persist to local release cache directory.
	if err := os.MkdirAll(filepath.Dir(localFile), 0o750); err == nil {
		_ = os.WriteFile(localFile, body, 0o640)
	}
	s.cacheChecksums(tag, parsed, now)
	return parsed, nil
}

func (s *Service) cacheChecksums(tag string, parsed map[string]string, now time.Time) {
	copied := make(map[string]string, len(parsed))
	for k, v := range parsed {
		copied[k] = v
	}
	s.upgradeMu.Lock()
	s.releaseChecksums[tag] = cachedChecksums{entries: copied, fetchedAt: now}
	s.upgradeMu.Unlock()
}

func parseChecksumsTxt(raw string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if len(sum) == 64 && name != "" {
			out[name] = sum
		}
	}
	return out
}

func (s *Service) assetLock(key string) *sync.Mutex {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	m, ok := s.assetDownloadLocks[key]
	if !ok {
		m = &sync.Mutex{}
		s.assetDownloadLocks[key] = m
	}
	return m
}

// authenticateAgentBearer validates an Agent's Bearer token (current or 24h grace) against SQLite.
func (s *Service) authenticateAgentBearer(ctx context.Context, r *http.Request) (string, error) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "missing agent bearer token")
	}
	rawToken := strings.TrimSpace(authHeader[7:])
	if rawToken == "" {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "empty agent bearer token")
	}
	tokenHash, err := s.keys.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
	if err != nil {
		return "", err
	}
	var uuid string
	if err := s.db.QueryRowContext(ctx, `SELECT uuid FROM servers WHERE token_hash = ?`, tokenHash).Scan(&uuid); err == nil {
		return uuid, nil
	}
	var prevExp sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT uuid, previous_token_expires_at FROM servers WHERE previous_token_hash = ?`, tokenHash).Scan(&uuid, &prevExp); err == nil {
		if prevExp.Valid && prevExp.String != "" {
			if expTime, perr := db.ParseUTC(prevExp.String); perr == nil && expTime.After(s.now().UTC()) {
				return uuid, nil
			}
		}
	}
	return "", apierr.Unauthorized(apierr.CodeAuthRequired, "invalid agent bearer token")
}

// handleAgentReleaseProxyDownload serves GET /api/agent/releases/{version}/{asset}
// authenticated by Agent Bearer token, caching verified binaries on the Panel disk so
// Nodes without direct GitHub connectivity can still self-upgrade cleanly.
func (s *Service) handleAgentReleaseProxyDownload(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authenticateAgentBearer(r.Context(), r); err != nil {
		apierr.WriteError(w, err)
		return
	}
	rawVer := strings.TrimSpace(r.PathValue("version"))
	asset := strings.TrimSpace(r.PathValue("asset"))
	if !safeVersionTagRe.MatchString(rawVer) || !safeAgentAssetRe.MatchString(asset) {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid version or asset name"))
		return
	}
	tag := buildinfo.TagVersion(rawVer)
	ghProxy := strings.TrimSpace(os.Getenv("GITHUB_PROXY"))

	checksums, err := s.fetchReleaseChecksums(r.Context(), tag, ghProxy)
	if err != nil {
		apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "failed to load release checksums: "+err.Error()))
		return
	}
	wantSHA, ok := checksums[asset]
	if !ok {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "asset not found in release checksums"))
		return
	}

	cachePath := filepath.Join(s.releaseCacheDir(), tag, asset)
	lock := s.assetLock(tag + "/" + asset)
	lock.Lock()
	needFetch := true
	if ok, _ := verifyDiskFileSHA256(cachePath, wantSHA); ok {
		needFetch = false
	}
	if needFetch {
		if err := s.downloadAndCacheReleaseAsset(r.Context(), tag, asset, ghProxy, wantSHA, cachePath); err != nil {
			lock.Unlock()
			apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "failed caching release asset: "+err.Error()))
			return
		}
	}
	lock.Unlock()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-SHA256", wantSHA)
	http.ServeFile(w, r, cachePath)
}

func (s *Service) downloadAndCacheReleaseAsset(ctx context.Context, tag, asset, ghProxy, wantSHA, cachePath string) error {
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o750); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.buildGitHubReleaseURL(tag, asset, ghProxy), nil)
	if err != nil {
		return err
	}
	resp, err := s.upgradeHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream HTTP %d", resp.StatusCode)
	}
	tmpPath := cachePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxCachedAgentBinarySize+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if n == 0 || n > maxCachedAgentBinarySize {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("unexpected asset size %d", n)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("upstream sha256 mismatch: got %s want %s", got, wantSHA)
	}
	return os.Rename(tmpPath, cachePath)
}

func verifyDiskFileSHA256(path, wantHex string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), strings.TrimSpace(wantHex)), nil
}

// StartAgentUpgradeScheduler periodically runs silent background pre-downloads (auto_stage)
// and arms idle/window watchers or strictly serial rolling upgrades (immediate mode).
func (s *Service) StartAgentUpgradeScheduler(ctx context.Context) {
	go func() {
		// Short initial delay so agents finish reconnecting after panel restart.
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			s.RunAgentUpgradeSchedulerTick(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// RunAgentUpgradeSchedulerTick executes one pass of the auto-upgrade scheduler (exported for testing).
func (s *Service) RunAgentUpgradeSchedulerTick(ctx context.Context) {
	if s.hub == nil {
		return
	}
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil || len(servers) == 0 {
		return
	}

	targetVer := s.PanelVersion()
	if targetVer == "" {
		return
	}

	// Safety guards across the fleet:
	// 1) Never start a second rolling immediate switch while any node is applying/verifying.
	// 2) Halt automatic immediate rolling switches if any node rolled back from this version.
	rollingBusy := false
	rollbackHalted := false
	for _, srv := range servers {
		if srv.UpgradeStatus == "applying" || srv.UpgradeStatus == "verifying" {
			rollingBusy = true
		}
		if srv.UpgradeStatus == "rolled_back" {
			rollbackHalted = true
		}
	}

	for _, srv := range servers {
		if !srv.Online || !srv.Capabilities.SelfUpgrade || !srv.UpgradeAvailable {
			continue
		}
		if srv.UpgradeStatus == "staging" || srv.UpgradeStatus == "applying" || srv.UpgradeStatus == "verifying" || srv.UpgradeStatus == "rolled_back" {
			continue
		}

		// Step A: Silent background pre-download (0 disruption, applies even in manual mode when upgrade_auto_stage=true)
		isStaged := (srv.UpgradeStatus == "staged" || srv.UpgradeStatus == "waiting_idle") &&
			buildinfo.CompareVersions(srv.UpgradeStagedVersion, targetVer) == 0
		if !isStaged {
			if srv.UpgradeAutoStage {
				_, _ = s.TriggerServerUpgrade(ctx, srv.UUID, TriggerUpgradeRequest{
					Action:        "stage",
					TargetVersion: targetVer,
				}, "")
			}
			continue
		}

		// Step B: Switch policy execution once staged
		switch srv.UpgradeMode {
		case UpgradeModeManual:
			// Default policy: wait for admin click in Web UI.
			continue
		case UpgradeModeIdle, UpgradeModeWindow, UpgradeModeWindowIdle:
			if srv.UpgradeStatus == "staged" {
				_, _ = s.TriggerServerUpgrade(ctx, srv.UUID, TriggerUpgradeRequest{
					Action:        "apply",
					TargetVersion: targetVer,
				}, "")
			}
		case UpgradeModeImmediate:
			if !rollingBusy && !rollbackHalted {
				rollingBusy = true
				_, _ = s.TriggerServerUpgrade(ctx, srv.UUID, TriggerUpgradeRequest{
					Action:        "apply",
					Force:         true,
					TargetVersion: targetVer,
				}, "")
			}
		}
	}
}

// --- HTTP Handlers ---

func (s *Service) handleTriggerServerUpgrade(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req TriggerUpgradeRequest
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body"))
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
				return
			}
		}
	}
	res, err := s.TriggerServerUpgrade(r.Context(), uuid, req, extractRequestPanelHost(r))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.upgrade."+res.Action, "server", uuid, audit.StatusOK, map[string]any{
		"target_version": res.TargetVersion,
		"state":          res.Ack.State,
		"ok":             res.Ack.OK,
		"detail":         res.Ack.Detail,
	})
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleBatchUpgradeServers(w http.ResponseWriter, r *http.Request) {
	var req BatchUpgradeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "stage"
	}
	reqHost := extractRequestPanelHost(r)

	servers, err := s.ListServers(r.Context(), "", "", "")
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	wantSet := make(map[string]struct{}, len(req.UUIDs))
	for _, u := range req.UUIDs {
		if t := strings.TrimSpace(u); t != "" {
			wantSet[t] = struct{}{}
		}
	}

	results := make([]BatchUpgradeItem, 0)
	for _, srv := range servers {
		if len(wantSet) > 0 {
			if _, ok := wantSet[srv.UUID]; !ok {
				continue
			}
		} else {
			if !srv.Online || !srv.Capabilities.SelfUpgrade || !srv.UpgradeAvailable {
				continue
			}
		}
		res, trigErr := s.TriggerServerUpgrade(r.Context(), srv.UUID, TriggerUpgradeRequest{
			Action:        action,
			Force:         req.Force,
			TargetVersion: req.TargetVersion,
		}, reqHost)
		if trigErr != nil {
			results = append(results, BatchUpgradeItem{
				ServerUUID: srv.UUID,
				ServerName: srv.Name,
				OK:         false,
				Detail:     trigErr.Error(),
			})
			continue
		}
		results = append(results, BatchUpgradeItem{
			ServerUUID: srv.UUID,
			ServerName: srv.Name,
			OK:         res.Ack.OK,
			State:      res.Ack.State,
			Detail:     res.Ack.Detail,
		})
	}
	s.recordAudit(r, "servers.upgrade.batch."+action, "server", "batch", audit.StatusOK, map[string]any{
		"count": len(results),
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": results})
}
