package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	StateIdle        = "idle"
	StateStaging     = "staging"
	StateStaged      = "staged"
	StateWaitingIdle = "waiting_idle"
	StateApplying    = "applying"
	StateVerifying   = "verifying"
	StateRolledBack  = "rolled_back"
	StateFailed      = "failed"

	DefaultVerifyTimeout = 30 * time.Second
	DefaultWatchInterval = 5 * time.Second
	MaxDownloadBytes     = 200 * 1024 * 1024
)

// StateFile is persisted to /opt/lite-plus-agent/upgrade/state.json.
// Both the Agent Go process and the non-root systemd ExecStartPre guard read/update this file.
type StateFile struct {
	Status        string `json:"status"` // staged | verifying | rolled_back | failed
	FromVersion   string `json:"from_version,omitempty"`
	ToVersion     string `json:"to_version,omitempty"`
	StagedSHA256  string `json:"staged_sha256,omitempty"`
	Attempts      int    `json:"attempts,omitempty"`
	MaxAttempts   int    `json:"max_attempts,omitempty"`
	Error         string `json:"error,omitempty"`
	UpdatedAtUnix int64  `json:"updated_at_unix,omitempty"`
}

// ResultEvent reports a terminal upgrade outcome (succeeded or rolled_back) back to Panel.
type ResultEvent struct {
	Outcome     string // "succeeded" | "rolled_back" | "failed"
	FromVersion string
	ToVersion   string
	Detail      string
}

// StatusSnapshot is exposed to the metrics collector and RPC replies.
type StatusSnapshot struct {
	State            string
	CurrentVersion   string
	StagedVersion    string
	LastError        string
	ActiveProxyConns int
	IdleSeconds      int
	CanSelfUpgrade   bool
}

// Config configures the non-root self-upgrade Manager.
type Config struct {
	Layout           *agentrt.Layout
	CurrentVersion   string
	AgentToken       string
	PanelEndpointURL string // e.g. https://panel.example.com:27902 (for attaching Bearer token only to Panel downloads)
	HTTPClient       *http.Client
	Logger           *slog.Logger
	ActiveConnsFn    func() int
	IdleSecondsFn    func() int
	NowFn            func() time.Time
	VerifyTimeout    time.Duration
	WatchInterval    time.Duration
	ExitFn           func(code int)
	OnResult         func(ev ResultEvent)
	// Optional test hooks overriding os.Executable and --version execution.
	ExecutablePathFn func() (string, error)
	VerifyBinaryFn   func(ctx context.Context, binPath, expectedVersion string) error
}

// Manager implements zero-root two-phase Agent self-upgrade with 3-layer rollback:
//   Layer 1: Offline SHA256 + `--version` pre-flight check before touching live binary.
//   Layer 2: 30s post-boot WSS health watchdog inside new binary; auto-reverts .bak on failure.
//   Layer 3: Non-root systemd ExecStartPre guard restoring .bak if new binary crashes immediately.
type Manager struct {
	layout          *agentrt.Layout
	currentVersion  string
	agentToken      string
	panelHost       string
	httpClient      *http.Client
	logger          *slog.Logger
	activeConnsFn   func() int
	idleSecondsFn   func() int
	nowFn           func() time.Time
	verifyTimeout   time.Duration
	watchInterval   time.Duration
	exitFn          func(code int)
	onResult        func(ev ResultEvent)
	execPathFn      func() (string, error)
	verifyBinaryFn  func(ctx context.Context, binPath, expectedVersion string) error

	mu              sync.Mutex
	state           string
	stagedVersion   string
	stagedSHA256    string
	lastError       string
	armedCancel     context.CancelFunc
	verifyCancel    context.CancelFunc
	pendingEvent    *ResultEvent
	panelConnected  bool
}

// NewManager creates an upgrade Manager and loads any persisted upgrade state.
func NewManager(cfg Config) *Manager {
	layout := cfg.Layout
	if layout == nil {
		layout = agentrt.NewLayout("")
	}
	curVer := strings.TrimSpace(cfg.CurrentVersion)
	if curVer == "" {
		curVer = buildinfo.Version
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 120 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	activeFn := cfg.ActiveConnsFn
	if activeFn == nil {
		activeFn = func() int { return 0 }
	}
	idleFn := cfg.IdleSecondsFn
	if idleFn == nil {
		idleFn = func() int { return 0 }
	}
	verifyTimeout := cfg.VerifyTimeout
	if verifyTimeout <= 0 {
		verifyTimeout = DefaultVerifyTimeout
	}
	watchInterval := cfg.WatchInterval
	if watchInterval <= 0 {
		watchInterval = DefaultWatchInterval
	}
	exitFn := cfg.ExitFn
	if exitFn == nil {
		exitFn = os.Exit
	}
	execPathFn := cfg.ExecutablePathFn
	if execPathFn == nil {
		execPathFn = func() (string, error) {
			p, err := os.Executable()
			if err != nil {
				return "", err
			}
			if resolved, rerr := filepath.EvalSymlinks(p); rerr == nil {
				return resolved, nil
			}
			return p, nil
		}
	}
	verifyBinaryFn := cfg.VerifyBinaryFn
	if verifyBinaryFn == nil {
		verifyBinaryFn = defaultVerifyBinary
	}

	var panelHost string
	if raw := strings.TrimSpace(cfg.PanelEndpointURL); raw != "" {
		trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(raw, "wss://"), "ws://"), "https://"), "http://")
		panelHost, _, _ = strings.Cut(trimmed, "/")
	}

	m := &Manager{
		layout:         layout,
		currentVersion: curVer,
		agentToken:     strings.TrimSpace(cfg.AgentToken),
		panelHost:      strings.ToLower(panelHost),
		httpClient:     httpClient,
		logger:         logger,
		activeConnsFn:  activeFn,
		idleSecondsFn:  idleFn,
		nowFn:          nowFn,
		verifyTimeout:  verifyTimeout,
		watchInterval:  watchInterval,
		exitFn:         exitFn,
		onResult:       cfg.OnResult,
		execPathFn:     execPathFn,
		verifyBinaryFn: verifyBinaryFn,
		state:          StateIdle,
	}
	m.loadPersistedState()
	return m
}

func (m *Manager) loadPersistedState() {
	sf, err := ReadStateFile(m.layout.UpgradeStatePath())
	if err != nil || sf == nil {
		return
	}
	switch sf.Status {
	case StateStaged:
		if _, statErr := os.Stat(m.layout.AgentNewBinaryPath()); statErr == nil && sf.ToVersion != "" {
			m.state = StateStaged
			m.stagedVersion = sf.ToVersion
			m.stagedSHA256 = sf.StagedSHA256
		} else {
			_ = os.Remove(m.layout.UpgradeStatePath())
		}
	case StateVerifying:
		m.state = StateVerifying
		m.stagedVersion = sf.ToVersion
	case StateRolledBack:
		m.state = StateRolledBack
		m.lastError = sf.Error
		m.pendingEvent = &ResultEvent{
			Outcome:     "rolled_back",
			FromVersion: sf.FromVersion,
			ToVersion:   sf.ToVersion,
			Detail:      sf.Error,
		}
	}
}

// CanSelfUpgrade reports whether the currently running binary resides in the writable
// agent bin directory (e.g. /opt/lite-plus-agent/bin/lite-agent) so non-root atomic rename works.
func (m *Manager) CanSelfUpgrade() bool {
	execPath, err := m.execPathFn()
	if err != nil || strings.TrimSpace(execPath) == "" {
		return false
	}
	targetDir := filepath.Clean(m.layout.BinDir())
	execDir := filepath.Clean(filepath.Dir(execPath))
	if execDir != targetDir {
		return false
	}
	// Verify directory is writable by the current non-root user.
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return false
	}
	f, err := os.CreateTemp(targetDir, ".write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// Status returns the current upgrade state and live business idle metrics.
func (m *Manager) Status() StatusSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return StatusSnapshot{
		State:            m.state,
		CurrentVersion:   m.currentVersion,
		StagedVersion:    m.stagedVersion,
		LastError:        m.lastError,
		ActiveProxyConns: m.activeConnsFn(),
		IdleSeconds:      m.idleSecondsFn(),
		CanSelfUpgrade:   m.CanSelfUpgrade(),
	}
}

// StartBootVerifier starts the Layer-2 post-upgrade health watchdog when booting in "verifying" state.
// If the new binary does not connect to Panel within VerifyTimeout (default 30s), it atomically
// restores lite-agent.bak and exits so systemd restarts the previous known-good version.
func (m *Manager) StartBootVerifier(ctx context.Context) {
	m.mu.Lock()
	if m.state != StateVerifying {
		m.mu.Unlock()
		return
	}
	sf, _ := ReadStateFile(m.layout.UpgradeStatePath())
	vCtx, cancel := context.WithCancel(ctx)
	m.verifyCancel = cancel
	m.mu.Unlock()

	go func() {
		timer := time.NewTimer(m.verifyTimeout)
		defer timer.Stop()
		select {
		case <-vCtx.Done():
			return
		case <-timer.C:
			m.mu.Lock()
			if m.panelConnected || m.state != StateVerifying {
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()

			reason := fmt.Sprintf("new agent version %s failed to connect to panel within %s", m.currentVersion, m.verifyTimeout)
			m.logger.Error("post-upgrade health check timed out, rolling back to previous version", "reason", reason)
			fromVer := ""
			toVer := m.currentVersion
			if sf != nil {
				fromVer = sf.FromVersion
				if sf.ToVersion != "" {
					toVer = sf.ToVersion
				}
			}
			if err := m.rollbackToBackup(fromVer, toVer, reason); err != nil {
				m.logger.Error("rollback to backup binary failed", "err", err)
				return
			}
			m.exitFn(1)
		}
	}()
}

// NotifyPanelConnected must be called when the WSS connection to Panel is established.
// It confirms a pending "verifying" upgrade or flushes a pending "rolled_back" report.
func (m *Manager) NotifyPanelConnected() {
	var evToEmit *ResultEvent

	m.mu.Lock()
	m.panelConnected = true
	if m.state == StateVerifying {
		if m.verifyCancel != nil {
			m.verifyCancel()
			m.verifyCancel = nil
		}
		sf, _ := ReadStateFile(m.layout.UpgradeStatePath())
		fromVer := ""
		toVer := m.currentVersion
		if sf != nil {
			fromVer = sf.FromVersion
			if sf.ToVersion != "" {
				toVer = sf.ToVersion
			}
		}
		_ = os.Remove(m.layout.UpgradeStatePath())
		m.state = StateIdle
		m.stagedVersion = ""
		m.stagedSHA256 = ""
		m.lastError = ""
		evToEmit = &ResultEvent{
			Outcome:     "succeeded",
			FromVersion: fromVer,
			ToVersion:   toVer,
			Detail:      fmt.Sprintf("节点已成功升级并稳定上线 (%s -> %s)", fromVer, toVer),
		}
	} else if m.pendingEvent != nil {
		evCopy := *m.pendingEvent
		evToEmit = &evCopy
		m.pendingEvent = nil
		_ = os.Remove(m.layout.UpgradeStatePath())
		m.state = StateIdle
	}
	m.mu.Unlock()

	if evToEmit != nil && m.onResult != nil {
		m.onResult(*evToEmit)
	}
}

// Stage executes Phase 1: downloads the new binary to bin/lite-agent.new, verifies SHA256,
// and executes `--version` pre-flight check without interrupting running proxy connections.
func (m *Manager) Stage(ctx context.Context, req wsproto.AgentUpgradeStagePayload) (wsproto.AgentUpgradeAckResponse, error) {
	if !m.CanSelfUpgrade() {
		return m.ackLockedFalse("当前节点二进制位于只读系统目录，请先执行一次 install-agent.sh --upgrade 迁移至非 root 可升级目录"), errors.New("self-upgrade unsupported on current binary path")
	}
	targetVer := strings.TrimSpace(req.TargetVersion)
	wantSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	dlURL := strings.TrimSpace(req.DownloadURL)
	if targetVer == "" || dlURL == "" || len(wantSHA) != 64 {
		return m.ackLockedFalse("升级参数不完整（缺少目标版本、下载地址或 64 位 SHA256）"), errors.New("invalid stage payload")
	}

	// Short-circuit if already running this exact version.
	if buildinfo.CompareVersions(m.currentVersion, targetVer) == 0 {
		m.mu.Lock()
		m.state = StateIdle
		m.stagedVersion = ""
		m.stagedSHA256 = ""
		m.lastError = ""
		ack := m.buildAckLocked(true, "节点已是目标版本，无需升级")
		m.mu.Unlock()
		return ack, nil
	}

	// Short-circuit if the exact version & SHA256 is already staged and verified on disk.
	m.mu.Lock()
	if (m.state == StateStaged || m.state == StateWaitingIdle) &&
		buildinfo.CompareVersions(m.stagedVersion, targetVer) == 0 &&
		m.stagedSHA256 == wantSHA {
		if ok, _ := verifyFileSHA256(m.layout.AgentNewBinaryPath(), wantSHA); ok {
			ack := m.buildAckLocked(true, fmt.Sprintf("版本 %s 已完成预下载校验，等待切换生效", targetVer))
			m.mu.Unlock()
			return ack, nil
		}
	}
	if m.state == StateStaging || m.state == StateApplying {
		ack := m.buildAckLocked(false, "节点正在执行升级任务，请稍后")
		m.mu.Unlock()
		return ack, errors.New("upgrade already in progress")
	}
	m.state = StateStaging
	m.lastError = ""
	m.mu.Unlock()

	if err := m.layout.EnsureDirs(); err != nil {
		return m.failStage("初始化升级目录失败: " + err.Error())
	}

	// Download to temporary file inside bin/ so final rename is atomic on same filesystem.
	tmpPath := m.layout.AgentNewBinaryPath() + ".dl"
	_ = os.Remove(tmpPath)
	defer func() { _ = os.Remove(tmpPath) }()

	urls := []string{dlURL}
	if fb := strings.TrimSpace(req.FallbackURL); fb != "" && fb != dlURL {
		urls = append(urls, fb)
	}
	var dlErr error
	for _, u := range urls {
		if err := m.downloadAndVerifySHA(ctx, u, tmpPath, wantSHA); err != nil {
			dlErr = err
			m.logger.Warn("agent upgrade download attempt failed", "url", u, "err", err)
			continue
		}
		dlErr = nil
		break
	}
	if dlErr != nil {
		return m.failStage("下载或校验新版失败: " + dlErr.Error())
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return m.failStage("设置新版执行权限失败: " + err.Error())
	}

	// Layer 1 Pre-flight: run `<new_binary> --version` before touching live binary!
	preCtx, preCancel := context.WithTimeout(ctx, 10*time.Second)
	verErr := m.verifyBinaryFn(preCtx, tmpPath, targetVer)
	preCancel()
	if verErr != nil {
		return m.failStage("新版离线预检失败（已拦截，不影响当前业务）: " + verErr.Error())
	}

	if err := os.Rename(tmpPath, m.layout.AgentNewBinaryPath()); err != nil {
		return m.failStage("暂存新版二进制失败: " + err.Error())
	}

	sf := StateFile{
		Status:        StateStaged,
		FromVersion:   m.currentVersion,
		ToVersion:     targetVer,
		StagedSHA256:  wantSHA,
		UpdatedAtUnix: m.nowFn().Unix(),
	}
	if err := WriteStateFile(m.layout.UpgradeStatePath(), sf); err != nil {
		return m.failStage("写入预下载状态失败: " + err.Error())
	}

	m.mu.Lock()
	m.state = StateStaged
	m.stagedVersion = targetVer
	m.stagedSHA256 = wantSHA
	m.lastError = ""
	ack := m.buildAckLocked(true, fmt.Sprintf("版本 %s 已完成静默预下载与校验，随时可切换生效", targetVer))
	m.mu.Unlock()
	return ack, nil
}

// Apply executes Phase 2: switches to the already-staged binary immediately or arms an
// idle/maintenance-window watcher so running user/relay connections are never disrupted.
func (m *Manager) Apply(ctx context.Context, req wsproto.AgentUpgradeApplyPayload) (wsproto.AgentUpgradeAckResponse, error) {
	if !m.CanSelfUpgrade() {
		return m.ackLockedFalse("当前节点二进制位于只读系统目录，无法在线自升级"), errors.New("self-upgrade unsupported")
	}
	m.mu.Lock()
	if m.stagedVersion == "" || (req.TargetVersion != "" && buildinfo.CompareVersions(m.stagedVersion, req.TargetVersion) != 0) {
		ack := m.buildAckLocked(false, "尚未预下载对应目标版本，请先执行预下载")
		m.mu.Unlock()
		return ack, errors.New("target version not staged")
	}
	if ok, err := verifyFileSHA256(m.layout.AgentNewBinaryPath(), m.stagedSHA256); err != nil || !ok {
		m.state = StateFailed
		m.lastError = "暂存二进制校验失败或文件已丢失"
		ack := m.buildAckLocked(false, m.lastError)
		m.mu.Unlock()
		return ack, errors.New("staged binary integrity check failed")
	}
	// Cancel any prior armed watcher before re-arming or immediately applying.
	if m.armedCancel != nil {
		m.armedCancel()
		m.armedCancel = nil
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "immediate"
	}
	if req.Force || mode == "immediate" {
		m.state = StateApplying
		ack := m.buildAckLocked(true, fmt.Sprintf("正在切换至 %s 并重启服务（约 1~3 秒）", m.stagedVersion))
		m.mu.Unlock()
		go func() {
			// Give WSS reply 200ms to flush back to Panel before exiting.
			time.Sleep(200 * time.Millisecond)
			if err := m.commitAndRestart(); err != nil {
				m.logger.Error("immediate upgrade commit failed", "err", err)
			}
		}()
		return ack, nil
	}

	// Arm background idle / maintenance-window watcher.
	idleNeed := req.IdleSeconds
	if idleNeed < 30 {
		idleNeed = 180
	}
	if idleNeed > 3600 {
		idleNeed = 3600
	}
	wCtx, cancel := context.WithCancel(context.Background())
	m.armedCancel = cancel
	m.state = StateWaitingIdle
	m.lastError = ""
	ack := m.buildAckLocked(true, fmt.Sprintf("已挂载自动切换（模式=%s，要求空闲≥%ds）", mode, idleNeed))
	m.mu.Unlock()

	go m.runSwitchWatcher(wCtx, mode, idleNeed, req.WindowStart, req.WindowEnd, req.Timezone)
	return ack, nil
}

// Cancel disarms any pending idle/window watcher and deletes staged artifacts.
func (m *Manager) Cancel(reason string) wsproto.AgentUpgradeAckResponse {
	m.mu.Lock()
	if m.armedCancel != nil {
		m.armedCancel()
		m.armedCancel = nil
	}
	_ = os.Remove(m.layout.AgentNewBinaryPath())
	if m.state != StateVerifying {
		_ = os.Remove(m.layout.UpgradeStatePath())
		m.state = StateIdle
		m.stagedVersion = ""
		m.stagedSHA256 = ""
		m.lastError = ""
	}
	detail := "已取消待生效升级"
	if strings.TrimSpace(reason) != "" {
		detail += ": " + strings.TrimSpace(reason)
	}
	ack := m.buildAckLocked(true, detail)
	m.mu.Unlock()
	return ack
}

func (m *Manager) runSwitchWatcher(ctx context.Context, mode string, idleNeed int, winStart, winEnd, tzName string) {
	ticker := time.NewTicker(m.watchInterval)
	defer ticker.Stop()

	check := func() bool {
		now := m.nowFn()
		if mode == "window" || mode == "window_idle" {
			if !IsWithinMaintenanceWindow(now, winStart, winEnd, tzName) {
				return false
			}
		}
		if mode == "idle" || mode == "window_idle" {
			if m.activeConnsFn() > 0 || m.idleSecondsFn() < idleNeed {
				return false
			}
		}
		return true
	}

	if check() {
		if err := m.commitAndRestart(); err != nil {
			m.logger.Error("watcher upgrade commit failed", "err", err)
		}
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if check() {
				if err := m.commitAndRestart(); err != nil {
					m.logger.Error("watcher upgrade commit failed", "err", err)
				}
				return
			}
		}
	}
}

func (m *Manager) commitAndRestart() error {
	m.mu.Lock()
	targetVer := m.stagedVersion
	wantSHA := m.stagedSHA256
	m.state = StateApplying
	m.mu.Unlock()

	livePath := m.layout.AgentBinaryPath()
	newPath := m.layout.AgentNewBinaryPath()
	bakPath := m.layout.AgentBackupBinaryPath()

	if ok, err := verifyFileSHA256(newPath, wantSHA); err != nil || !ok {
		m.setFailed("切换前最终校验失败: " + fmt.Sprint(err))
		return errors.New("final sha256 verification failed")
	}

	// Backup current running binary atomically before replacing it.
	if err := copyFileAtomic(livePath, bakPath, 0o755); err != nil {
		m.setFailed("备份当前旧版本失败: " + err.Error())
		return err
	}

	// Persist verifying state BEFORE rename so ExecStartPre & new process both see it.
	sf := StateFile{
		Status:        StateVerifying,
		FromVersion:   m.currentVersion,
		ToVersion:     targetVer,
		StagedSHA256:  wantSHA,
		Attempts:      0,
		MaxAttempts:   2,
		UpdatedAtUnix: m.nowFn().Unix(),
	}
	if err := WriteStateFile(m.layout.UpgradeStatePath(), sf); err != nil {
		m.setFailed("写入升级验证状态失败: " + err.Error())
		return err
	}

	if err := os.Rename(newPath, livePath); err != nil {
		_ = os.Remove(m.layout.UpgradeStatePath())
		m.setFailed("原子替换二进制失败: " + err.Error())
		return err
	}

	m.logger.Info("agent binary atomically replaced, exiting for systemd restart", "from", m.currentVersion, "to", targetVer)
	m.exitFn(0)
	return nil
}

func (m *Manager) rollbackToBackup(fromVer, toVer, reason string) error {
	livePath := m.layout.AgentBinaryPath()
	bakPath := m.layout.AgentBackupBinaryPath()
	if _, err := os.Stat(bakPath); err != nil {
		return fmt.Errorf("backup binary missing: %w", err)
	}
	if err := os.Rename(bakPath, livePath); err != nil {
		return fmt.Errorf("restore backup binary: %w", err)
	}
	sf := StateFile{
		Status:        StateRolledBack,
		FromVersion:   fromVer,
		ToVersion:     toVer,
		Error:         reason,
		UpdatedAtUnix: m.nowFn().Unix(),
	}
	return WriteStateFile(m.layout.UpgradeStatePath(), sf)
}

func (m *Manager) failStage(msg string) (wsproto.AgentUpgradeAckResponse, error) {
	m.setFailed(msg)
	m.mu.Lock()
	ack := m.buildAckLocked(false, msg)
	m.mu.Unlock()
	return ack, errors.New(msg)
}

func (m *Manager) setFailed(msg string) {
	m.mu.Lock()
	m.state = StateFailed
	m.lastError = msg
	m.mu.Unlock()
}

func (m *Manager) ackLockedFalse(detail string) wsproto.AgentUpgradeAckResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buildAckLocked(false, detail)
}

func (m *Manager) buildAckLocked(ok bool, detail string) wsproto.AgentUpgradeAckResponse {
	return wsproto.AgentUpgradeAckResponse{
		OK:               ok,
		State:            m.state,
		CurrentVersion:   m.currentVersion,
		StagedVersion:    m.stagedVersion,
		ActiveProxyConns: m.activeConnsFn(),
		IdleSeconds:      m.idleSecondsFn(),
		Detail:           detail,
	}
}

func (m *Manager) downloadAndVerifySHA(ctx context.Context, rawURL, dstPath, wantSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	// Attach Agent Bearer token ONLY when downloading from our trusted Panel host.
	if m.agentToken != "" && m.panelHost != "" && strings.Contains(strings.ToLower(rawURL), m.panelHost) {
		req.Header.Set("Authorization", "Bearer "+m.agentToken)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	limited := io.LimitReader(resp.Body, MaxDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(f, h), limited)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 || written > MaxDownloadBytes {
		return fmt.Errorf("unexpected binary size %d bytes", written)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, wantSHA) {
		return fmt.Errorf("sha256 mismatch: got %s want %s", gotSHA, wantSHA)
	}
	return nil
}

func defaultVerifyBinary(ctx context.Context, binPath, expectedVersion string) error {
	cmd := exec.CommandContext(ctx, binPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("exec --version failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	text := strings.TrimSpace(string(out))
	if !strings.Contains(strings.ToLower(text), "lite-agent") {
		return fmt.Errorf("unexpected --version output %q", text)
	}
	wantNorm := buildinfo.NormalizeVersion(expectedVersion)
	if wantNorm != "" && !strings.Contains(strings.ToLower(text), strings.ToLower(wantNorm)) {
		return fmt.Errorf("version mismatch in --version output %q (expected %s)", text, wantNorm)
	}
	return nil
}

// IsWithinMaintenanceWindow checks whether now (converted to tzName, default Asia/Shanghai)
// falls inside [startHHMM, endHHMM). Supports overnight wraparound like 23:00..05:00.
func IsWithinMaintenanceWindow(now time.Time, startHHMM, endHHMM, tzName string) bool {
	sMin, ok1 := parseHHMM(startHHMM)
	eMin, ok2 := parseHHMM(endHHMM)
	if !ok1 || !ok2 {
		return true
	}
	if sMin == eMin {
		return true
	}
	loc := time.FixedZone("CST", 8*3600)
	if strings.TrimSpace(tzName) != "" {
		if loaded, err := time.LoadLocation(strings.TrimSpace(tzName)); err == nil {
			loc = loaded
		}
	}
	local := now.In(loc)
	curMin := local.Hour()*60 + local.Minute()
	if sMin < eMin {
		return curMin >= sMin && curMin < eMin
	}
	// Overnight window (e.g. 23:00 -> 05:00)
	return curMin >= sMin || curMin < eMin
}

func parseHHMM(raw string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func ReadStateFile(path string) (*StateFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sf StateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, err
	}
	return &sf, nil
}

func WriteStateFile(path string, sf StateFile) error {
	raw, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	return agentrt.AtomicWriteFile(path, raw, 0o600)
}

func verifyFileSHA256(path, wantSHA string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), wantSHA), nil
}

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	return agentrt.AtomicWriteFile(dst, data, perm)
}
