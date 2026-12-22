package protection

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
)

const (
	MaxDetectorKeys    = 50000 // Locked 50k key cap (Spec Section 3.2)
	CursorFlushDelay   = 5 * time.Second
	LogFormatCaddyJSON = "caddy_json"
	LogFormatNginxComb = "nginx_combined"
	LogFormatNginxJSON = "nginx_json"
	LogFormatSSHD      = "sshd"
	LogFormatJournal   = "journal:sshd"
)

// LogSourceConfig defines an L7 log watcher source.
type LogSourceConfig struct {
	ID         string `json:"id"`
	Format     string `json:"format"`      // caddy_json | nginx_combined | nginx_json | sshd | journal:sshd
	Path       string `json:"path"`        // file path or "journal:sshd"
	DeployMode string `json:"deploy_mode"` // direct | proxy (proxy STRICTLY forbids enforce!)
}

// L7PolicyRule defines fixed-window frequency and path-scan detection thresholds.
type L7PolicyRule struct {
	ID               string
	SourceID         string
	Mode             string // observe | enforce
	RequestThreshold int
	RequestWindowSec int
	Paths            []string
	PathStatus       []int
	PathThreshold    int
	PathWindowSec    int
	BanDurationSec   int
	GroupID          string
}

// ParsedLogEvent is the normalized record emitted by all 4 L7 log parsers.
type ParsedLogEvent struct {
	IP      string
	Path    string
	Status  int
	SSHFail bool
}

// L7Hit represents a triggered frequency or path-scan detection event.
type L7Hit struct {
	PolicyID    string
	SourceID    string
	IP          string
	Reason      string // high_freq | path_scan | ssh_bruteforce
	Mode        string // observe | enforce
	Count       int
	BanDuration int
	GroupID     string
}

var (
	nginxCombinedRe = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+([^\s?"]+)(?:\?[^\s"]*)?\s+HTTP/[^"]+"\s+(\d{3})\b`)
	sshdFailedRe    = regexp.MustCompile(`(?:Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*([0-9a-fA-F:.]+)`)
)

// ParseLogLine parses a single log line using one of the 4 supported formats:
// caddy_json, nginx_combined, nginx_json, sshd / journal:sshd.
func ParseLogLine(format, line string) (ParsedLogEvent, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return ParsedLogEvent{}, false
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case LogFormatCaddyJSON:
		var rec struct {
			Status  int `json:"status"`
			Request struct {
				RemoteIP string `json:"remote_ip"`
				ClientIP string `json:"client_ip"`
				URI      string `json:"uri"`
			} `json:"request"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return ParsedLogEvent{}, false
		}
		ip := rec.Request.ClientIP
		if ip == "" {
			ip = rec.Request.RemoteIP
		}
		ip = stripPort(ip)
		if _, err := netip.ParseAddr(ip); err != nil {
			return ParsedLogEvent{}, false
		}
		path := rec.Request.URI
		if idx := strings.IndexByte(path, '?'); idx >= 0 {
			path = path[:idx]
		}
		return ParsedLogEvent{IP: ip, Path: path, Status: rec.Status}, true

	case LogFormatNginxJSON:
		var rec struct {
			RemoteAddr string `json:"remote_addr"`
			ClientIP   string `json:"client_ip"`
			URI        string `json:"request_uri"`
			Path       string `json:"uri"`
			Status     any    `json:"status"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return ParsedLogEvent{}, false
		}
		ip := rec.ClientIP
		if ip == "" {
			ip = rec.RemoteAddr
		}
		ip = stripPort(ip)
		if _, err := netip.ParseAddr(ip); err != nil {
			return ParsedLogEvent{}, false
		}
		p := rec.URI
		if p == "" {
			p = rec.Path
		}
		if idx := strings.IndexByte(p, '?'); idx >= 0 {
			p = p[:idx]
		}
		st := 0
		switch v := rec.Status.(type) {
		case float64:
			st = int(v)
		case string:
			st, _ = strconv.Atoi(v)
		}
		return ParsedLogEvent{IP: ip, Path: p, Status: st}, true

	case LogFormatNginxComb:
		m := nginxCombinedRe.FindStringSubmatch(line)
		if len(m) != 4 {
			return ParsedLogEvent{}, false
		}
		ip := stripPort(m[1])
		if _, err := netip.ParseAddr(ip); err != nil {
			return ParsedLogEvent{}, false
		}
		st, _ := strconv.Atoi(m[3])
		return ParsedLogEvent{IP: ip, Path: m[2], Status: st}, true

	case LogFormatSSHD, LogFormatJournal:
		m := sshdFailedRe.FindStringSubmatch(line)
		if len(m) != 2 {
			return ParsedLogEvent{}, false
		}
		ip := stripPort(m[1])
		if _, err := netip.ParseAddr(ip); err != nil {
			return ParsedLogEvent{}, false
		}
		return ParsedLogEvent{IP: ip, SSHFail: true}, true
	}
	return ParsedLogEvent{}, false
}

// ValidateSourcesAndPolicies enforces Spec Section 3.2 hard guards:
// 1. At most 1 sshd/journal:sshd source per node (prevents double counting).
// 2. Proxy-mode enforce guard: log sources with deploy_mode == "proxy" forbid mode == "enforce".
// 3. sshd sources clear path fields.
func ValidateSourcesAndPolicies(sources []LogSourceConfig, policies []L7PolicyRule) ([]L7PolicyRule, error) {
	sshdCount := 0
	srcByID := make(map[string]LogSourceConfig, len(sources))
	for _, s := range sources {
		f := strings.ToLower(strings.TrimSpace(s.Format))
		if f == LogFormatSSHD || f == LogFormatJournal || strings.EqualFold(s.Path, LogFormatJournal) {
			sshdCount++
			if sshdCount > 1 {
				return nil, fmt.Errorf("at most 1 sshd log source is allowed per node")
			}
		}
		srcByID[s.ID] = s
	}

	out := make([]L7PolicyRule, 0, len(policies))
	for _, p := range policies {
		src, ok := srcByID[p.SourceID]
		if ok {
			if strings.EqualFold(src.DeployMode, "proxy") && strings.EqualFold(p.Mode, "enforce") {
				return nil, fmt.Errorf("policy %q cannot use mode=enforce on proxy-mode log source %q", p.ID, src.ID)
			}
			f := strings.ToLower(strings.TrimSpace(src.Format))
			if f == LogFormatSSHD || f == LogFormatJournal {
				p.Paths = nil
				p.PathStatus = nil
				p.PathThreshold = 0
			}
		}
		out = append(out, p)
	}
	return out, nil
}

type windowBucket struct {
	windowID int64
	count    int
}

type fileCursor struct {
	Path          string `json:"path"`
	Offset        int64  `json:"offset"`
	Size          int64  `json:"size"`
	JournalCursor string `json:"journal_cursor,omitempty"`
}

// JournalRunner executes a systemd journal query for a unit starting after afterCursor
// and returns newline-delimited JSON journal entries.
type JournalRunner func(ctx context.Context, unit, afterCursor string) ([]byte, error)

// LogWatcher runs L7 log tailing with delayed merged cursor persistence and 50,000-key fixed-window detection.
type LogWatcher struct {
	cursorPath    string
	nowFn         func() time.Time
	journalRunner JournalRunner

	mu          sync.Mutex
	sources     map[string]LogSourceConfig
	policies    []L7PolicyRule
	reqCounters map[string]windowBucket // key: policyID + "|" + ip
	pthCounters map[string]windowBucket // key: policyID + "|" + ip
	cursors     map[string]fileCursor
	cursorDirty bool
}

// NewLogWatcher initializes a LogWatcher with cursor persistence at cursorPath.
func NewLogWatcher(cursorPath string) *LogWatcher {
	w := &LogWatcher{
		cursorPath:    cursorPath,
		nowFn:         func() time.Time { return time.Now().UTC() },
		journalRunner: defaultJournalRunner,
		sources:       make(map[string]LogSourceConfig),
		reqCounters:   make(map[string]windowBucket),
		pthCounters:   make(map[string]windowBucket),
		cursors:       make(map[string]fileCursor),
	}
	w.loadCursors()
	return w
}

// SetJournalRunner overrides the journalctl executor (intended for unit tests).
func (w *LogWatcher) SetJournalRunner(fn JournalRunner) {
	w.mu.Lock()
	if fn != nil {
		w.journalRunner = fn
	} else {
		w.journalRunner = defaultJournalRunner
	}
	w.mu.Unlock()
}

func defaultJournalRunner(ctx context.Context, unit, afterCursor string) ([]byte, error) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return nil, err
	}
	args := []string{"--no-pager", "--output=json", "--lines=500"}
	u := strings.TrimSpace(unit)
	if u == "" || strings.EqualFold(u, "sshd") {
		args = append(args, "-u", "sshd", "-u", "ssh")
	} else {
		args = append(args, "-u", u)
	}
	if afterCursor != "" {
		args = append(args, "--after-cursor", afterCursor)
	} else {
		args = append(args, "--since", "1 minute ago")
	}
	return exec.CommandContext(ctx, "journalctl", args...).Output()
}

// Configure validates and installs sources and policies.
func (w *LogWatcher) Configure(sources []LogSourceConfig, policies []L7PolicyRule) error {
	normPolicies, err := ValidateSourcesAndPolicies(sources, policies)
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.sources = make(map[string]LogSourceConfig, len(sources))
	for _, s := range sources {
		w.sources[s.ID] = s
	}
	w.policies = normPolicies
	w.mu.Unlock()
	return nil
}

// ProcessLine parses a single line from sourceID and returns any triggered L7 hits.
func (w *LogWatcher) ProcessLine(sourceID, line string) []L7Hit {
	w.mu.Lock()
	src, ok := w.sources[sourceID]
	if !ok {
		w.mu.Unlock()
		return nil
	}
	policies := append([]L7PolicyRule(nil), w.policies...)
	w.mu.Unlock()

	ev, parsed := ParseLogLine(src.Format, line)
	if !parsed {
		return nil
	}

	now := w.nowFn().Unix()
	var hits []L7Hit

	w.mu.Lock()
	defer w.mu.Unlock()

	for _, pol := range policies {
		if pol.SourceID != sourceID {
			continue
		}
		key := pol.ID + "|" + ev.IP

		// 1. High-frequency / SSH brute-force fixed-window counter.
		if pol.RequestThreshold > 0 && pol.RequestWindowSec > 0 {
			winID := now / int64(pol.RequestWindowSec)
			cnt := bumpWindowCounter(w.reqCounters, key, winID)
			if cnt == pol.RequestThreshold {
				reason := "high_freq"
				if ev.SSHFail {
					reason = "ssh_bruteforce"
				}
				hits = append(hits, L7Hit{
					PolicyID:    pol.ID,
					SourceID:    sourceID,
					IP:          ev.IP,
					Reason:      reason,
					Mode:        pol.Mode,
					Count:       cnt,
					BanDuration: pol.BanDurationSec,
					GroupID:     pol.GroupID,
				})
			}
		}

		// 2. Path scanning detector.
		if pol.PathThreshold > 0 && pol.PathWindowSec > 0 && matchPathAndStatus(ev, pol.Paths, pol.PathStatus) {
			winID := now / int64(pol.PathWindowSec)
			cnt := bumpWindowCounter(w.pthCounters, key, winID)
			if cnt == pol.PathThreshold {
				hits = append(hits, L7Hit{
					PolicyID:    pol.ID,
					SourceID:    sourceID,
					IP:          ev.IP,
					Reason:      "path_scan",
					Mode:        pol.Mode,
					Count:       cnt,
					BanDuration: pol.BanDurationSec,
					GroupID:     pol.GroupID,
				})
			}
		}
	}
	return hits
}

// TailFileOnce reads new lines from a file or systemd journal (`journal:<unit>`) source,
// handling truncation/rotation and journal cursors safely, and marks the cursor dirty for delayed merged flush.
func (w *LogWatcher) TailFileOnce(sourceID string) ([]L7Hit, error) {
	w.mu.Lock()
	src, ok := w.sources[sourceID]
	cur := w.cursors[sourceID]
	runner := w.journalRunner
	w.mu.Unlock()
	if !ok || src.Path == "" {
		return nil, nil
	}
	if strings.HasPrefix(src.Path, "journal:") {
		return w.tailJournalOnce(sourceID, src, cur, runner)
	}

	st, err := os.Stat(src.Path)
	if err != nil {
		return nil, err
	}
	offset := cur.Offset
	if st.Size() < offset {
		// File was rotated or truncated; restart from beginning.
		offset = 0
	}

	f, err := os.Open(src.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, err
		}
	}

	var allHits []L7Hit
	reader := bufio.NewReader(f)
	newOffset := offset
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			newOffset += int64(len(line))
			allHits = append(allHits, w.ProcessLine(sourceID, line)...)
		}
		if err != nil {
			break
		}
	}

	if newOffset != cur.Offset || st.Size() != cur.Size {
		w.mu.Lock()
		w.cursors[sourceID] = fileCursor{Path: src.Path, Offset: newOffset, Size: st.Size()}
		w.cursorDirty = true
		w.mu.Unlock()
	}
	return allHits, nil
}

func (w *LogWatcher) tailJournalOnce(sourceID string, src LogSourceConfig, cur fileCursor, runner JournalRunner) ([]L7Hit, error) {
	if runner == nil {
		return nil, nil
	}
	unit := strings.TrimSpace(strings.TrimPrefix(src.Path, "journal:"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	raw, err := runner(ctx, unit, cur.JournalCursor)
	if err != nil {
		return nil, err
	}

	var allHits []L7Hit
	lastCursor := cur.JournalCursor
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var entry struct {
				Cursor  string `json:"__CURSOR"`
				Message any    `json:"MESSAGE"`
			}
			if err := json.Unmarshal([]byte(line), &entry); err == nil {
				if entry.Cursor != "" {
					lastCursor = entry.Cursor
				}
				if msg, ok := entry.Message.(string); ok && msg != "" {
					allHits = append(allHits, w.ProcessLine(sourceID, msg)...)
				}
				continue
			}
		}
		allHits = append(allHits, w.ProcessLine(sourceID, line)...)
	}

	if lastCursor != cur.JournalCursor {
		w.mu.Lock()
		w.cursors[sourceID] = fileCursor{Path: src.Path, JournalCursor: lastCursor}
		w.cursorDirty = true
		w.mu.Unlock()
	}
	return allHits, nil
}

// SourceIDs returns a snapshot of all configured log source IDs.
func (w *LogWatcher) SourceIDs() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	ids := make([]string, 0, len(w.sources))
	for id := range w.sources {
		ids = append(ids, id)
	}
	return ids
}

// TailAllOnce polls all configured file-based log sources once and returns all triggered L7 hits.
func (w *LogWatcher) TailAllOnce() []L7Hit {
	ids := w.SourceIDs()
	var hits []L7Hit
	for _, id := range ids {
		h, err := w.TailFileOnce(id)
		if err == nil && len(h) > 0 {
			hits = append(hits, h...)
		}
	}
	return hits
}

// FlushCursors atomically persists dirty log cursors to disk (called on a delayed schedule, never every second).
func (w *LogWatcher) FlushCursors() error {
	w.mu.Lock()
	if !w.cursorDirty || w.cursorPath == "" {
		w.mu.Unlock()
		return nil
	}
	snap := make(map[string]fileCursor, len(w.cursors))
	for k, v := range w.cursors {
		snap[k] = v
	}
	w.cursorDirty = false
	w.mu.Unlock()

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return agentrt.AtomicWriteFile(w.cursorPath, data, 0o600)
}

// StartCursorFlushLoop periodically flushes dirty cursors using delayed merged writes.
func (w *LogWatcher) StartCursorFlushLoop(ctx context.Context) {
	ticker := time.NewTicker(CursorFlushDelay)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = w.FlushCursors()
				return
			case <-ticker.C:
				_ = w.FlushCursors()
			}
		}
	}()
}

func (w *LogWatcher) loadCursors() {
	if w.cursorPath == "" {
		return
	}
	raw, err := os.ReadFile(w.cursorPath)
	if err != nil || len(raw) == 0 {
		return
	}
	_ = json.Unmarshal(raw, &w.cursors)
}

func bumpWindowCounter(m map[string]windowBucket, key string, winID int64) int {
	if b, exists := m[key]; exists {
		if b.windowID == winID {
			b.count++
		} else {
			b.windowID = winID
			b.count = 1
		}
		m[key] = b
		return b.count
	}
	if len(m) >= MaxDetectorKeys {
		// Evict stale entries from older windows first.
		for k, v := range m {
			if v.windowID < winID {
				delete(m, k)
			}
		}
		if len(m) >= MaxDetectorKeys {
			return 0
		}
	}
	m[key] = windowBucket{windowID: winID, count: 1}
	return 1
}

func matchPathAndStatus(ev ParsedLogEvent, paths []string, statuses []int) bool {
	if len(paths) > 0 {
		matched := false
		for _, p := range paths {
			if ev.Path == p || strings.HasPrefix(ev.Path, p) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(statuses) > 0 {
		matched := false
		for _, s := range statuses {
			if ev.Status == s {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func stripPort(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") {
		if idx := strings.IndexByte(s, ']'); idx > 0 {
			return s[1:idx]
		}
	}
	if strings.Count(s, ":") == 1 {
		if idx := strings.LastIndexByte(s, ':'); idx > 0 {
			return s[:idx]
		}
	}
	return s
}
