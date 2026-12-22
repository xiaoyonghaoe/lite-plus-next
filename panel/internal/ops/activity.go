package ops

import (
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const defaultAdminActiveWindow = 60 * time.Second

// ActivityTracker tracks authenticated admin HTTP activity with a rolling 60-second active window.
// On idle -> fast transition it broadcasts lightweight agent.config.apply{IntervalMode:"fast"}
// to all connected nodes; after the active window expires without activity it transitions
// fast -> idle and broadcasts agent.config.apply{IntervalMode:"idle"}.
type ActivityTracker struct {
	mu      sync.Mutex
	hub     *ws.Hub
	window  time.Duration
	mode    string
	timer   *time.Timer
	stopped bool
}

// NewActivityTracker constructs an ActivityTracker with the given active window (defaults to 60s).
func NewActivityTracker(hub *ws.Hub, window time.Duration) *ActivityTracker {
	if window <= 0 {
		window = defaultAdminActiveWindow
	}
	return &ActivityTracker{
		hub:    hub,
		window: window,
		mode:   wsproto.IntervalModeIdle,
	}
}

// SetHub updates the WSS hub targeted by mode broadcasts.
func (t *ActivityTracker) SetHub(hub *ws.Hub) {
	t.mu.Lock()
	t.hub = hub
	t.mu.Unlock()
}

// SetWindow updates the active window duration (primarily for deterministic tests).
func (t *ActivityTracker) SetWindow(window time.Duration) {
	if window <= 0 {
		return
	}
	t.mu.Lock()
	t.window = window
	t.mu.Unlock()
}

// CurrentMode returns the current reporting mode ("fast" or "idle").
func (t *ActivityTracker) CurrentMode() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.mode
}

// Touch records admin HTTP activity, extending the active window and broadcasting "fast" on idle -> fast transition.
func (t *ActivityTracker) Touch() {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(t.window, t.onIdleTimeout)
	changed := false
	if t.mode != wsproto.IntervalModeFast {
		t.mode = wsproto.IntervalModeFast
		changed = true
	}
	hub := t.hub
	t.mu.Unlock()

	if changed {
		broadcastIntervalMode(hub, wsproto.IntervalModeFast)
	}
}

func (t *ActivityTracker) onIdleTimeout() {
	t.mu.Lock()
	if t.stopped || t.mode == wsproto.IntervalModeIdle {
		t.mu.Unlock()
		return
	}
	t.mode = wsproto.IntervalModeIdle
	t.timer = nil
	hub := t.hub
	t.mu.Unlock()

	broadcastIntervalMode(hub, wsproto.IntervalModeIdle)
}

// Stop cancels any active idle timer (called on panel shutdown).
func (t *ActivityTracker) Stop() {
	t.mu.Lock()
	t.stopped = true
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	t.mu.Unlock()
}

func broadcastIntervalMode(hub *ws.Hub, mode string) {
	if hub == nil {
		return
	}
	frame, err := wsproto.NewFrame(wsproto.TypeAgentConfigApply, "", 0, wsproto.AgentConfigApplyPayload{
		IntervalMode: mode,
	})
	if err != nil {
		return
	}
	for _, nodeUUID := range hub.OnlineNodes() {
		_ = hub.SendFrame(nodeUUID, frame)
	}
}

// TouchAdminActivity notifies the ops ActivityTracker that an authenticated admin request occurred.
func (s *Service) TouchAdminActivity() {
	if s.activity != nil {
		s.activity.Touch()
	}
}

// CurrentIntervalMode returns the current adaptive metrics reporting mode ("fast" or "idle").
func (s *Service) CurrentIntervalMode() string {
	if s.activity == nil {
		return wsproto.IntervalModeIdle
	}
	return s.activity.CurrentMode()
}

// SetAdminActivityWindow overrides the adaptive fast/idle inactivity window (for tests).
func (s *Service) SetAdminActivityWindow(window time.Duration) {
	if s.activity != nil {
		s.activity.SetWindow(window)
	}
}
