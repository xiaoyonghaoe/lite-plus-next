package proxy

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// XrayRunner embeds a real in-process xray-core instance parsed via
// serial.LoadJSONConfig / core.NewWithContext, with reflection-free
// Interceptor dispatcher hooking and automatic rollback on reload failure.
type XrayRunner struct {
	interceptor *Interceptor

	mu        sync.Mutex
	inst      *xraycore.Instance
	activeCfg []byte
}

// NewXrayRunner constructs a real in-process xray-core CoreRunner.
func NewXrayRunner(interceptor *Interceptor) *XrayRunner {
	return &XrayRunner{
		interceptor: interceptor,
	}
}

func (r *XrayRunner) Name() string    { return CoreXray }
func (r *XrayRunner) Version() string { return "v" + xraycore.Version() }

func (r *XrayRunner) Start(ctx context.Context, configJSON []byte) error {
	return r.Reload(ctx, configJSON)
}

// Reload validates & parses configJSON first, stops any running xray-core instance,
// starts the new instance, and automatically rolls back to the previous working config
// if Start fails.
func (r *XrayRunner) Reload(_ context.Context, configJSON []byte) error {
	if len(configJSON) == 0 {
		return fmt.Errorf("xray config is empty")
	}

	// Parse & validate JSON config before touching the running instance.
	if _, err := confserial.LoadJSONConfig(bytes.NewReader(configJSON)); err != nil {
		return fmt.Errorf("xray parse config: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	prevCfg := append([]byte(nil), r.activeCfg...)
	wasRunning := r.inst != nil

	r.stopLocked()

	inst, err := r.startLocked(configJSON)
	if err != nil {
		// Automatic rollback to previous working config if one was active.
		if wasRunning && len(prevCfg) > 0 {
			if rbInst, rbErr := r.startLocked(prevCfg); rbErr == nil {
				r.inst = rbInst
				r.activeCfg = prevCfg
			}
		}
		return err
	}

	r.inst = inst
	r.activeCfg = append([]byte(nil), configJSON...)
	return nil
}

func (r *XrayRunner) Stop(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	r.activeCfg = nil
	return nil
}

func (r *XrayRunner) DrainConnections(_ string) int {
	return 0
}

func (r *XrayRunner) ActiveConfig() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.activeCfg...)
}

func (r *XrayRunner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inst != nil
}

func (r *XrayRunner) startLocked(configJSON []byte) (*xraycore.Instance, error) {
	pbConfig, err := confserial.LoadJSONConfig(bytes.NewReader(configJSON))
	if err != nil {
		return nil, fmt.Errorf("xray load json config: %w", err)
	}
	ctx := context.Background()
	if r.interceptor != nil {
		replaceDefaultDispatcherApp(pbConfig)
		ctx = withXrayInterceptor(ctx, r.interceptor)
	}
	inst, err := xraycore.NewWithContext(ctx, pbConfig)
	if err != nil {
		return nil, fmt.Errorf("xray init instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("xray start instance: %w", err)
	}
	return inst, nil
}

func (r *XrayRunner) stopLocked() {
	if r.inst != nil {
		_ = r.inst.Close()
		r.inst = nil
	}
}

func replaceDefaultDispatcherApp(cfg *xraycore.Config) {
	defaultType := serial.GetMessageType(&dispatcher.Config{})
	custom := serial.ToTypedMessage(wrapperspb.String(xrayInterceptorAppTag))
	replaced := false
	for i, app := range cfg.App {
		if app != nil && app.Type == defaultType {
			cfg.App[i] = custom
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.App = append([]*serial.TypedMessage{custom}, cfg.App...)
	}
}
