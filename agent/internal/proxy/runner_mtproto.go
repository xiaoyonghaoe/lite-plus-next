package proxy

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/mtg-multi/antireplay"
	"github.com/mhsanaei/mtg-multi/events"
	"github.com/mhsanaei/mtg-multi/ipblocklist"
	"github.com/mhsanaei/mtg-multi/logger"
	"github.com/mhsanaei/mtg-multi/mtglib"
	"github.com/mhsanaei/mtg-multi/network"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type activeMTProtoInstance struct {
	proxy     *mtglib.Proxy
	listeners []net.Listener
}

// MTProtoRunner embeds github.com/mhsanaei/mtg-multi/mtglib directly inside lite-agent
// (single binary, zero external sidecar process) with native multi-secret Fake-TLS ("ee..."),
// anti-replay cache, optional ad-tag, optional proxy outbound forwarding via local bridge,
// and automatic rollback on reload failure.
type MTProtoRunner struct {
	interceptor *Interceptor
	log         *slog.Logger

	mu        sync.Mutex
	instances []*activeMTProtoInstance
	lastSpecs []wsproto.ProxyInboundSpec
	lastBridges map[string]*CrossCoreBridge
}

// NewMTProtoRunner constructs an embedded mtg-multi runner.
func NewMTProtoRunner(interceptor *Interceptor, log *slog.Logger) *MTProtoRunner {
	if log == nil {
		log = slog.Default()
	}
	return &MTProtoRunner{
		interceptor: interceptor,
		log:         log,
	}
}

func (r *MTProtoRunner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.instances) > 0
}

func (r *MTProtoRunner) Stop(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	r.lastSpecs = nil
	r.lastBridges = nil
	return nil
}

// Reload starts all MTProto inbounds with their configured secrets and optional outbound bridge.
// Rolls back to previous working MTProto instances if any listener or config fails.
func (r *MTProtoRunner) Reload(ctx context.Context, inbounds []wsproto.ProxyInboundSpec, bridges map[string]*CrossCoreBridge, canOverlap bool) error {
	var mtSpecs []wsproto.ProxyInboundSpec
	for _, inb := range inbounds {
		if effectiveCore(inb) == CoreMTProto {
			mtSpecs = append(mtSpecs, inb)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if len(mtSpecs) == 0 {
		r.stopLocked()
		r.lastSpecs = nil
		r.lastBridges = nil
		return nil
	}

	prevSpecs := append([]wsproto.ProxyInboundSpec(nil), r.lastSpecs...)
	prevBridges := r.lastBridges

	r.stopLocked()

	started, err := r.startLocked(mtSpecs, bridges, canOverlap)
	if err != nil {
		if len(prevSpecs) > 0 {
			if rb, rbErr := r.startLocked(prevSpecs, prevBridges, canOverlap); rbErr == nil {
				r.instances = rb
				r.lastSpecs = prevSpecs
				r.lastBridges = prevBridges
			}
		}
		return err
	}

	r.instances = started
	r.lastSpecs = mtSpecs
	r.lastBridges = bridges
	_ = ctx
	return nil
}

func (r *MTProtoRunner) stopLocked() {
	for _, inst := range r.instances {
		for _, ln := range inst.listeners {
			_ = ln.Close()
		}
		if inst.proxy != nil {
			inst.proxy.Shutdown()
		}
	}
	r.instances = nil
}

func (r *MTProtoRunner) startLocked(specs []wsproto.ProxyInboundSpec, bridges map[string]*CrossCoreBridge, canOverlap bool) ([]*activeMTProtoInstance, error) {
	started := make([]*activeMTProtoInstance, 0, len(specs))
	cleanupStarted := func() {
		for _, inst := range started {
			for _, ln := range inst.listeners {
				_ = ln.Close()
			}
			if inst.proxy != nil {
				inst.proxy.Shutdown()
			}
		}
	}

	for _, inb := range specs {
		inst, err := r.startOneInbound(inb, bridges, canOverlap)
		if err != nil {
			cleanupStarted()
			return nil, err
		}
		started = append(started, inst)
	}
	return started, nil
}

func (r *MTProtoRunner) startOneInbound(inb wsproto.ProxyInboundSpec, bridges map[string]*CrossCoreBridge, canOverlap bool) (*activeMTProtoInstance, error) {
	secretsMap := make(map[string]mtglib.Secret)
	limitsMap := make(map[string]mtglib.SecretLimits)

	// 1. Default inbound-level Fake-TLS secret (allows zero-user standalone migration from 3x-ui).
	if defSec := strings.TrimSpace(strSetting(inb.Settings, "mtproto_secret")); defSec != "" {
		parsed, err := mtglib.ParseSecret(defSec)
		if err != nil {
			return nil, fmt.Errorf("mtproto inbound %q invalid default secret: %w", inb.Tag, err)
		}
		secretsMap["default"] = parsed
	}

	// 2. Per-user granted Fake-TLS secrets (single-port multi-user via mtg-multi).
	for _, cred := range inb.Credentials {
		rawSec := strings.TrimSpace(cred.Password)
		if rawSec == "" {
			continue
		}
		parsed, err := mtglib.ParseSecret(rawSec)
		if err != nil {
			r.log.Warn("skip invalid per-user mtproto secret", "inbound", inb.Tag, "user", cred.AuthUser, "err", err)
			continue
		}
		name := cred.AuthUser
		if name == "" {
			name = cred.UserID
		}
		secretsMap[name] = parsed

		var lim mtglib.SecretLimits
		if cred.QuotaBytes > 0 {
			remaining := cred.QuotaBytes - cred.UsedBytes
			if remaining <= 0 {
				lim.Disabled = true
			} else {
				lim.QuotaBytes = remaining
			}
		}
		if cred.ExpiresAt > 0 {
			lim.ExpiresAt = time.Unix(cred.ExpiresAt, 0).UTC()
		}
		if !lim.IsZero() {
			limitsMap[name] = lim
		}
	}

	if len(secretsMap) == 0 {
		dom := strings.TrimSpace(strSetting(inb.Settings, "mtproto_domain"))
		if dom == "" {
			dom = "www.cloudflare.com"
		}
		secretsMap["default"] = mtglib.GenerateSecret(dom)
	}

	baseDialer, err := network.NewDefaultDialer(network.DefaultTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("mtproto dialer init: %w", err)
	}
	var dialer network.Dialer = baseDialer
	if outTag := strings.TrimSpace(strSetting(inb.Settings, "mtproto_outbound_tag")); outTag != "" && outTag != "direct" && outTag != "block" {
		if bridges != nil {
			if b, ok := bridges[outTag]; ok && b != nil && b.Port > 0 {
				proxyURL := &url.URL{
					Scheme: "socks5",
					User:   url.UserPassword(b.Username, b.Password),
					Host:   fmt.Sprintf("127.0.0.1:%d", b.Port),
				}
				sd, serr := network.NewSocks5Dialer(baseDialer, proxyURL)
				if serr != nil {
					return nil, fmt.Errorf("mtproto socks5 bridge dialer for %q: %w", outTag, serr)
				}
				dialer = sd
			}
		}
	}

	mtgNet, err := network.NewNetwork(dialer, "lite-agent", "1.1.1.1", network.DefaultTimeout)
	if err != nil {
		return nil, fmt.Errorf("mtproto network init: %w", err)
	}

	opts := mtglib.ProxyOpts{
		Secrets:         secretsMap,
		Network:         mtgNet,
		AntiReplayCache: antireplay.NewStableBloomFilter(antireplay.DefaultStableBloomFilterMaxSize, antireplay.DefaultStableBloomFilterErrorRate),
		IPBlocklist:     ipblocklist.NewNoop(),
		IPAllowlist:     ipblocklist.NewNoop(),
		EventStream:     events.NewNoopStream(),
		Logger:          logger.NewNoopLogger(),
	}

	var globalAdTag *[mtglib.AdTagLength]byte
	if adTagHex := strings.TrimSpace(strSetting(inb.Settings, "mtproto_ad_tag")); adTagHex != "" {
		if rawTag, decErr := hex.DecodeString(adTagHex); decErr == nil && len(rawTag) == mtglib.AdTagLength {
			var tagArr [mtglib.AdTagLength]byte
			copy(tagArr[:], rawTag)
			globalAdTag = &tagArr
		}
	}

	px, err := mtglib.NewProxy(opts)
	if err != nil {
		return nil, fmt.Errorf("mtproto create proxy %q: %w", inb.Tag, err)
	}
	if len(limitsMap) > 0 || globalAdTag != nil {
		if err := px.ReplaceSecrets(mtglib.SecretConfig{
			Secrets:     secretsMap,
			GlobalAdTag: globalAdTag,
			Limits:      limitsMap,
		}); err != nil {
			px.Shutdown()
			return nil, fmt.Errorf("mtproto apply secret config %q: %w", inb.Tag, err)
		}
	}

	addrs := FoldListenAddresses(inb.Listen, inb.Stack, canOverlap)
	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		netKind := "tcp"
		if addr == "0.0.0.0" {
			netKind = "tcp4"
		} else if addr == "::" && !canOverlap {
			netKind = "tcp6"
		}
		ln, lerr := net.Listen(netKind, net.JoinHostPort(addr, fmt.Sprintf("%d", inb.Port)))
		if lerr != nil {
			for _, prev := range listeners {
				_ = prev.Close()
			}
			px.Shutdown()
			return nil, fmt.Errorf("mtproto listen %s:%d: %w", addr, inb.Port, lerr)
		}
		listeners = append(listeners, ln)
	}

	for _, ln := range listeners {
		l := ln
		go func() {
			_ = px.Serve(l)
		}()
	}

	return &activeMTProtoInstance{
		proxy:     px,
		listeners: listeners,
	}, nil
}
