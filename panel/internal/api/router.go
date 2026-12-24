package api

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
)

// ModuleRegistrar allows Phase 2 feature modules (nodemgt, sub, cf, ops, billing, notify, ai)
// to mount their locked /api/v1/* handlers without touching Milestone 1 core routing.
type ModuleRegistrar func(mux *http.ServeMux, deps RouteDeps)

// RouteDeps exposes shared auth, audit, and WSS hub dependencies to mounted Phase 2 modules.
type RouteDeps struct {
	Auth            *auth.Service
	Audit           *audit.Service
	Hub             *ws.Hub
	RegisterDynamic func(fn func(w http.ResponseWriter, r *http.Request) bool)
}

// Server wires all Milestone 1 HTTP routes, middleware, WSS hub, and Phase 2 mount hooks.
type Server struct {
	cfg             config.Config
	auth            *auth.Service
	audit           *audit.Service
	hub             *ws.Hub
	mux             *http.ServeMux
	dynamicHandlers []func(w http.ResponseWriter, r *http.Request) bool
	panelAccessGate func(r *http.Request) bool
	onTOTPChanged   func(ctx context.Context, enabled bool)
}

// NewServer constructs the HTTP router with all Milestone 1 endpoints and optional Phase 2 registrars.
func NewServer(cfg config.Config, authSvc *auth.Service, auditSvc *audit.Service, hub *ws.Hub, modules ...ModuleRegistrar) *Server {
	s := &Server{
		cfg:   cfg,
		auth:  authSvc,
		audit: auditSvc,
		hub:   hub,
		mux:   http.NewServeMux(),
	}
	s.registerMilestone1Routes()

	deps := RouteDeps{
		Auth:  authSvc,
		Audit: auditSvc,
		Hub:   hub,
		RegisterDynamic: func(fn func(w http.ResponseWriter, r *http.Request) bool) {
			if fn != nil {
				s.dynamicHandlers = append(s.dynamicHandlers, fn)
			}
		},
	}
	for _, register := range modules {
		if register != nil {
			register(s.mux, deps)
		}
	}

	if cfg.StaticWebDir != "" {
		s.mux.Handle("/", s.spaFileServer(cfg.StaticWebDir))
	}
	return s
}

func (s *Server) registerMilestone1Routes() {
	m := s.mux

	// Public health, install, login & passkey login endpoints
	m.HandleFunc("GET /api/v1/health", s.handleHealth)
	m.HandleFunc("GET /api/v1/install/status", s.handleInstallStatus)
	m.HandleFunc("POST /api/v1/install/setup", s.handleInstallSetup)
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/login/totp", s.handleLoginTOTP)
	m.HandleFunc("POST /api/v1/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
	m.HandleFunc("POST /api/v1/auth/passkey/login/finish", s.handlePasskeyLoginFinish)

	// Agent multiplexed WSS endpoint
	m.Handle("/api/agent/ws", s.hub)

	// Authenticated routes (Cookie Session or Bearer Token)
	authed := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(h)
	}
	readScoped := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(s.auth.RequireScope(auth.ScopeAIRead, s.audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(s.auth.RequireSessionOnly(s.audit)(h))
	}
	sessionStepUp := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(s.auth.RequireSessionOnly(s.audit)(s.auth.RequireStepUp()(h)))
	}

	m.Handle("GET /api/v1/auth/me", authed(s.handleMe))
	m.Handle("POST /api/v1/auth/logout", authed(s.handleLogout))
	m.Handle("POST /api/v1/auth/session/touch", sessionOnly(s.handleSessionTouch))
	m.Handle("PUT /api/v1/auth/password-login", sessionOnly(s.handleSetPasswordEnabled))

	// TOTP & Step-Up (Session-only; disable requires step-up)
	m.Handle("POST /api/v1/auth/totp/setup", sessionOnly(s.handleTOTPSetup))
	m.Handle("POST /api/v1/auth/totp/confirm", sessionOnly(s.handleTOTPConfirm))
	m.Handle("POST /api/v1/auth/totp/disable", sessionStepUp(s.handleTOTPDisable))
	m.Handle("POST /api/v1/auth/step-up/totp", sessionOnly(s.handleStepUpTOTP))

	// Passkey management (Session-only)
	m.Handle("GET /api/v1/auth/passkeys", sessionOnly(s.handleListPasskeys))
	m.Handle("POST /api/v1/auth/passkeys/register/begin", sessionOnly(s.handlePasskeyRegisterBegin))
	m.Handle("POST /api/v1/auth/passkeys/register/finish", sessionOnly(s.handlePasskeyRegisterFinish))
	m.Handle("PATCH /api/v1/auth/passkeys/{id}", sessionOnly(s.handlePasskeyRename))
	m.Handle("DELETE /api/v1/auth/passkeys/{id}", sessionOnly(s.handlePasskeyDelete))

	// Scoped AI / Site API Tokens (Session-only management)
	m.Handle("GET /api/v1/tokens", sessionOnly(s.handleListTokens))
	m.Handle("POST /api/v1/tokens", sessionOnly(s.handleCreateToken))
	m.Handle("DELETE /api/v1/tokens/{id}", sessionOnly(s.handleDeleteToken))

	// Structured Audit Logs (Admin session or ai:read+)
	m.Handle("GET /api/v1/audit-logs", readScoped(s.handleListAuditLogs))
}

// SetOnAdminActivity registers a hook fired on authenticated admin/API HTTP requests
// (used to drive adaptive fast/idle agent reporting cadence).
func (s *Server) SetOnAdminActivity(fn func()) {
	if s.auth != nil {
		s.auth.SetOnActivity(fn)
	}
}

// SetOnTOTPChanged registers a hook invoked whenever admin TOTP 2FA is enabled or disabled
// (used to auto-sync the shared TOTP secret with isolated SSH 2FA KV).
func (s *Server) SetOnTOTPChanged(fn func(ctx context.Context, enabled bool)) {
	s.onTOTPChanged = fn
}

// SetPanelAccessGate registers an optional outer middleware gate enforcing panel public access lockdown.
func (s *Server) SetPanelAccessGate(fn func(r *http.Request) bool) {
	s.panelAccessGate = fn
}

// Handler returns the root http.Handler wrapped with access gate, CORS headers, and dynamic non-API dispatchers.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	if len(s.dynamicHandlers) > 0 {
		dyn := append([]func(http.ResponseWriter, *http.Request) bool(nil), s.dynamicHandlers...)
		next := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
				for _, fn := range dyn {
					if fn(w, r) {
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	h = s.corsMiddleware(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.panelAccessGate != nil && !s.panelAccessGate(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(s.cfg.CORSAllowedOrigins))
	for _, origin := range s.cfg.CORSAllowedOrigins {
		allowed[origin] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, ok := allowed[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Lite-Client, X-Passkey-Challenge-ID, Idempotency-Key")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Vary", "Origin")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isStaticAssetPath(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".ico", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".avif",
		".css", ".js", ".mjs", ".map", ".wasm",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		".json", ".txt", ".xml", ".pdf":
		return true
	}
	return false
}

func (s *Server) spaFileServer(root string) http.Handler {
	fsHandler := http.FileServer(http.Dir(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		candidate := filepath.Join(root, clean)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			fsHandler.ServeHTTP(w, r)
			return
		}
		// Never mis-serve index.html (200 text/html) for missing static assets (.ico, .svg, .png, .js, etc.).
		if isStaticAssetPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(root, "index.html"))
	})
}
