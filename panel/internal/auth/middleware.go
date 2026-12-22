package auth

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

type contextKey string

const principalContextKey contextKey = "lite_auth_principal"

// Principal represents the authenticated caller extracted from Session Cookie or Bearer Token.
type Principal struct {
	AuthMethod       string // "session" | "token"
	ActorType        string // "admin" | "ai"
	AdminID          string
	Username         string
	SessionID        string
	TokenID          string
	TokenName        string
	ClientName       string
	Scope            Scope
	StepUpVerifiedAt *time.Time
}

// PrincipalFromContext retrieves the authenticated Principal if present.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalContextKey).(*Principal)
	return p, ok && p != nil
}

// ClientIP extracts a clean client IP from X-Forwarded-For / X-Real-IP / RemoteAddr.
func ClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// Authenticate resolves either Bearer API Token or HttpOnly Session Cookie into request context.
func (s *Service) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			rawToken := strings.TrimSpace(authHeader[7:])
			tok, adminID, err := s.ValidateAPIToken(r.Context(), rawToken)
			if err != nil {
				apierr.WriteError(w, err)
				return
			}
			actorType := audit.ActorAI
			if tok.Scope == ScopeSiteAPI {
				actorType = audit.ActorSystem
			}
			clientName := strings.TrimSpace(r.Header.Get("X-Lite-Client"))
			if clientName == "" {
				clientName = tok.Name
			}
			p := &Principal{
				AuthMethod: "token",
				ActorType:  actorType,
				AdminID:    adminID,
				TokenID:    tok.ID,
				TokenName:  tok.Name,
				ClientName: clientName,
				Scope:      tok.Scope,
			}
			s.notifyActivity()
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey, p)))
			return
		}

		cookie, err := r.Cookie(SessionCookieName)
		if err != nil || strings.TrimSpace(cookie.Value) == "" {
			apierr.WriteError(w, apierr.Unauthorized(apierr.CodeAuthRequired, "authentication required"))
			return
		}
		sess, err := s.ValidateSession(r.Context(), cookie.Value)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		p := &Principal{
			AuthMethod:       "session",
			ActorType:        audit.ActorAdmin,
			AdminID:          sess.AdminID,
			Username:         sess.Username,
			SessionID:        sess.ID,
			ClientName:       "web-admin",
			Scope:            ScopeSession,
			StepUpVerifiedAt: sess.StepUpVerifiedAt,
		}
		s.notifyActivity()
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey, p)))
	})
}

// RequireScope enforces that the authenticated caller has at least required scope.
func (s *Service) RequireScope(required Scope, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFromContext(r.Context())
			if !ok {
				apierr.WriteError(w, apierr.Unauthorized(apierr.CodeAuthRequired, "authentication required"))
				return
			}
			if !ScopeAllows(p.Scope, required) {
				if auditSvc != nil {
					_ = auditSvc.RecordMap(r.Context(), audit.Entry{
						ActorType:  p.ActorType,
						ActorID:    p.AdminID,
						TokenID:    p.TokenID,
						ClientName: p.ClientName,
						Action:     r.Method + " " + r.URL.Path,
						IP:         ClientIP(r),
						Status:     audit.StatusDenied,
					}, map[string]any{
						"granted_scope":  p.Scope,
						"required_scope": required,
					})
				}
				apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthForbiddenScope,
					"insufficient token scope for this operation").
					WithSuggestion("use a token with scope "+string(required)+" or sign in via admin session"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireSessionOnly forbids API/AI/Site tokens and requires an interactive admin browser session.
func (s *Service) RequireSessionOnly(auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFromContext(r.Context())
			if !ok {
				apierr.WriteError(w, apierr.Unauthorized(apierr.CodeAuthRequired, "authentication required"))
				return
			}
			if p.AuthMethod != "session" {
				if auditSvc != nil {
					_ = auditSvc.RecordMap(r.Context(), audit.Entry{
						ActorType:  p.ActorType,
						ActorID:    p.AdminID,
						TokenID:    p.TokenID,
						ClientName: p.ClientName,
						Action:     r.Method + " " + r.URL.Path,
						IP:         ClientIP(r),
						Status:     audit.StatusDenied,
					}, map[string]any{"reason": "session_only_required"})
				}
				apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthSessionOnly,
					"this security-sensitive endpoint requires an interactive admin session").
					WithSuggestion("sign in through the web admin console"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireStepUp enforces recent TOTP/Passkey step-up confirmation on sensitive session actions.
func (s *Service) RequireStepUp() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFromContext(r.Context())
			if !ok || p.AuthMethod != "session" {
				apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthSessionOnly, "interactive admin session required"))
				return
			}
			if p.StepUpVerifiedAt == nil || s.now().Sub(*p.StepUpVerifiedAt) > s.cfg.StepUpTTL {
				apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthStepUpRequired,
					"step-up verification is required for this sensitive operation").
					WithSuggestion("verify TOTP via POST /api/v1/auth/step-up/totp and retry"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
