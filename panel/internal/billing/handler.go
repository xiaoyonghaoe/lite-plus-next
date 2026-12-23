package billing

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// RegisterRoutes mounts the billing REST endpoints onto mux (matching api.ModuleRegistrar).
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireSessionOnly(deps.Audit)(h))
	}

	mux.Handle("GET /api/v1/billing/fx", readScoped(s.handleGetFX))
	mux.Handle("POST /api/v1/billing/fx/refresh", sessionOnly(s.handleRefreshFX(deps.Audit)))

	mux.Handle("GET /api/v1/billing/records", readScoped(s.handleListRecords))
	mux.Handle("POST /api/v1/billing/records", sessionOnly(s.handleCreateRecord(deps.Audit)))
	mux.Handle("DELETE /api/v1/billing/records/{id}", sessionOnly(s.handleDeleteRecord(deps.Audit)))

	mux.Handle("GET /api/v1/billing/overview", readScoped(s.handleGetOverview))
	mux.Handle("GET /api/v1/billing/renewal-plan", readScoped(s.handleGetRenewalPlan))
	mux.Handle("PUT /api/v1/billing/renewal-plan/selections", sessionOnly(s.handlePutRenewalSelections(deps.Audit)))
	mux.Handle("POST /api/v1/billing/servers/{uuid}/renew", sessionOnly(s.handleManualRenewServer(deps.Audit)))

	mux.Handle("POST /api/v1/billing/auto-renew/run", sessionOnly(s.handleRunAutoRenewal(deps.Audit)))
	mux.Handle("POST /api/v1/billing/expiry-reminder/run", sessionOnly(s.handleRunExpiryReminder(deps.Audit)))
}

func (s *Service) handleGetFX(w http.ResponseWriter, r *http.Request) {
	snap, err := s.GetLatestFX(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, snap)
}

func (s *Service) handleRefreshFX(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		snap, err := s.FetchLatestFX(r.Context())
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "fx refresh failed: "+err.Error()))
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.Record(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				ClientName:   p.ClientName,
				Action:       "billing.fx.refresh",
				ResourceType: "fx_rate_snapshot",
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, snap)
	}
}

func (s *Service) handleListRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	year, _ := strconv.Atoi(q.Get("year"))
	month, _ := strconv.Atoi(q.Get("month"))
	items, err := s.ListRecords(r.Context(), RecordFilter{
		Year:            year,
		Month:           month,
		PaidDate:        q.Get("paid_date"),
		Type:            q.Get("type"),
		ServerUUID:      q.Get("server_uuid"),
		DisplayCurrency: q.Get("currency"),
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateRecord(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body"))
			return
		}
		var req CreateRecordRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
			return
		}
		if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
			req.DryRun = true
		}

		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		reqHashSum := sha256.Sum256(rawBody)
		reqHash := hex.EncodeToString(reqHashSum[:])
		if idemKey != "" && !req.DryRun {
			if status, body, hit, idemErr := s.checkIdempotency(r, "billing.records.create", idemKey, reqHash); idemErr != nil {
				apierr.WriteError(w, idemErr)
				return
			} else if hit {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
				return
			}
		}

		rec, err := s.CreateRecord(r.Context(), req)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if req.DryRun {
			apierr.WriteJSON(w, http.StatusOK, map[string]any{
				"dry_run": true,
				"record":  rec,
			})
			return
		}

		respBytes, _ := json.Marshal(rec)
		if idemKey != "" {
			s.saveIdempotency(r, "billing.records.create", idemKey, reqHash, http.StatusCreated, string(respBytes))
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				TokenID:      p.TokenID,
				ClientName:   p.ClientName,
				Action:       "billing.records.create",
				ResourceType: "billing_record",
				ResourceID:   rec.ID,
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{"type": rec.Type, "amount_micros": rec.AmountMicros, "currency": rec.Currency})
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(respBytes)
	}
}

func (s *Service) handleDeleteRecord(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		id := r.PathValue("id")
		if err := s.DeleteRecord(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.Record(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				ClientName:   p.ClientName,
				Action:       "billing.records.delete",
				ResourceType: "billing_record",
				ResourceID:   id,
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (s *Service) handleGetOverview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	year, _ := strconv.Atoi(q.Get("year"))
	month, _ := strconv.Atoi(q.Get("month"))
	ov, err := s.GetOverview(r.Context(), year, month, q.Get("currency"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, ov)
}

func (s *Service) handleGetRenewalPlan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	plan, err := s.GetRenewalPlan(r.Context(), q.Get("month"), q.Get("currency"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, plan)
}

func (s *Service) handlePutRenewalSelections(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		var req RenewalSelectionUpdate
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
			return
		}
		if err := s.UpdateRenewalSelections(r.Context(), req); err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				ClientName:   p.ClientName,
				Action:       "billing.renewal_plan.selections",
				ResourceType: "renewal_plan",
				ResourceID:   req.TargetMonth,
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{"count": len(req.Selections)})
		}
		plan, err := s.GetRenewalPlan(r.Context(), req.TargetMonth, r.URL.Query().Get("currency"))
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		apierr.WriteJSON(w, http.StatusOK, plan)
	}
}

func (s *Service) handleManualRenewServer(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		uuid := r.PathValue("uuid")
		var req ManualRenewRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
			return
		}
		res, err := s.ManualRenewServer(r.Context(), uuid, req)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				TokenID:      p.TokenID,
				ClientName:   p.ClientName,
				Action:       "billing.server.renew",
				ResourceType: "server",
				ResourceID:   res.ServerUUID,
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{
				"period":           res.Period,
				"months":           res.Months,
				"discount_percent": res.DiscountPercent,
				"amount_micros":    res.Record.AmountMicros,
				"currency":         res.Record.Currency,
				"new_expired_at":   res.NewExpiredAt,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, res)
	}
}

func (s *Service) handleRunAutoRenewal(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		outcomes, err := s.RunAutoRenewal(r.Context(), r.URL.Query().Get("server_uuid"))
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				ClientName:   p.ClientName,
				Action:       "billing.auto_renew.run",
				ResourceType: "billing",
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{"renewed_count": len(outcomes)})
		}
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": outcomes})
	}
}

func (s *Service) handleRunExpiryReminder(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		leadDays, _ := strconv.Atoi(r.URL.Query().Get("lead_days"))
		items, err := s.RunDailyExpiryReminder(r.Context(), leadDays)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				ClientName:   p.ClientName,
				Action:       "billing.expiry_reminder.run",
				ResourceType: "billing",
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{"expiring_count": len(items)})
		}
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func (s *Service) checkIdempotency(r *http.Request, scope, key, reqHash string) (int, string, bool, error) {
	var storedScope, storedHash, respBody, expiresAt string
	var respStatus int
	err := s.db.QueryRowContext(r.Context(), `
		SELECT scope, request_hash, response_status, response_body, expires_at
		FROM idempotency_keys
		WHERE key = ?
	`, key).Scan(&storedScope, &storedHash, &respStatus, &respBody, &expiresAt)
	if err == sql.ErrNoRows {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	if exp, err := db.ParseUTC(expiresAt); err == nil && !exp.After(s.now().UTC()) {
		_, _ = s.db.ExecContext(r.Context(), `DELETE FROM idempotency_keys WHERE key = ?`, key)
		return 0, "", false, nil
	}
	if storedScope != scope || storedHash != reqHash {
		return 0, "", false, apierr.Conflict(apierr.CodeIdempotencyConflict, "Idempotency-Key was already used with a different request payload")
	}
	return respStatus, respBody, true, nil
}

func (s *Service) saveIdempotency(r *http.Request, scope, key, reqHash string, status int, body string) {
	now := s.now().UTC()
	_, _ = s.db.ExecContext(r.Context(), `
		INSERT OR REPLACE INTO idempotency_keys(key, scope, request_hash, response_status, response_body, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
	`, key, scope, reqHash, status, body, db.FormatUTC(now.Add(24*time.Hour)), db.FormatUTC(now))
}
