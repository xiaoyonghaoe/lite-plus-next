package ai

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
	"github.com/lite-plus/lite-plus-next/panel/internal/sub"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const (
	MCPProtocolVersion = "2024-11-05"

	jsonRPCParseError     = -32700
	jsonRPCInvalidRequest = -32600
	jsonRPCMethodNotFound = -32601
	jsonRPCInvalidParams  = -32602
	jsonRPCInternalError  = -32603
	jsonRPCForbidden      = -32003
)

// ToolDefinition describes one MCP / AI native composite tool.
type ToolDefinition struct {
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	RequiredScope auth.Scope     `json:"required_scope"`
	Mutating      bool           `json:"mutating"`
	InputSchema   map[string]any `json:"inputSchema"`
	OutputSchema  map[string]any `json:"outputSchema,omitempty"`
}

// Service implements Milestone 7.1 AI Native Control Layer:
// Streamable HTTP / SSE MCP Server + direct REST tool dispatch over backend services.
type Service struct {
	db      *sql.DB
	auth    *auth.Service
	audit   *audit.Service
	ops     *ops.Service
	nodemgt *nodemgt.Service
	billing *billing.Service
	sub     *sub.Service
	now     func() time.Time
	tools   []ToolDefinition
	toolMap map[string]ToolDefinition
}

// NewService constructs an ai.Service backed by all domain services.
func NewService(
	sqlDB *sql.DB,
	authSvc *auth.Service,
	auditSvc *audit.Service,
	opsSvc *ops.Service,
	nodemgtSvc *nodemgt.Service,
	billingSvc *billing.Service,
	subSvc *sub.Service,
) *Service {
	s := &Service{
		db:      sqlDB,
		auth:    authSvc,
		audit:   auditSvc,
		ops:     opsSvc,
		nodemgt: nodemgtSvc,
		billing: billingSvc,
		sub:     subSvc,
		now:     db.NowUTC,
	}
	s.tools = buildToolCatalog()
	s.toolMap = make(map[string]ToolDefinition, len(s.tools))
	for _, t := range s.tools {
		s.toolMap[t.Name] = t
	}
	return s
}

// Catalog returns the full list of high-cohesion intent-level MCP tools.
func (s *Service) Catalog() []ToolDefinition {
	out := make([]ToolDefinition, len(s.tools))
	copy(out, s.tools)
	return out
}

// RegisterRoutes mounts /api/v1/ai/* endpoints onto mux (matches api.ModuleRegistrar).
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	if deps.Auth != nil && s.auth == nil {
		s.auth = deps.Auth
	}
	if deps.Audit != nil && s.audit == nil {
		s.audit = deps.Audit
	}

	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}

	mux.Handle("POST /api/v1/ai/mcp", readScoped(s.handleMCPPost))
	mux.Handle("GET /api/v1/ai/mcp", readScoped(s.handleMCPSSE))
	mux.Handle("GET /api/v1/ai/tools", readScoped(s.handleListTools))
	mux.Handle("POST /api/v1/ai/tools/{name}", readScoped(s.handleDirectToolCall))
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpCallToolResult struct {
	Content           []mcpTextContent `json:"content"`
	StructuredContent any              `json:"structuredContent,omitempty"`
	IsError           bool             `json:"isError,omitempty"`
}

func (s *Service) handleListTools(w http.ResponseWriter, r *http.Request) {
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"protocol_version": MCPProtocolVersion,
		"server_name":      "lite-plus-next",
		"server_version":   api.Version,
		"tools":            s.Catalog(),
	})
}

func (s *Service) handleMCPSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		apierr.WriteError(w, apierr.Internal("streaming unsupported"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /api/v1/ai/mcp\n\n")
	flusher.Flush()

	if strings.EqualFold(r.URL.Query().Get("once"), "1") || strings.EqualFold(r.URL.Query().Get("once"), "true") {
		return
	}

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Service) handleMCPPost(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: jsonRPCParseError, Message: "failed to read request body"},
		})
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: jsonRPCParseError, Message: "invalid JSON-RPC payload"},
		})
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: jsonRPCInvalidRequest, Message: "jsonrpc must be '2.0'"},
		})
		return
	}

	switch req.Method {
	case "initialize":
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "lite-plus-next",
					"version": api.Version,
				},
			},
		})
		return

	case "notifications/initialized":
		if len(req.ID) == 0 || string(req.ID) == "null" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"ok": true},
		})
		return

	case "ping":
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		})
		return

	case "tools/list":
		mcpTools := make([]map[string]any, 0, len(s.tools))
		for _, t := range s.tools {
			mcpTools = append(mcpTools, map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"inputSchema": t.InputSchema,
				"annotations": map[string]any{
					"readOnlyHint":   !t.Mutating,
					"requiredScope":  t.RequiredScope,
					"idempotentHint": t.Mutating,
				},
			})
		}
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": mcpTools},
		})
		return

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			apiErr := apierr.BadRequest(apierr.CodeInvalidArgument, "tools/call requires non-empty 'name' and optional 'arguments'")
			writeRPC(w, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: jsonRPCInvalidParams, Message: apiErr.Message, Data: apiErr},
			})
			return
		}
		if len(params.Arguments) == 0 {
			params.Arguments = json.RawMessage("{}")
		}

		res, callErr := s.invokeTool(r, "mcp", strings.TrimSpace(params.Name), params.Arguments)
		if callErr != nil {
			apiErr := toAPIError(callErr)
			if apiErr.Code == apierr.CodeAuthForbiddenScope || apiErr.Code == apierr.CodeAuthSessionOnly {
				writeRPC(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   &jsonRPCError{Code: jsonRPCForbidden, Message: apiErr.Message, Data: apiErr},
				})
				return
			}
			if apiErr.Code == apierr.CodeNotFound && strings.Contains(apiErr.Message, "unknown MCP tool") {
				writeRPC(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   &jsonRPCError{Code: jsonRPCMethodNotFound, Message: apiErr.Message, Data: apiErr},
				})
				return
			}
			errJSON, _ := json.Marshal(apiErr)
			writeRPC(w, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: mcpCallToolResult{
					Content:           []mcpTextContent{{Type: "text", Text: string(errJSON)}},
					StructuredContent: apiErr,
					IsError:           true,
				},
			})
			return
		}

		payloadJSON, _ := json.Marshal(res)
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: mcpCallToolResult{
				Content:           []mcpTextContent{{Type: "text", Text: string(payloadJSON)}},
				StructuredContent: res,
				IsError:           false,
			},
		})
		return

	default:
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: jsonRPCMethodNotFound, Message: fmt.Sprintf("unsupported MCP method %q", req.Method)},
		})
	}
}

func (s *Service) handleDirectToolCall(w http.ResponseWriter, r *http.Request) {
	toolName := strings.TrimSpace(r.PathValue("name"))
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body"))
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}

	// Merge optional HTTP Idempotency-Key header and ?dry_run=true query flag into JSON payload.
	var argMap map[string]any
	if err := json.Unmarshal(raw, &argMap); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON arguments"))
		return
	}
	if argMap == nil {
		argMap = map[string]any{}
	}
	if hdrKey := strings.TrimSpace(r.Header.Get("Idempotency-Key")); hdrKey != "" {
		if _, exists := argMap["idempotency_key"]; !exists {
			argMap["idempotency_key"] = hdrKey
		}
	}
	if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		argMap["dry_run"] = true
	}
	merged, _ := json.Marshal(argMap)

	res, callErr := s.invokeTool(r, "cli", toolName, merged)
	if callErr != nil {
		apierr.WriteError(w, callErr)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) invokeTool(r *http.Request, defaultClient, toolName string, rawArgs json.RawMessage) (any, error) {
	def, ok := s.toolMap[toolName]
	if !ok {
		return nil, apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("unknown MCP tool %q", toolName)).
			WithSuggestion("call tools/list to discover supported high-cohesion tools")
	}

	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "authentication required")
	}

	clientName := strings.TrimSpace(r.Header.Get("X-Lite-Client"))
	if clientName == "" {
		if p.ClientName != "" {
			clientName = p.ClientName
		} else {
			clientName = defaultClient
		}
	}

	// Strict Scope Matrix enforcement:
	// - ai:read and site:api can ONLY run read/diag tools (required_scope = ai:read).
	// - ai:operate+ required for mutating orchestration tools.
	if !auth.ScopeAllows(p.Scope, def.RequiredScope) {
		s.writeAudit(r.Context(), p, clientName, auth.ClientIP(r), toolName, audit.StatusDenied, map[string]any{
			"granted_scope":  p.Scope,
			"required_scope": def.RequiredScope,
			"reason":         "insufficient_scope",
		})
		return nil, apierr.Forbidden(apierr.CodeAuthForbiddenScope,
			fmt.Sprintf("tool %q requires scope %q (current token has %q)", toolName, def.RequiredScope, p.Scope)).
			WithSuggestion(fmt.Sprintf("use a token with scope %s or higher", def.RequiredScope))
	}

	// Extract common AI control fields (dry_run, idempotency_key).
	var meta struct {
		DryRun         bool   `json:"dry_run"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	_ = json.Unmarshal(rawArgs, &meta)
	if hdr := strings.TrimSpace(r.Header.Get("Idempotency-Key")); hdr != "" && meta.IdempotencyKey == "" {
		meta.IdempotencyKey = hdr
	}

	idemScope := "ai.tool." + toolName
	if def.Mutating && !meta.DryRun && strings.TrimSpace(meta.IdempotencyKey) != "" {
		cached, hit, idemErr := s.checkIdempotency(r.Context(), idemScope, meta.IdempotencyKey, rawArgs)
		if idemErr != nil {
			s.writeAudit(r.Context(), p, clientName, auth.ClientIP(r), toolName, audit.StatusDenied, map[string]any{
				"idempotency_key": meta.IdempotencyKey,
				"error":           idemErr.Error(),
			})
			return nil, idemErr
		}
		if hit {
			s.writeAudit(r.Context(), p, clientName, auth.ClientIP(r), toolName, audit.StatusOK, map[string]any{
				"idempotency_hit": true,
				"idempotency_key": meta.IdempotencyKey,
			})
			return cached, nil
		}
	}

	res, execErr := s.executeTool(r.Context(), r, toolName, rawArgs)
	if execErr != nil {
		s.writeAudit(r.Context(), p, clientName, auth.ClientIP(r), toolName, audit.StatusError, map[string]any{
			"dry_run": meta.DryRun,
			"args":    redactArgsSummary(rawArgs),
			"error":   execErr.Error(),
		})
		return nil, execErr
	}

	if def.Mutating && !meta.DryRun && strings.TrimSpace(meta.IdempotencyKey) != "" {
		s.saveIdempotency(r.Context(), idemScope, meta.IdempotencyKey, rawArgs, res)
	}

	s.writeAudit(r.Context(), p, clientName, auth.ClientIP(r), toolName, audit.StatusOK, map[string]any{
		"dry_run":         meta.DryRun,
		"idempotency_key": meta.IdempotencyKey,
		"args":            redactArgsSummary(rawArgs),
	})
	return res, nil
}

func (s *Service) writeAudit(ctx context.Context, p *auth.Principal, clientName, ip, toolName, status string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	actorType := audit.ActorAI
	if p != nil && p.ActorType != "" {
		actorType = p.ActorType
	}
	entry := audit.Entry{
		ActorType:    actorType,
		Action:       "ai.tool." + toolName,
		ResourceType: "ai_tool",
		ResourceID:   toolName,
		ClientName:   clientName,
		IP:           ip,
		Status:       status,
	}
	if p != nil {
		entry.ActorID = p.AdminID
		entry.TokenID = p.TokenID
	}
	_ = s.audit.RecordMap(ctx, entry, detail)
}

func (s *Service) checkIdempotency(ctx context.Context, scope, key string, rawArgs []byte) (any, bool, error) {
	if s.db == nil {
		return nil, false, nil
	}
	key = strings.TrimSpace(key)
	sum := sha256.Sum256(rawArgs)
	reqHash := hex.EncodeToString(sum[:])

	var storedScope, storedHash, respBody, expiresAt string
	var respStatus int
	err := s.db.QueryRowContext(ctx, `
		SELECT scope, request_hash, response_status, response_body, expires_at
		FROM idempotency_keys WHERE key = ?
	`, key).Scan(&storedScope, &storedHash, &respStatus, &respBody, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if expT, perr := db.ParseUTC(expiresAt); perr == nil && !expT.After(s.now()) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE key = ?`, key)
		return nil, false, nil
	}
	if storedScope != scope || storedHash != reqHash {
		return nil, false, apierr.Conflict(apierr.CodeIdempotencyConflict,
			"idempotency_key was already used with a different tool or argument payload").
			WithField("idempotency_key").
			WithSuggestion("generate a new idempotency_key for distinct requests")
	}
	var cached any
	if err := json.Unmarshal([]byte(respBody), &cached); err != nil {
		return nil, false, nil
	}
	return cached, true, nil
}

func (s *Service) saveIdempotency(ctx context.Context, scope, key string, rawArgs []byte, resp any) {
	if s.db == nil {
		return
	}
	key = strings.TrimSpace(key)
	sum := sha256.Sum256(rawArgs)
	reqHash := hex.EncodeToString(sum[:])
	body, err := json.Marshal(resp)
	if err != nil {
		return
	}
	now := s.now()
	_, _ = s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO idempotency_keys(key, scope, request_hash, response_status, response_body, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
	`, key, scope, reqHash, http.StatusOK, string(body), db.FormatUTC(now.Add(24*time.Hour)), db.FormatUTC(now))
}

func redactArgsSummary(raw json.RawMessage) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "secret") || strings.Contains(lk, "password") || strings.Contains(lk, "token") || strings.Contains(lk, "key_pem") {
			out[k] = "***REDACTED***"
			continue
		}
		out[k] = v
	}
	return out
}

func toAPIError(err error) *apierr.Error {
	if err == nil {
		return nil
	}
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return ae
	}
	return apierr.Internal(err.Error())
}

func writeRPC(w http.ResponseWriter, resp jsonRPCResponse) {
	if resp.JSONRPC == "" {
		resp.JSONRPC = "2.0"
	}
	apierr.WriteJSON(w, http.StatusOK, resp)
}
