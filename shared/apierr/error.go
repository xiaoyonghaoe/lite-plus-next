package apierr

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Locked application-wide structured error codes.
const (
	// Authentication & Security
	CodeAuthRequired           = "AUTH_REQUIRED"
	CodeAuthInvalidCredentials = "AUTH_INVALID_CREDENTIALS"
	CodeAuthRateLimited        = "AUTH_RATE_LIMITED"
	CodeAuthTOTPRequired       = "AUTH_TOTP_REQUIRED"
	CodeAuthTOTPInvalid        = "AUTH_TOTP_INVALID"
	CodeAuthTOTPReplayed       = "AUTH_TOTP_REPLAYED"
	CodeAuthPasskeyFailed      = "AUTH_PASSKEY_FAILED"
	CodeAuthStepUpRequired     = "AUTH_STEP_UP_REQUIRED"
	CodeAuthForbiddenScope     = "AUTH_FORBIDDEN_SCOPE"
	CodeAuthSessionOnly        = "AUTH_SESSION_ONLY"
	CodeAuthLastMethodLockout  = "AUTH_LAST_METHOD_LOCKOUT"
	CodeInstallAlreadyDone     = "INSTALL_ALREADY_COMPLETED"
	CodeInstallNotCompleted    = "INSTALL_NOT_COMPLETED"

	// Validation & Generic Resources
	CodeInvalidArgument     = "INVALID_ARGUMENT"
	CodeValidationFailed    = "VALIDATION_FAILED"
	CodeNotFound            = "NOT_FOUND"
	CodeConflict            = "CONFLICT"
	CodeIdempotencyConflict = "IDEMPOTENCY_CONFLICT"
	CodeInternalError       = "INTERNAL_ERROR"

	// Domain Contracts (Locked for Milestones 2-7)
	CodeInboundPortConflict        = "INBOUND_PORT_CONFLICT"
	CodeCrossCoreRouteConflict     = "CROSS_CORE_ROUTE_CONFLICT"
	CodeFirewallCapabilityRequired = "FIREWALL_CAPABILITY_REQUIRED"
	CodeCertInUse                  = "CERT_IN_USE"
	CodeAgentOffline               = "AGENT_OFFLINE"
	CodeAgentRPCTimeout            = "AGENT_RPC_TIMEOUT"
	CodeSSRFBlocked                = "SSRF_BLOCKED"
	CodeSSHWhitelistLockout        = "SSH_WHITELIST_LOCKOUT"
)

// Error is the self-explanatory structured error returned across REST, WSS RPC, CLI, and MCP.
type Error struct {
	Code          string   `json:"code"`
	Field         string   `json:"field,omitempty"`
	Message       string   `json:"message"`
	Suggestion    string   `json:"suggestion,omitempty"`
	AllowedValues []string `json:"allowed_values,omitempty"`
	HTTPStatus    int      `json:"-"`
}

// Error implements the standard error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Field != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Field, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// StatusCode returns the HTTP status code associated with this error, defaulting to 500.
func (e *Error) StatusCode() int {
	if e == nil || e.HTTPStatus == 0 {
		return http.StatusInternalServerError
	}
	return e.HTTPStatus
}

// WithField returns a shallow copy of the error with Field populated.
func (e *Error) WithField(field string) *Error {
	cp := *e
	cp.Field = field
	return &cp
}

// WithSuggestion returns a shallow copy of the error with Suggestion populated.
func (e *Error) WithSuggestion(suggestion string) *Error {
	cp := *e
	cp.Suggestion = suggestion
	return &cp
}

// WithAllowedValues returns a shallow copy of the error with AllowedValues populated.
func (e *Error) WithAllowedValues(values ...string) *Error {
	cp := *e
	cp.AllowedValues = append([]string(nil), values...)
	return &cp
}

// New creates a structured Error with explicit status, code, and message.
func New(httpStatus int, code, message string) *Error {
	return &Error{
		Code:       code,
		Message:    message,
		HTTPStatus: httpStatus,
	}
}

func BadRequest(code, message string) *Error {
	return New(http.StatusBadRequest, code, message)
}

func Unauthorized(code, message string) *Error {
	return New(http.StatusUnauthorized, code, message)
}

func Forbidden(code, message string) *Error {
	return New(http.StatusForbidden, code, message)
}

func NotFound(code, message string) *Error {
	return New(http.StatusNotFound, code, message)
}

func Conflict(code, message string) *Error {
	return New(http.StatusConflict, code, message)
}

func TooManyRequests(code, message string) *Error {
	return New(http.StatusTooManyRequests, code, message)
}

func Internal(message string) *Error {
	return New(http.StatusInternalServerError, CodeInternalError, message)
}

// WriteJSON encodes payload as UTF-8 JSON with the provided HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if payload == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError writes an *Error (or wraps an unexpected error as INTERNAL_ERROR) as JSON.
func WriteError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	apiErr, ok := err.(*Error)
	if !ok {
		apiErr = Internal("internal server error")
	}
	WriteJSON(w, apiErr.StatusCode(), apiErr)
}
