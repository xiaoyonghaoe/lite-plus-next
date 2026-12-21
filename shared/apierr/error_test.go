package apierr

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestErrorFormattingAndBuilders(t *testing.T) {
	base := BadRequest(CodeValidationFailed, "invalid protocol").
		WithField("protocol").
		WithSuggestion("choose one of the supported protocols").
		WithAllowedValues("vless", "vmess", "trojan")

	if base.StatusCode() != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", base.StatusCode())
	}
	if base.Error() != "VALIDATION_FAILED (protocol): invalid protocol" {
		t.Fatalf("unexpected error string: %q", base.Error())
	}

	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if _, hasHTTP := decoded["HTTPStatus"]; hasHTTP {
		t.Fatalf("HTTPStatus must not serialize to JSON")
	}
	if decoded["code"] != CodeValidationFailed || decoded["field"] != "protocol" {
		t.Fatalf("unexpected decoded payload: %v", decoded)
	}
}

func TestWriteError(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, Forbidden(CodeAuthForbiddenScope, "scope ai:admin required").WithSuggestion("use an ai:admin token"))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	var got Error
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if got.Code != CodeAuthForbiddenScope || got.Suggestion != "use an ai:admin token" {
		t.Fatalf("unexpected error body: %+v", got)
	}

	// Non-apierr error falls back to 500 INTERNAL_ERROR without leaking internal details.
	rec2 := httptest.NewRecorder()
	WriteError(rec2, errors.New("secret sql error"))
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec2.Code)
	}
	var got2 Error
	if err := json.Unmarshal(rec2.Body.Bytes(), &got2); err != nil {
		t.Fatalf("unmarshal fallback: %v", err)
	}
	if got2.Code != CodeInternalError || got2.Message != "internal server error" {
		t.Fatalf("unexpected fallback error: %+v", got2)
	}
}
