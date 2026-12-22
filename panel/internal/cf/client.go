package cf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultCFAPIBase = "https://api.cloudflare.com/client/v4"

// DNSRecord represents a Cloudflare Zone DNS record.
type DNSRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// VerifyResult captures Cloudflare API token verification output.
type VerifyResult struct {
	Valid   bool   `json:"valid"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// API defines the mockable Cloudflare REST API client contract for DNS and Workers KV.
type API interface {
	VerifyToken(ctx context.Context, token, zoneID string) (VerifyResult, error)
	ListDNSRecords(ctx context.Context, token, zoneID, recordType, name string) ([]DNSRecord, error)
	CreateDNSRecord(ctx context.Context, token, zoneID string, rec DNSRecord) (DNSRecord, error)
	UpdateDNSRecord(ctx context.Context, token, zoneID, recordID string, rec DNSRecord) (DNSRecord, error)
	DeleteDNSRecord(ctx context.Context, token, zoneID, recordID string) error
	PutKV(ctx context.Context, accountID, namespaceID, token, key string, value []byte) error
	GetKV(ctx context.Context, accountID, namespaceID, token, key string) ([]byte, bool, error)
	DeleteKV(ctx context.Context, accountID, namespaceID, token, key string) error
}

// TXTResolver looks up DNS TXT records (defaults to 1.1.1.1:53 for ACME DNS-01 propagation checks).
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type dns1111Resolver struct {
	resolver *net.Resolver
}

// NewDNS1111Resolver creates a TXT resolver pinned to Cloudflare 1.1.1.1:53.
func NewDNS1111Resolver() TXTResolver {
	return &dns1111Resolver{
		resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 4 * time.Second}
				return d.DialContext(ctx, network, "1.1.1.1:53")
			},
		},
	}
}

func (r *dns1111Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.resolver.LookupTXT(ctx, name)
}

// AccountResolver is an optional extension on cf.API to auto-discover Cloudflare Account ID from a token.
type AccountResolver interface {
	ResolveAccountID(ctx context.Context, token string) (string, error)
}

// ZoneResolver is an optional extension on cf.API to auto-discover Zone ID (and Account ID) from a root domain.
type ZoneResolver interface {
	ResolveZoneByDomain(ctx context.Context, token, rootDomain string) (zoneID, accountID string, err error)
}

// AccountTokenVerifier is an optional extension on cf.API that supports verifying
// Cloudflare Account API Tokens (`cfat_...`) via GET /accounts/{account_id}/tokens/verify
// in addition to User API Tokens via GET /user/tokens/verify.
type AccountTokenVerifier interface {
	VerifyTokenWithAccount(ctx context.Context, token, accountID, zoneID string) (VerifyResult, error)
}

// ResolveZoneByDomain queries GET /zones?name=<rootDomain>&per_page=1 to resolve both Zone ID and Account ID.
func (c *HTTPClient) ResolveZoneByDomain(ctx context.Context, token, rootDomain string) (string, string, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."), "."))
	if domain == "" {
		return "", "", fmt.Errorf("root domain is empty")
	}
	u := fmt.Sprintf("%s/zones?name=%s&per_page=1", strings.TrimRight(c.BaseURL, "/"), url.QueryEscape(domain))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("cf zones lookup status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Success bool `json:"success"`
		Result  []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Account struct {
				ID string `json:"id"`
			} `json:"account"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", err
	}
	if !out.Success || len(out.Result) == 0 || strings.TrimSpace(out.Result[0].ID) == "" {
		return "", "", fmt.Errorf("未在 Cloudflare 账号下找到根域名 %q 对应的 Zone（请确认域名已托管且 Token 拥有 Zone:Read 权限）", domain)
	}
	return strings.TrimSpace(out.Result[0].ID), strings.TrimSpace(out.Result[0].Account.ID), nil
}

// ResolveAccountID queries GET /accounts?per_page=1 using the provided CF API token.
func (c *HTTPClient) ResolveAccountID(ctx context.Context, token string) (string, error) {
	u := strings.TrimRight(c.BaseURL, "/") + "/accounts?per_page=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("cf accounts lookup status %d", resp.StatusCode)
	}
	var out struct {
		Success bool `json:"success"`
		Result  []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if !out.Success || len(out.Result) == 0 || strings.TrimSpace(out.Result[0].ID) == "" {
		return "", fmt.Errorf("no Cloudflare account accessible by this token")
	}
	return strings.TrimSpace(out.Result[0].ID), nil
}

// HTTPClient implements API against Cloudflare v4 HTTPS endpoints.
type HTTPClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewHTTPClient constructs a Cloudflare v4 REST API client.
func NewHTTPClient(baseURL string, httpClient *http.Client) *HTTPClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultCFAPIBase
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: httpClient,
	}
}

type cfEnvelope[T any] struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result T `json:"result"`
}

func (c *HTTPClient) doJSON(ctx context.Context, method, path, token string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal cf request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return fmt.Errorf("build cf request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("cf api %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return fmt.Errorf("read cf response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("cf api %s %s failed (status %d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode cf response: %w", err)
		}
	}
	return nil
}

func (c *HTTPClient) VerifyToken(ctx context.Context, token, zoneID string) (VerifyResult, error) {
	return c.VerifyTokenWithAccount(ctx, token, "", zoneID)
}

func (c *HTTPClient) verifyTokenAtPath(ctx context.Context, path, token string) (VerifyResult, error) {
	var env cfEnvelope[struct {
		Status string `json:"status"`
	}]
	if err := c.doJSON(ctx, http.MethodGet, path, token, nil, &env); err != nil {
		return VerifyResult{Valid: false, Status: "invalid", Message: err.Error()}, err
	}
	if !env.Success || strings.ToLower(env.Result.Status) != "active" {
		msg := "token is not active"
		if len(env.Errors) > 0 {
			msg = env.Errors[0].Message
		}
		return VerifyResult{Valid: false, Status: env.Result.Status, Message: msg}, nil
	}
	return VerifyResult{Valid: true, Status: "active"}, nil
}

// VerifyTokenWithAccount supports both User API Tokens (/user/tokens/verify) and
// Account API Tokens (cfat_..., verified via /accounts/{account_id}/tokens/verify).
func (c *HTTPClient) VerifyTokenWithAccount(ctx context.Context, token, accountID, zoneID string) (VerifyResult, error) {
	token = strings.TrimSpace(token)
	accountID = strings.TrimSpace(accountID)
	zoneID = strings.TrimSpace(zoneID)

	isAccountToken := strings.HasPrefix(token, "cfat_")
	var verifyRes VerifyResult
	var verifyErr error

	if isAccountToken {
		if accountID == "" {
			if resolved, rerr := c.ResolveAccountID(ctx, token); rerr == nil && resolved != "" {
				accountID = resolved
			}
		}
		if accountID != "" {
			path := fmt.Sprintf("/accounts/%s/tokens/verify", url.PathEscape(accountID))
			verifyRes, verifyErr = c.verifyTokenAtPath(ctx, path, token)
		} else {
			// Zone-scoped cfat_ token without Account:Read and no account_id provided:
			// verify directly via zone DNS read below if zoneID is set, else try /user/tokens/verify.
			if zoneID != "" {
				verifyRes = VerifyResult{Valid: true, Status: "active"}
			} else {
				verifyRes, verifyErr = c.verifyTokenAtPath(ctx, "/user/tokens/verify", token)
			}
		}
	} else {
		verifyRes, verifyErr = c.verifyTokenAtPath(ctx, "/user/tokens/verify", token)
		// Fallback to account token verification if /user/tokens/verify returned HTTP error (e.g. 401).
		if verifyErr != nil {
			accID := accountID
			if accID == "" {
				if resolved, rerr := c.ResolveAccountID(ctx, token); rerr == nil && resolved != "" {
					accID = resolved
				}
			}
			if accID != "" {
				path := fmt.Sprintf("/accounts/%s/tokens/verify", url.PathEscape(accID))
				if accRes, accErr := c.verifyTokenAtPath(ctx, path, token); accErr == nil {
					verifyRes = accRes
					verifyErr = nil
				}
			}
		}
	}

	if verifyErr != nil {
		return VerifyResult{Valid: false, Status: "invalid", Message: verifyErr.Error()}, nil
	}
	if !verifyRes.Valid {
		return verifyRes, nil
	}

	// If zoneID is provided, confirm DNS read access to the target zone.
	if zoneID != "" {
		if _, err := c.ListDNSRecords(ctx, token, zoneID, "A", ""); err != nil {
			return VerifyResult{Valid: false, Status: "zone_denied", Message: err.Error()}, nil
		}
	}
	return VerifyResult{Valid: true, Status: "active"}, nil
}

func (c *HTTPClient) ListDNSRecords(ctx context.Context, token, zoneID, recordType, name string) ([]DNSRecord, error) {
	q := url.Values{}
	if recordType != "" {
		q.Set("type", recordType)
	}
	if name != "" {
		q.Set("name", name)
	}
	path := fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID))
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var env cfEnvelope[[]DNSRecord]
	if err := c.doJSON(ctx, http.MethodGet, path, token, nil, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		return nil, cfEnvelopeError("list dns records", env.Errors)
	}
	return env.Result, nil
}

func (c *HTTPClient) CreateDNSRecord(ctx context.Context, token, zoneID string, rec DNSRecord) (DNSRecord, error) {
	path := fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID))
	var env cfEnvelope[DNSRecord]
	if err := c.doJSON(ctx, http.MethodPost, path, token, rec, &env); err != nil {
		return DNSRecord{}, err
	}
	if !env.Success {
		return DNSRecord{}, cfEnvelopeError("create dns record", env.Errors)
	}
	return env.Result, nil
}

func (c *HTTPClient) UpdateDNSRecord(ctx context.Context, token, zoneID, recordID string, rec DNSRecord) (DNSRecord, error) {
	path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recordID))
	var env cfEnvelope[DNSRecord]
	if err := c.doJSON(ctx, http.MethodPut, path, token, rec, &env); err != nil {
		return DNSRecord{}, err
	}
	if !env.Success {
		return DNSRecord{}, cfEnvelopeError("update dns record", env.Errors)
	}
	return env.Result, nil
}

func (c *HTTPClient) DeleteDNSRecord(ctx context.Context, token, zoneID, recordID string) error {
	path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recordID))
	var env cfEnvelope[map[string]any]
	if err := c.doJSON(ctx, http.MethodDelete, path, token, nil, &env); err != nil {
		return err
	}
	if !env.Success {
		return cfEnvelopeError("delete dns record", env.Errors)
	}
	return nil
}

func (c *HTTPClient) PutKV(ctx context.Context, accountID, namespaceID, token, key string, value []byte) error {
	path := fmt.Sprintf("/accounts/%s/storage/kv/namespaces/%s/values/%s",
		url.PathEscape(accountID), url.PathEscape(namespaceID), url.PathEscape(key))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.BaseURL+path, bytes.NewReader(value))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("cf kv put %s: %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("cf kv put %s failed (%d): %s", key, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (c *HTTPClient) GetKV(ctx context.Context, accountID, namespaceID, token, key string) ([]byte, bool, error) {
	path := fmt.Sprintf("/accounts/%s/storage/kv/namespaces/%s/values/%s",
		url.PathEscape(accountID), url.PathEscape(namespaceID), url.PathEscape(key))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("cf kv get %s: %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode >= 400 {
		return nil, false, fmt.Errorf("cf kv get %s failed (%d): %s", key, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, true, nil
}

func (c *HTTPClient) DeleteKV(ctx context.Context, accountID, namespaceID, token, key string) error {
	path := fmt.Sprintf("/accounts/%s/storage/kv/namespaces/%s/values/%s",
		url.PathEscape(accountID), url.PathEscape(namespaceID), url.PathEscape(key))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("cf kv delete %s: %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("cf kv delete %s failed (%d): %s", key, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func cfEnvelopeError(op string, errs []struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}) error {
	if len(errs) == 0 {
		return fmt.Errorf("cf %s returned success=false", op)
	}
	return fmt.Errorf("cf %s error %d: %s", op, errs[0].Code, errs[0].Message)
}
