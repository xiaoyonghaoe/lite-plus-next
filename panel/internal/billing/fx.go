package billing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

const (
	DefaultFrankfurterURL = "https://api.frankfurter.app/latest?from=USD&to=CNY,EUR,GBP,CAD,HKD"
	FXRefreshInterval     = 6 * time.Hour

	FreshnessLatest      = "latest"      // <= 72h
	FreshnessCached      = "cached"      // <= 7d
	FreshnessExpired     = "expired"     // > 7d
	FreshnessUnavailable = "unavailable" // no snapshot
)

// FXSnapshot represents a USD-based FX rate snapshot with its Spec 5.1 freshness tier.
type FXSnapshot struct {
	BaseCurrency string            `json:"base_currency"`
	Rates        map[string]string `json:"rates"`
	FetchedAt    string            `json:"fetched_at,omitempty"`
	Freshness    string            `json:"freshness"`
}

// ComputeFreshness evaluates the 4 freshness tiers relative to now.
func ComputeFreshness(fetchedAt time.Time, now time.Time) string {
	if fetchedAt.IsZero() {
		return FreshnessUnavailable
	}
	age := now.UTC().Sub(fetchedAt.UTC())
	if age < 0 {
		age = 0
	}
	switch {
	case age <= 72*time.Hour:
		return FreshnessLatest
	case age <= 7*24*time.Hour:
		return FreshnessCached
	default:
		return FreshnessExpired
	}
}

// FetchLatestFX fetches USD-based rates from Frankfurter, validates required currencies, and persists a snapshot.
func (s *Service) FetchLatestFX(ctx context.Context) (*FXSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.fxURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build fx request: %w", err)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch frankfurter fx: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("frankfurter returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Decode with json.Number so zero float precision is lost before storing exact decimal strings.
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64*1024))
	dec.UseNumber()
	var raw struct {
		Base  string                 `json:"base"`
		Rates map[string]json.Number `json:"rates"`
	}
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode frankfurter response: %w", err)
	}

	rates := map[string]string{
		"USD": "1",
	}
	for k, num := range raw.Rates {
		code := NormalizeCurrency(k)
		if _, err := ParseRateRat(num.String()); err == nil {
			rates[code] = num.String()
		}
	}

	for _, reqCur := range RequiredFXCurrencies {
		if _, ok := rates[reqCur]; !ok {
			return nil, fmt.Errorf("frankfurter response missing required currency %s", reqCur)
		}
	}

	ratesJSON, err := json.Marshal(rates)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	nowStr := db.FormatUTC(now)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO fx_rate_snapshots(base_currency, rates_json, fetched_at)
		VALUES('USD', ?, ?)
	`, string(ratesJSON), nowStr); err != nil {
		return nil, fmt.Errorf("insert fx_rate_snapshots: %w", err)
	}

	return &FXSnapshot{
		BaseCurrency: "USD",
		Rates:        rates,
		FetchedAt:    nowStr,
		Freshness:    FreshnessLatest,
	}, nil
}

// GetLatestFX loads the newest FX snapshot from SQLite and evaluates its freshness tier.
func (s *Service) GetLatestFX(ctx context.Context) (*FXSnapshot, error) {
	var base, ratesJSON, fetchedAtStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT base_currency, rates_json, fetched_at
		FROM fx_rate_snapshots
		ORDER BY id DESC
		LIMIT 1
	`).Scan(&base, &ratesJSON, &fetchedAtStr)
	if errors.Is(err, sql.ErrNoRows) {
		return &FXSnapshot{
			BaseCurrency: "USD",
			Rates: map[string]string{
				"USD": "1",
				"CNY": "7.25",
				"EUR": "0.92",
				"GBP": "0.79",
				"HKD": "7.8",
				"CAD": "1.38",
			},
			Freshness: FreshnessUnavailable,
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query latest fx snapshot: %w", err)
	}

	rates := make(map[string]string)
	if err := json.Unmarshal([]byte(ratesJSON), &rates); err != nil {
		return nil, fmt.Errorf("decode fx rates_json: %w", err)
	}
	if _, ok := rates["USD"]; !ok {
		rates["USD"] = "1"
	}
	fetchedAt, err := db.ParseUTC(fetchedAtStr)
	freshness := FreshnessUnavailable
	if err == nil {
		freshness = ComputeFreshness(fetchedAt, s.now().UTC())
	}
	return &FXSnapshot{
		BaseCurrency: base,
		Rates:        rates,
		FetchedAt:    fetchedAtStr,
		Freshness:    freshness,
	}, nil
}

// StartFXRefreshLoop performs an immediate non-blocking startup FX fetch and then refreshes every 6 hours.
func (s *Service) StartFXRefreshLoop(ctx context.Context) {
	go func() {
		initCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, _ = s.FetchLatestFX(initCtx)
		cancel()

		ticker := time.NewTicker(FXRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.FetchLatestFX(ctx)
			}
		}
	}()
}
