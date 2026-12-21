package billing

import (
	"fmt"
	"math/big"
	"strings"
	"time"
)

// MicrosPerUnit represents 1.000000 in fixed-point integer micro-units (1e6).
const MicrosPerUnit int64 = 1_000_000

const (
	// BytesPerTiB is 1024^4 bytes (1 TiB), used in PricePerTBCNY.
	BytesPerTiB int64 = 1 << 40
)

// RequiredFXCurrencies are the 6 mandatory currencies tracked by Frankfurter FX snapshots.
var RequiredFXCurrencies = []string{"USD", "CNY", "EUR", "GBP", "CAD", "HKD"}

// NormalizeCurrency maps legacy currency symbols and aliases to canonical uppercase ISO 4217 codes.
func NormalizeCurrency(raw string) string {
	s := strings.TrimSpace(raw)
	switch strings.ToUpper(s) {
	case "", "$", "US$", "USD":
		return "USD"
	case "¥", "￥", "CN¥", "RMB", "CNY":
		return "CNY"
	case "€", "EUR":
		return "EUR"
	case "£", "GBP":
		return "GBP"
	case "CA$", "C$", "CAD":
		return "CAD"
	case "HK$", "HKD":
		return "HKD"
	case "JP¥", "JPY":
		return "JPY"
	case "AU$", "A$", "AUD":
		return "AUD"
	case "S$", "SG$", "SGD":
		return "SGD"
	default:
		return strings.ToUpper(s)
	}
}

// RoundRatHalfUp rounds a *big.Rat to the nearest int64 using half-away-from-zero (half-up) rounding.
func RoundRatHalfUp(r *big.Rat) int64 {
	if r == nil || r.Sign() == 0 {
		return 0
	}
	neg := r.Sign() < 0
	abs := new(big.Rat).Abs(r)
	num := new(big.Int).Set(abs.Num())
	den := new(big.Int).Set(abs.Denom())

	q := new(big.Int)
	rem := new(big.Int)
	q.QuoRem(num, den, rem)

	// Half-up: if 2*rem >= den, increment quotient.
	twiceRem := new(big.Int).Lsh(rem, 1)
	if twiceRem.Cmp(den) >= 0 {
		q.Add(q, big.NewInt(1))
	}
	if neg {
		q.Neg(q)
	}
	return q.Int64()
}

// ParseAmountMicros parses a decimal string (e.g. "12.345") into exact int64 micro-units via big.Rat.
func ParseAmountMicros(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, fmt.Errorf("empty amount")
	}
	r, ok := new(big.Rat).SetString(trimmed)
	if !ok {
		return 0, fmt.Errorf("invalid decimal amount %q", raw)
	}
	scaled := new(big.Rat).Mul(r, big.NewRat(MicrosPerUnit, 1))
	return RoundRatHalfUp(scaled), nil
}

// FormatMicros formats int64 micro-units into a decimal string with the requested precision (default 2).
func FormatMicros(micros int64, decimals int) string {
	if decimals < 0 {
		decimals = 2
	}
	if decimals > 6 {
		decimals = 6
	}
	r := big.NewRat(micros, MicrosPerUnit)
	return r.FloatString(decimals)
}

// ParseRateRat parses a decimal rate string into a positive *big.Rat.
func ParseRateRat(raw string) (*big.Rat, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("empty fx rate")
	}
	r, ok := new(big.Rat).SetString(trimmed)
	if !ok || r.Sign() <= 0 {
		return nil, fmt.Errorf("invalid fx rate %q", raw)
	}
	return r, nil
}

// ConvertMicros converts amountMicros from fromCurrency to toCurrency using USD-based decimal rates.
// All arithmetic uses exact math/big.Rat with half-up rounding to eliminate floating-point drift.
func ConvertMicros(amountMicros int64, fromCurrency, toCurrency string, rates map[string]string) (int64, error) {
	from := NormalizeCurrency(fromCurrency)
	to := NormalizeCurrency(toCurrency)
	if amountMicros == 0 || from == to {
		return amountMicros, nil
	}
	fromRate, err := lookupRate(from, rates)
	if err != nil {
		return 0, err
	}
	toRate, err := lookupRate(to, rates)
	if err != nil {
		return 0, err
	}
	// result = amountMicros * (toRate / fromRate)
	res := new(big.Rat).SetInt64(amountMicros)
	res.Mul(res, toRate)
	res.Quo(res, fromRate)
	return RoundRatHalfUp(res), nil
}

// ConvertMicrosUsingStoredUSD converts an amount whose USD rate was snapshotted at payment time (fxRateUSD = currency per 1 USD)
// into targetCurrency using currentRates for the target leg.
func ConvertMicrosUsingStoredUSD(amountMicros int64, fromCurrency, fxRateUSD, toCurrency string, currentRates map[string]string) (int64, error) {
	from := NormalizeCurrency(fromCurrency)
	to := NormalizeCurrency(toCurrency)
	if amountMicros == 0 || from == to {
		return amountMicros, nil
	}

	var fromRate *big.Rat
	var err error
	if from == "USD" {
		fromRate = big.NewRat(1, 1)
	} else if strings.TrimSpace(fxRateUSD) != "" {
		fromRate, err = ParseRateRat(fxRateUSD)
	}
	if fromRate == nil || err != nil {
		fromRate, err = lookupRate(from, currentRates)
		if err != nil {
			return 0, err
		}
	}

	toRate, err := lookupRate(to, currentRates)
	if err != nil {
		return 0, err
	}

	res := new(big.Rat).SetInt64(amountMicros)
	res.Mul(res, toRate)
	res.Quo(res, fromRate)
	return RoundRatHalfUp(res), nil
}

func lookupRate(currency string, rates map[string]string) (*big.Rat, error) {
	c := NormalizeCurrency(currency)
	if c == "USD" {
		return big.NewRat(1, 1), nil
	}
	if rates == nil {
		return nil, fmt.Errorf("missing fx rate for %s", c)
	}
	raw, ok := rates[c]
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("missing fx rate for %s", c)
	}
	return ParseRateRat(raw)
}

// BillingCycleMonths maps billing_cycle_days to billing cycle months per Spec Section 5.2.
func BillingCycleMonths(days int) int {
	switch {
	case days <= 0:
		return 0
	case days == 30:
		return 1
	case days >= 90 && days <= 92:
		return 3
	case days >= 180 && days <= 184:
		return 6
	case days >= 365 && days <= 366:
		return 12
	case days >= 730 && days <= 731:
		return 24
	case days >= 1095 && days <= 1096:
		return 36
	default:
		m := (days + 15) / 30
		if m < 1 {
			return 1
		}
		return m
	}
}

// PricePerTBCNY computes the exact CNY micro-unit price per TiB of traffic per Spec Section 5.2:
//
//	PricePerTBCNY = (PriceMicros * 1024^4) / (billingCycleMonths * trafficLimitBytes) * (rate_CNY / rate_currency)
//
// Returns (nil, nil) when free, one-time (cycleDays<=0), unlimited traffic (trafficLimitBytes<=0), or missing FX rate.
func PricePerTBCNY(priceMicros int64, cycleDays int, trafficLimitBytes int64, currency string, rates map[string]string) (*int64, error) {
	if priceMicros <= 0 || cycleDays <= 0 || trafficLimitBytes <= 0 {
		return nil, nil
	}
	months := BillingCycleMonths(cycleDays)
	if months <= 0 {
		return nil, nil
	}

	curRate, err := lookupRate(currency, rates)
	if err != nil {
		return nil, nil
	}
	cnyRate, err := lookupRate("CNY", rates)
	if err != nil {
		return nil, nil
	}

	num := new(big.Int).Mul(big.NewInt(priceMicros), big.NewInt(BytesPerTiB))
	den := new(big.Int).Mul(big.NewInt(int64(months)), big.NewInt(trafficLimitBytes))
	r := new(big.Rat).SetFrac(num, den)
	r.Mul(r, cnyRate)
	r.Quo(r, curRate)

	val := RoundRatHalfUp(r)
	return &val, nil
}

// RemainingPrepaidValueMicros computes exact remaining prepaid value in the server's native currency micro-units:
//
//	PriceMicros * remainingNanos / (BillingCycleDays * 24h)
//
// Returns 0 when expired, free, or non-recurring.
func RemainingPrepaidValueMicros(priceMicros int64, cycleDays int, expiredAt time.Time, now time.Time) int64 {
	if priceMicros <= 0 || cycleDays <= 0 || expiredAt.IsZero() {
		return 0
	}
	rem := expiredAt.UTC().Sub(now.UTC())
	if rem <= 0 {
		return 0
	}
	cycleDur := time.Duration(cycleDays) * 24 * time.Hour
	if cycleDur <= 0 {
		return 0
	}
	if rem > cycleDur {
		rem = cycleDur
	}
	num := new(big.Int).Mul(big.NewInt(priceMicros), big.NewInt(rem.Nanoseconds()))
	r := new(big.Rat).SetFrac(num, big.NewInt(cycleDur.Nanoseconds()))
	return RoundRatHalfUp(r)
}
