package billing

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// AutoRenewalOutcome reports a single server auto-renewal completed by RunAutoRenewal.
type AutoRenewalOutcome struct {
	ServerUUID     string `json:"server_uuid"`
	ServerName     string `json:"server_name"`
	OldExpiredAt   string `json:"old_expired_at"`
	NewExpiredAt   string `json:"new_expired_at"`
	Reanchored     bool   `json:"reanchored"`
	BillingRecordID string `json:"billing_record_id"`
}

// RunAutoRenewal checks online auto_renewal servers that have reached expiration.
// If onlyServerUUID != "", only that server is evaluated (used on node-online hooks).
// Spec 5.4:
// - Only auto_renewal=true, finite expiry, cycle>0, and currently online;
// - If overdue > 30 days, re-anchor to today's Beijing date (preserving wall-clock time) before advancing;
// - Uses optimistic lock on billing_expired_at to prevent concurrent duplicate renewals;
// - Inserts cash-basis billing_records row and sends notify.EventRenewalExpiry (🔄).
func (s *Service) RunAutoRenewal(ctx context.Context, onlyServerUUID string) ([]AutoRenewalOutcome, error) {
	nowUTC := s.now().UTC()
	nowCST := nowUTC.In(BeijingTZ)
	servers, err := s.loadBillingServers(ctx)
	if err != nil {
		return nil, err
	}
	fxSnap, err := s.GetLatestFX(ctx)
	if err != nil {
		return nil, err
	}

	outcomes := make([]AutoRenewalOutcome, 0)
	for _, srv := range servers {
		if onlyServerUUID != "" && srv.uuid != onlyServerUUID {
			continue
		}
		if !srv.autoRenewal || !srv.online || srv.cycleDays <= 0 {
			continue
		}
		if !srv.expiredAtRaw.Valid || srv.expiredAtRaw.String == "" {
			continue
		}
		oldExpStr := srv.expiredAtRaw.String
		expUTC, parseErr := db.ParseUTC(oldExpStr)
		if parseErr != nil || expUTC.After(nowUTC) {
			continue
		}

		anchorCST := expUTC.In(BeijingTZ)
		reanchored := false
		if nowUTC.Sub(expUTC) > 30*24*time.Hour {
			// Re-anchor to today's Beijing date while preserving wall-clock time (DST safe).
			anchorCST = time.Date(
				nowCST.Year(), nowCST.Month(), nowCST.Day(),
				anchorCST.Hour(), anchorCST.Minute(), anchorCST.Second(), anchorCST.Nanosecond(),
				BeijingTZ,
			)
			reanchored = true
		}

		nextCST := AdvanceBillingDate(anchorCST, srv.cycleDays, 1)
		// If still not in the future (e.g. overdue 15d on a 10d cycle), advance until > nowCST.
		for !nextCST.After(nowCST) {
			anchorCST = nextCST
			nextCST = AdvanceBillingDate(anchorCST, srv.cycleDays, 1)
		}
		newExpUTC := nextCST.UTC()
		newExpStr := db.FormatUTC(newExpUTC)
		nowStr := db.FormatUTC(nowUTC)

		// Optimistic lock matching previous billing_expired_at prevents double-renewal races.
		res, err := s.db.ExecContext(ctx, `
			UPDATE servers
			SET billing_expired_at = ?, updated_at = ?
			WHERE uuid = ? AND billing_expired_at = ? AND auto_renewal = 1 AND online = 1
		`, newExpStr, nowStr, srv.uuid, oldExpStr)
		if err != nil {
			return outcomes, fmt.Errorf("auto-renew update server %s: %w", srv.uuid, err)
		}
		affected, _ := res.RowsAffected()
		if affected == 0 {
			continue
		}

		recID, err := crypto.NewUUIDv4()
		if err != nil {
			return outcomes, err
		}
		fxRate := "1"
		if srv.currency != "USD" {
			if r, ok := fxSnap.Rates[srv.currency]; ok && r != "" {
				fxRate = r
			}
		}
		paidDate := nowCST.Format("2006-01-02")
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO billing_records (
				id, server_uuid, server_name, paid_date, type,
				amount_micros, currency, fx_rate_usd, note, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, recID, srv.uuid, srv.name, paidDate, RecordTypeRenewal,
			srv.priceMicros, srv.currency, fxRate, "auto-renewal", nowStr, nowStr)

		outcome := AutoRenewalOutcome{
			ServerUUID:      srv.uuid,
			ServerName:      srv.name,
			OldExpiredAt:    oldExpStr,
			NewExpiredAt:    newExpStr,
			Reanchored:      reanchored,
			BillingRecordID: recID,
		}
		outcomes = append(outcomes, outcome)

		if s.notifier != nil {
			body := fmt.Sprintf("金额: %s %s\n原到期: %s\n新到期: %s",
				FormatMicros(srv.priceMicros, 2), srv.currency,
				expUTC.In(BeijingTZ).Format("2006-01-02"),
				nextCST.Format("2006-01-02"),
			)
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventRenewalExpiry,
				Severity:   notify.SeverityInfo,
				NodeUUID:   srv.uuid,
				NodeName:   srv.name,
				Title:      "服务器自动续费完成",
				Body:       body,
				OccurredAt: nowUTC,
				Meta:       map[string]any{"subtype": "auto_renewal", "reanchored": reanchored},
			})
		}
	}
	return outcomes, nil
}

// ExpiringServer describes a server expiring within leadDays.
type ExpiringServer struct {
	ServerUUID  string `json:"server_uuid"`
	ServerName  string `json:"server_name"`
	ExpiredAt   string `json:"expired_at"`
	DaysLeft    int    `json:"days_left"`
	PriceMicros int64  `json:"price_micros"`
	Currency    string `json:"currency"`
	AutoRenewal bool   `json:"auto_renewal"`
}

// RunDailyExpiryReminder finds all servers expiring within leadDays (default 7) and sends one consolidated reminder.
func (s *Service) RunDailyExpiryReminder(ctx context.Context, leadDays int) ([]ExpiringServer, error) {
	if leadDays <= 0 {
		leadDays = 7
	}
	nowUTC := s.now().UTC()
	deadline := nowUTC.Add(time.Duration(leadDays) * 24 * time.Hour)

	servers, err := s.loadBillingServers(ctx)
	if err != nil {
		return nil, err
	}

	expiring := make([]ExpiringServer, 0)
	for _, srv := range servers {
		if !srv.expiredAtRaw.Valid || srv.expiredAtRaw.String == "" {
			continue
		}
		expUTC, err := db.ParseUTC(srv.expiredAtRaw.String)
		if err != nil {
			continue
		}
		if expUTC.Before(nowUTC) || expUTC.After(deadline) {
			continue
		}
		daysLeft := int(expUTC.Sub(nowUTC).Hours() / 24)
		expiring = append(expiring, ExpiringServer{
			ServerUUID:  srv.uuid,
			ServerName:  srv.name,
			ExpiredAt:   db.FormatUTC(expUTC),
			DaysLeft:    daysLeft,
			PriceMicros: srv.priceMicros,
			Currency:    srv.currency,
			AutoRenewal: srv.autoRenewal,
		})
	}

	if len(expiring) > 0 && s.notifier != nil {
		var lines []string
		lines = append(lines, fmt.Sprintf("未来 %d 天内即将到期 %d 台服务器:", leadDays, len(expiring)))
		for _, item := range expiring {
			autoTag := ""
			if item.AutoRenewal {
				autoTag = " [自动续费]"
			}
			lines = append(lines, fmt.Sprintf("- %s (%d天后到期 · %s %s)%s",
				item.ServerName, item.DaysLeft, FormatMicros(item.PriceMicros, 2), item.Currency, autoTag))
		}
		_ = s.notifier.Send(ctx, notify.Event{
			Type:       notify.EventRenewalExpiry,
			Severity:   notify.SeverityWarning,
			Title:      "服务器续费到期提醒",
			Body:       strings.Join(lines, "\n"),
			OccurredAt: nowUTC,
			Meta:       map[string]any{"subtype": "expiry_reminder", "count": len(expiring)},
		})
	}
	return expiring, nil
}

// StartSchedulers runs the 1-minute auto-renewal job and daily 09:00 CST expiry reminder until ctx is cancelled.
func (s *Service) StartSchedulers(ctx context.Context, leadDays int) {
	if leadDays <= 0 {
		leadDays = 7
	}
	var mu sync.Mutex
	lastReminderDate := ""

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.RunAutoRenewal(ctx, "")
				nowCST := s.now().In(BeijingTZ)
				if nowCST.Hour() == 9 && nowCST.Minute() == 0 {
					today := nowCST.Format("2006-01-02")
					mu.Lock()
					already := lastReminderDate == today
					if !already {
						lastReminderDate = today
					}
					mu.Unlock()
					if !already {
						_, _ = s.RunDailyExpiryReminder(ctx, leadDays)
					}
				}
			}
		}
	}()
}
