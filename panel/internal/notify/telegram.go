package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	DefaultTelegramAPIBase = "https://api.telegram.org"
	tgTokenAAD             = "notify_telegram_config:1"
	maxRetryCount          = 3
)

// TelegramConfig is the redacted API view of the singleton Telegram Bot configuration.
type TelegramConfig struct {
	Enabled                bool    `json:"enabled"`
	HasBotToken            bool    `json:"has_bot_token"`
	BotTokenMasked         string  `json:"bot_token_masked,omitempty"`
	ChatID                 string  `json:"chat_id"`
	MessageThreadID        string  `json:"message_thread_id,omitempty"`
	APIBaseURL             string  `json:"api_base_url"`
	EventLogin             bool    `json:"event_login"`
	EventNodeOnlineOffline bool    `json:"event_node_online_offline"`
	EventRenewalExpiry     bool    `json:"event_renewal_expiry"`
	EventReturnRoute       bool    `json:"event_return_route"`
	EnableInlineActions    bool    `json:"enable_inline_actions"`
	SilenceMode            string  `json:"silence_mode"`
	SilenceUntil           *string `json:"silence_until,omitempty"`
	UpdatedAt              string  `json:"updated_at"`
}

// UpdateTelegramConfigRequest updates the singleton Telegram Bot configuration.
type UpdateTelegramConfigRequest struct {
	Enabled                bool    `json:"enabled"`
	BotToken               *string `json:"bot_token,omitempty"` // omitted/nil preserves existing token; empty string clears it
	ChatID                 string  `json:"chat_id"`
	MessageThreadID        string  `json:"message_thread_id,omitempty"`
	APIBaseURL             string  `json:"api_base_url,omitempty"`
	EventLogin             bool    `json:"event_login"`
	EventNodeOnlineOffline bool    `json:"event_node_online_offline"`
	EventRenewalExpiry     bool    `json:"event_renewal_expiry"`
	EventReturnRoute       bool    `json:"event_return_route"`
	EnableInlineActions    *bool   `json:"enable_inline_actions,omitempty"` // omitted preserves existing (default true)
	SilenceMode            string  `json:"silence_mode"`
}

// TestMessageRequest optionally overrides saved Telegram settings to verify connectivity before saving.
type TestMessageRequest struct {
	BotToken        string `json:"bot_token,omitempty"`
	ChatID          string `json:"chat_id,omitempty"`
	MessageThreadID string `json:"message_thread_id,omitempty"`
	APIBaseURL      string `json:"api_base_url,omitempty"`
	Message         string `json:"message,omitempty"`
}

// PreviewRequest renders a live preview for one of the 4 locked core event types.
type PreviewRequest struct {
	EventType  EventType      `json:"event_type"`
	Severity   string         `json:"severity,omitempty"`
	IsRecovery bool           `json:"is_recovery,omitempty"`
	NodeName   string         `json:"node_name,omitempty"`
	Title      string         `json:"title,omitempty"`
	Body       string         `json:"body,omitempty"`
	Meta       map[string]any `json:"meta,omitempty"`
}

// PreviewResponse returns the rendered Telegram message preview.
type PreviewResponse struct {
	EventType EventType `json:"event_type"`
	Text      string    `json:"text"`
}

type storedTelegramConfig struct {
	cfg         TelegramConfig
	botTokenEnc string
}

// Service implements the Telegram single-channel Notifier with 4 core events and 5-tier silence.
type Service struct {
	db                *sql.DB
	keys              *crypto.KeyRing
	httpClient        *http.Client
	now               func() time.Time
	sleep             func(time.Duration)
	botActions        BotActionHandler
	adminCacheMu      sync.Mutex
	adminCache        map[string]tgAdminCacheEntry
	autoDeleteMu      sync.Mutex
	autoDeleteTimers  map[string]*time.Timer
	menuAutoDeleteTTL time.Duration
}

// Option customizes Service behavior (primarily for deterministic testing).
type Option func(*Service)

// WithHTTPClient injects a custom HTTP client for Telegram Bot API calls.
func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.httpClient = c
		}
	}
}

// WithClock injects a custom clock function.
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// WithSleep injects a custom backoff sleep function.
func WithSleep(sleep func(time.Duration)) Option {
	return func(s *Service) {
		if sleep != nil {
			s.sleep = sleep
		}
	}
}

// NewService constructs a Telegram notification Service.
func NewService(sqlDB *sql.DB, keys *crypto.KeyRing, opts ...Option) *Service {
	s := &Service{
		db:   sqlDB,
		keys: keys,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		now:   db.NowUTC,
		sleep: time.Sleep,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// ChannelName implements Notifier.
func (s *Service) ChannelName() string {
	return "telegram"
}

// GetConfig returns the redacted singleton Telegram Bot configuration.
func (s *Service) GetConfig(ctx context.Context) (*TelegramConfig, error) {
	st, err := s.loadStoredConfig(ctx)
	if err != nil {
		return nil, err
	}
	out := st.cfg
	return &out, nil
}

// UpdateConfig validates and persists the singleton Telegram Bot configuration.
func (s *Service) UpdateConfig(ctx context.Context, req UpdateTelegramConfigRequest) (*TelegramConfig, error) {
	silenceMode := strings.TrimSpace(req.SilenceMode)
	if silenceMode == "" {
		silenceMode = SilenceOff
	}
	if !IsValidSilenceMode(silenceMode) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid silence_mode").
			WithField("silence_mode").
			WithAllowedValues(ValidSilenceModes()...)
	}

	apiBase := strings.TrimSpace(req.APIBaseURL)
	if apiBase == "" {
		apiBase = DefaultTelegramAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")
	if err := validateAPIBaseURL(apiBase); err != nil {
		return nil, err
	}

	chatID := strings.TrimSpace(req.ChatID)
	threadID := strings.TrimSpace(req.MessageThreadID)
	if threadID != "" {
		if _, err := strconv.ParseInt(threadID, 10, 64); err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "message_thread_id must be a numeric Telegram topic ID").
				WithField("message_thread_id")
		}
	}

	existing, err := s.loadStoredConfig(ctx)
	if err != nil {
		return nil, err
	}

	tokenEnc := existing.botTokenEnc
	if req.BotToken != nil {
		trimmedTok := normalizeTelegramBotToken(*req.BotToken)
		if trimmedTok == "" {
			tokenEnc = ""
		} else {
			if s.keys == nil {
				return nil, apierr.Internal("keyring is not configured")
			}
			enc, err := s.keys.Encrypt(crypto.PurposeTGToken, []byte(trimmedTok), []byte(tgTokenAAD))
			if err != nil {
				return nil, fmt.Errorf("encrypt telegram bot token: %w", err)
			}
			tokenEnc = enc
		}
	}

	if req.Enabled {
		if tokenEnc == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "bot_token is required when Telegram notifications are enabled").
				WithField("bot_token")
		}
		if chatID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "chat_id is required when Telegram notifications are enabled").
				WithField("chat_id")
		}
	}

	now := s.now().UTC()
	var silenceUntilSQL sql.NullString
	if until := computeSilenceUntil(silenceMode, now); until != nil {
		silenceUntilSQL = sql.NullString{String: db.FormatUTC(*until), Valid: true}
	}

	enableInline := existing.cfg.EnableInlineActions
	if req.EnableInlineActions != nil {
		enableInline = *req.EnableInlineActions
	}

	nowStr := db.FormatUTC(now)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO notify_telegram_config (
			id, enabled, bot_token_enc, chat_id, message_thread_id, api_base_url,
			event_login, event_node_online_offline, event_renewal_expiry, event_return_route,
			enable_inline_actions, silence_mode, silence_until, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			bot_token_enc = excluded.bot_token_enc,
			chat_id = excluded.chat_id,
			message_thread_id = excluded.message_thread_id,
			api_base_url = excluded.api_base_url,
			event_login = excluded.event_login,
			event_node_online_offline = excluded.event_node_online_offline,
			event_renewal_expiry = excluded.event_renewal_expiry,
			event_return_route = excluded.event_return_route,
			enable_inline_actions = excluded.enable_inline_actions,
			silence_mode = excluded.silence_mode,
			silence_until = excluded.silence_until,
			updated_at = excluded.updated_at
	`,
		boolToInt(req.Enabled), tokenEnc, chatID, threadID, apiBase,
		boolToInt(req.EventLogin), boolToInt(req.EventNodeOnlineOffline),
		boolToInt(req.EventRenewalExpiry), boolToInt(req.EventReturnRoute),
		boolToInt(enableInline), silenceMode, silenceUntilSQL, nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert notify_telegram_config: %w", err)
	}
	return s.GetConfig(ctx)
}

// IsEventEnabled checks whether the given core event type is enabled in cfg.
func IsEventEnabled(cfg TelegramConfig, t EventType) bool {
	switch t {
	case EventLogin:
		return cfg.EventLogin
	case EventNodeOnlineOffline:
		return cfg.EventNodeOnlineOffline
	case EventRenewalExpiry:
		return cfg.EventRenewalExpiry
	case EventReturnRoute:
		return cfg.EventReturnRoute
	default:
		return false
	}
}

// IsSilenced evaluates the 5-tier global silence rule.
// Hard spec guarantee: recovery notifications and login security notifications are NEVER silenced.
func IsSilenced(cfg TelegramConfig, ev Event, now time.Time) bool {
	if ev.Type == EventLogin || ev.IsRecovery || ev.Severity == SeverityRecovery {
		return false
	}
	switch cfg.SilenceMode {
	case "", SilenceOff:
		return false
	case SilenceForever:
		return true
	case Silence24h, Silence3d, Silence7d:
		if cfg.SilenceUntil == nil || *cfg.SilenceUntil == "" {
			return false
		}
		until, err := db.ParseUTC(*cfg.SilenceUntil)
		if err != nil {
			return false
		}
		return until.After(now.UTC())
	default:
		return false
	}
}

// Send dispatches ev to Telegram if enabled, toggled on, and not silenced.
// It also records the event in alert_events for operational visibility.
func (s *Service) Send(ctx context.Context, ev Event) error {
	if !IsValidEventType(ev.Type) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "unsupported notification event type").
			WithField("type").
			WithAllowedValues(ValidEventTypes()...)
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = s.now().UTC()
	}
	if ev.Severity == "" {
		if ev.IsRecovery {
			ev.Severity = SeverityRecovery
		} else {
			ev.Severity = SeverityInfo
		}
	}

	s.recordAlertEvent(ctx, ev)

	st, err := s.loadStoredConfig(ctx)
	if err != nil {
		return err
	}
	if !st.cfg.Enabled {
		return nil
	}
	if !IsEventEnabled(st.cfg, ev.Type) {
		return nil
	}
	nowUTC := s.now().UTC()
	if IsSilenced(st.cfg, ev, nowUTC) {
		return nil
	}
	if s.IsNodeSilenced(ctx, ev, nowUTC) {
		return nil
	}
	if st.botTokenEnc == "" || st.cfg.ChatID == "" {
		return nil
	}

	tokenBytes, err := s.keys.Decrypt(crypto.PurposeTGToken, st.botTokenEnc, []byte(tgTokenAAD))
	if err != nil {
		return fmt.Errorf("decrypt telegram bot token: %w", err)
	}

	text := RenderMessage(ev)
	var markup *tgInlineKeyboardMarkup
	if st.cfg.EnableInlineActions {
		markup = buildInlineKeyboard(ev)
	}
	return s.sendWithRetry(ctx, st.cfg.APIBaseURL, string(tokenBytes), st.cfg.ChatID, st.cfg.MessageThreadID, text, markup)
}

// SendTest sends an immediate verification message using stored config or request overrides.
func (s *Service) SendTest(ctx context.Context, req TestMessageRequest) error {
	st, err := s.loadStoredConfig(ctx)
	if err != nil {
		return err
	}

	botToken := normalizeTelegramBotToken(req.BotToken)
	if botToken == "" {
		if st.botTokenEnc == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "bot_token is not configured").WithField("bot_token")
		}
		raw, err := s.keys.Decrypt(crypto.PurposeTGToken, st.botTokenEnc, []byte(tgTokenAAD))
		if err != nil {
			return fmt.Errorf("decrypt telegram bot token: %w", err)
		}
		botToken = string(raw)
	}

	chatID := strings.TrimSpace(req.ChatID)
	if chatID == "" {
		chatID = st.cfg.ChatID
	}
	if chatID == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "chat_id is required").WithField("chat_id")
	}

	threadID := strings.TrimSpace(req.MessageThreadID)
	if threadID == "" {
		threadID = st.cfg.MessageThreadID
	}

	apiBase := strings.TrimSpace(req.APIBaseURL)
	if apiBase == "" {
		apiBase = st.cfg.APIBaseURL
	}
	if apiBase == "" {
		apiBase = DefaultTelegramAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")
	if err := validateAPIBaseURL(apiBase); err != nil {
		return err
	}

	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = RenderMessage(Event{
			Type:       EventLogin,
			Severity:   SeverityInfo,
			Title:      "Lite-Plus Next 测试通知",
			Body:       "Telegram Bot 通知通道测试成功，配置有效。",
			OccurredAt: s.now().UTC(),
		})
	}
	return s.sendWithRetry(ctx, apiBase, botToken, chatID, threadID, msg, nil)
}

// Preview renders a live template preview for one of the 4 locked event types.
func (s *Service) Preview(req PreviewRequest) (*PreviewResponse, error) {
	evType := req.EventType
	if evType == "" {
		evType = EventNodeOnlineOffline
	}
	if !IsValidEventType(evType) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "unsupported event_type").
			WithField("event_type").
			WithAllowedValues(ValidEventTypes()...)
	}

	ev := Event{
		Type:       evType,
		Severity:   req.Severity,
		IsRecovery: req.IsRecovery,
		NodeName:   strings.TrimSpace(req.NodeName),
		Title:      strings.TrimSpace(req.Title),
		Body:       strings.TrimSpace(req.Body),
		OccurredAt: s.now().UTC(),
		Meta:       req.Meta,
	}
	fillSamplePreview(&ev)
	return &PreviewResponse{
		EventType: evType,
		Text:      RenderMessage(ev),
	}, nil
}

func fillSamplePreview(ev *Event) {
	if ev.NodeName == "" && ev.Type != EventLogin {
		ev.NodeName = "US-LAX-01"
	}
	if ev.Body != "" {
		return
	}
	switch ev.Type {
	case EventLogin:
		if ev.Severity == SeverityCritical {
			ev.Body = "来源 IP: 203.0.113.10\n原因: 3 分钟内连续 5 次密码验证失败，已临时锁定"
		} else {
			ev.Body = "来源 IP: 203.0.113.10\n认证方式: 密码 + TOTP 2FA"
		}
	case EventNodeOnlineOffline:
		if ev.IsRecovery || ev.Severity == SeverityRecovery {
			ev.Body = "状态: 已恢复在线\n离线时长: 3m 42s"
		} else {
			ev.Body = "状态: 超过 180s 宽限期未重连，已确认离线"
		}
	case EventRenewalExpiry:
		ev.Body = "未来 7 天内即将到期 2 台服务器:\n- US-LAX-01 (3天后到期 · $5.00/月)\n- JP-TYO-02 (6天后到期 · $8.90/月)"
	case EventReturnRoute:
		if ev.IsRecovery || ev.Severity == SeverityRecovery {
			ev.Body = "目标: 北京电信 (bj-ct-v4)\n线路: 已连续 3 次恢复至预期 CN2 GIA"
		} else {
			ev.Body = "目标: 北京电信 (bj-ct-v4)\n预期线路: CN2 GIA → 当前线路: 163 (连续 2 次确认，相同异常仅通知 1 次)"
		}
	}
}

func (s *Service) sendWithRetry(ctx context.Context, apiBase, botToken, chatID, threadID, text string, markup *tgInlineKeyboardMarkup) error {
	var lastErr error
	backoff := 500 * time.Millisecond
	for attempt := 0; attempt <= maxRetryCount; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			s.sleep(backoff)
			backoff *= 2
		}

		retryable, err := s.sendOnce(ctx, apiBase, botToken, chatID, threadID, text, markup)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return err
		}
	}
	return fmt.Errorf("telegram send failed after %d retries: %w", maxRetryCount, lastErr)
}

func (s *Service) sendOnce(ctx context.Context, apiBase, botToken, chatID, threadID, text string, markup *tgInlineKeyboardMarkup) (retryable bool, err error) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if threadID != "" {
		if tid, parseErr := strconv.ParseInt(threadID, 10, 64); parseErr == nil {
			payload["message_thread_id"] = tid
		}
	}
	if markup != nil && len(markup.InlineKeyboard) > 0 {
		payload["reply_markup"] = markup
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return false, err
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(apiBase, "/"), normalizeTelegramBotToken(botToken))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var tgResp struct {
			OK          bool   `json:"ok"`
			Description string `json:"description"`
		}
		if jsonErr := json.Unmarshal(respBody, &tgResp); jsonErr == nil && !tgResp.OK {
			return false, fmt.Errorf("telegram api rejected message: %s", tgResp.Description)
		}
		return false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, fmt.Errorf("telegram api status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized {
		return false, fmt.Errorf("telegram api status %d: %s (请检查 Bot Token 是否完整有效，格式应为 数字:密钥，且不要被浏览器自动填充为面板密码)", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return false, fmt.Errorf("telegram api status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
}

func (s *Service) loadStoredConfig(ctx context.Context) (*storedTelegramConfig, error) {
	var st storedTelegramConfig
	var enabled, evLogin, evOnline, evRenewal, evRoute, enableInline int
	var silenceUntil sql.NullString

	err := s.db.QueryRowContext(ctx, `
		SELECT enabled, bot_token_enc, chat_id, message_thread_id, api_base_url,
		       event_login, event_node_online_offline, event_renewal_expiry, event_return_route,
		       enable_inline_actions, silence_mode, silence_until, updated_at
		FROM notify_telegram_config
		WHERE id = 1
	`).Scan(
		&enabled, &st.botTokenEnc, &st.cfg.ChatID, &st.cfg.MessageThreadID, &st.cfg.APIBaseURL,
		&evLogin, &evOnline, &evRenewal, &evRoute,
		&enableInline, &st.cfg.SilenceMode, &silenceUntil, &st.cfg.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		st.cfg = TelegramConfig{
			Enabled:                false,
			APIBaseURL:             DefaultTelegramAPIBase,
			EventLogin:             true,
			EventNodeOnlineOffline: true,
			EventRenewalExpiry:     true,
			EventReturnRoute:       true,
			EnableInlineActions:    true,
			SilenceMode:            SilenceOff,
		}
		return &st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query notify_telegram_config: %w", err)
	}

	st.cfg.Enabled = enabled == 1
	st.cfg.HasBotToken = st.botTokenEnc != ""
	if st.botTokenEnc != "" && s.keys != nil {
		if raw, decErr := s.keys.Decrypt(crypto.PurposeTGToken, st.botTokenEnc, []byte(tgTokenAAD)); decErr == nil {
			st.cfg.BotTokenMasked = maskToken(string(raw))
		}
	}
	if st.cfg.APIBaseURL == "" {
		st.cfg.APIBaseURL = DefaultTelegramAPIBase
	}
	st.cfg.EventLogin = evLogin == 1
	st.cfg.EventNodeOnlineOffline = evOnline == 1
	st.cfg.EventRenewalExpiry = evRenewal == 1
	st.cfg.EventReturnRoute = evRoute == 1
	st.cfg.EnableInlineActions = enableInline == 1
	if silenceUntil.Valid && silenceUntil.String != "" {
		v := silenceUntil.String
		st.cfg.SilenceUntil = &v
	}
	return &st, nil
}

func (s *Service) recordAlertEvent(ctx context.Context, ev Event) {
	if s.db == nil {
		return
	}
	kind := mapEventToAlertKind(ev.Type)
	if kind == "" {
		return
	}
	var nodeSQL sql.NullString
	if ev.NodeUUID != "" {
		nodeSQL = sql.NullString{String: ev.NodeUUID, Valid: true}
	}
	title := strings.TrimSpace(ev.Title)
	if title == "" {
		title = defaultEventTitle(ev)
	}
	sev := ev.Severity
	switch sev {
	case SeverityInfo, SeverityWarning, SeverityCritical, SeverityRecovery:
	default:
		sev = SeverityInfo
	}
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO alert_events(kind, node_uuid, severity, title, body, created_at)
		VALUES(?, ?, ?, ?, ?, ?)
	`, kind, nodeSQL, sev, title, ev.Body, db.FormatUTC(ev.OccurredAt))
}

func mapEventToAlertKind(t EventType) string {
	switch t {
	case EventLogin:
		return "login"
	case EventNodeOnlineOffline:
		return "offline"
	case EventRenewalExpiry:
		return "renewal"
	case EventReturnRoute:
		return "return_route"
	default:
		return ""
	}
}

func computeSilenceUntil(mode string, now time.Time) *time.Time {
	switch mode {
	case Silence24h:
		t := now.Add(24 * time.Hour)
		return &t
	case Silence3d:
		t := now.Add(72 * time.Hour)
		return &t
	case Silence7d:
		t := now.Add(7 * 24 * time.Hour)
		return &t
	default:
		return nil
	}
}

func validateAPIBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "api_base_url must be a valid http or https URL").
			WithField("api_base_url")
	}
	return nil
}

func normalizeTelegramBotToken(raw string) string {
	tok := strings.TrimSpace(raw)
	if len(tok) > 3 && strings.EqualFold(tok[:3], "bot") && tok[3] >= '0' && tok[3] <= '9' && strings.Contains(tok[3:], ":") {
		tok = tok[3:]
	}
	return tok
}

func maskToken(tok string) string {
	if len(tok) <= 8 {
		return "****"
	}
	return tok[:4] + "..." + tok[len(tok)-4:]
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
