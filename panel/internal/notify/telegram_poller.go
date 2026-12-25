package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	tgAdminCacheAllowTTL = 2 * time.Minute
	tgAdminCacheDenyTTL  = 30 * time.Second
)

type tgAdminCacheEntry struct {
	isAdmin   bool
	expiresAt time.Time
}

type tgInlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineButton `json:"inline_keyboard"`
}

type tgUser struct {
	ID int64 `json:"id"`
}

type tgCallbackQuery struct {
	ID      string  `json:"id"`
	From    *tgUser `json:"from"`
	Data    string  `json:"data"`
	Message *struct {
		MessageID int64 `json:"message_id"`
		Chat      struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

type tgMessage struct {
	MessageID  int64   `json:"message_id"`
	From       *tgUser `json:"from"`
	SenderChat *struct {
		ID int64 `json:"id"`
	} `json:"sender_chat"`
	Text string `json:"text"`
	Chat struct {
		ID int64 `json:"id"`
	} `json:"chat"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	ChannelPost   *tgMessage       `json:"channel_post"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

// buildInlineKeyboard builds compact inline silence buttons (callback_data <= 64 bytes)
// for node-scoped Telegram notifications.
func buildInlineKeyboard(ev Event) *tgInlineKeyboardMarkup {
	nodeUUID := strings.TrimSpace(ev.NodeUUID)
	if nodeUUID == "" || ev.Type == EventLogin {
		return nil
	}
	// Callback data format:
	//   m:<uuid>:<a|l>:<1h|6h|24h|7d|0>  (max 44 bytes, strictly <= 64 bytes)
	//   u:<uuid>:<a|l>                   (max 40 bytes)
	if isLatencyEvent(ev) {
		return &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{
				{
					{Text: "🔕 静默此节点 1h", CallbackData: "m:" + nodeUUID + ":a:1h"},
					{Text: "🔕 6h", CallbackData: "m:" + nodeUUID + ":a:6h"},
					{Text: "🔕 24h", CallbackData: "m:" + nodeUUID + ":a:24h"},
				},
				{
					{Text: "🔇 仅静默延迟 24h", CallbackData: "m:" + nodeUUID + ":l:24h"},
					{Text: "🚫 永久静默延迟", CallbackData: "m:" + nodeUUID + ":l:0"},
				},
			},
		}
	}
	return &tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: "🔕 静默此节点 1h", CallbackData: "m:" + nodeUUID + ":a:1h"},
				{Text: "🔕 6h", CallbackData: "m:" + nodeUUID + ":a:6h"},
				{Text: "🔕 24h", CallbackData: "m:" + nodeUUID + ":a:24h"},
				{Text: "🔕 7天", CallbackData: "m:" + nodeUUID + ":a:7d"},
			},
		},
	}
}

func buildSilencedMarkup(nodeUUID, scopeCode, summary string) *tgInlineKeyboardMarkup {
	return &tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: "✅ " + summary + " · 点此取消", CallbackData: "u:" + nodeUUID + ":" + scopeCode},
			},
		},
	}
}

// StartCallbackPoller launches a lightweight background goroutine that uses Telegram Bot API
// 30-second long polling (allowed_updates=["callback_query"]) to handle inline silence buttons.
// When Telegram notifications or inline actions are disabled, it idles with zero network calls.
func (s *Service) StartCallbackPoller(ctx context.Context) {
	pollClient := &http.Client{Timeout: 45 * time.Second}
	if s.httpClient != nil && s.httpClient.Transport != nil {
		pollClient.Transport = s.httpClient.Transport
	}

	go func() {
		var offset int64
		var lastTokenEnc string
		var lastCommandsKey string
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			st, err := s.loadStoredConfig(ctx)
			if err != nil || !st.cfg.Enabled || !st.cfg.EnableInlineActions || st.botTokenEnc == "" || st.cfg.ChatID == "" {
				if !sleepContext(ctx, 5*time.Second) {
					return
				}
				continue
			}

			if st.botTokenEnc != lastTokenEnc {
				offset = 0
				lastTokenEnc = st.botTokenEnc
			}

			tokenBytes, err := s.keys.Decrypt(crypto.PurposeTGToken, st.botTokenEnc, []byte(tgTokenAAD))
			if err != nil {
				if !sleepContext(ctx, 10*time.Second) {
					return
				}
				continue
			}
			botToken := normalizeTelegramBotToken(string(tokenBytes))

			commandsKey := st.botTokenEnc + "|" + strings.TrimSpace(st.cfg.ChatID)
			if commandsKey != lastCommandsKey {
				lastCommandsKey = commandsKey
				s.registerBotCommands(ctx, st.cfg.APIBaseURL, botToken, st.cfg.ChatID)
			}

			updates, statusCode, pollErr := s.fetchCallbackUpdates(ctx, pollClient, st.cfg.APIBaseURL, botToken, offset, 30)
			if pollErr != nil {
				if ctx.Err() != nil {
					return
				}
				if statusCode == http.StatusConflict {
					slog.Warn("telegram callback poller received 409 conflict (webhook or another poller active); backing off 30s")
					if !sleepContext(ctx, 30*time.Second) {
						return
					}
					continue
				}
				slog.Warn("telegram callback poller transient error", "err", pollErr)
				if !sleepContext(ctx, 5*time.Second) {
					return
				}
				continue
			}

			if len(updates) > 0 {
				// Reload latest config before dispatching updates so a newly saved ChatID
				// takes effect immediately instead of being checked against a 30s-old snapshot.
				if fresh, freshErr := s.loadStoredConfig(ctx); freshErr == nil && fresh.cfg.Enabled && fresh.cfg.EnableInlineActions && fresh.cfg.ChatID != "" {
					st = fresh
				}
			}

			for _, upd := range updates {
				if upd.UpdateID >= offset {
					offset = upd.UpdateID + 1
				}
				if upd.Message != nil {
					s.handleIncomingMessage(ctx, st.cfg.APIBaseURL, botToken, st.cfg.ChatID, st.cfg.MessageThreadID, upd.Message)
				}
				if upd.ChannelPost != nil {
					s.handleIncomingChannelPost(ctx, st.cfg.APIBaseURL, botToken, st.cfg.ChatID, st.cfg.MessageThreadID, upd.ChannelPost)
				}
				if upd.CallbackQuery != nil {
					s.handleCallbackQuery(ctx, st.cfg.APIBaseURL, botToken, st.cfg.ChatID, upd.CallbackQuery)
				}
			}
		}
	}()
}

func (s *Service) fetchCallbackUpdates(ctx context.Context, client *http.Client, apiBase, botToken string, offset int64, timeoutSec int) ([]tgUpdate, int, error) {
	endpoint := fmt.Sprintf(
		"%s/bot%s/getUpdates?offset=%d&timeout=%d&allowed_updates=%%5B%%22callback_query%%22,%%22message%%22,%%22channel_post%%22%%5D",
		strings.TrimRight(apiBase, "/"), botToken, offset, timeoutSec,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("telegram getUpdates status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		OK          bool       `json:"ok"`
		Result      []tgUpdate `json:"result"`
		Description string     `json:"description"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, resp.StatusCode, err
	}
	if !parsed.OK {
		return nil, resp.StatusCode, fmt.Errorf("telegram getUpdates rejected: %s", parsed.Description)
	}
	return parsed.Result, resp.StatusCode, nil
}

func (s *Service) authorizeTelegramActor(ctx context.Context, apiBase, botToken, allowedChatID string, chatID int64, from *tgUser, senderChatID int64, allowAnonChannelPost bool) (bool, string) {
	if strconv.FormatInt(chatID, 10) != strings.TrimSpace(allowedChatID) {
		return false, "无权限操作此会话"
	}
	// Private chat: only the owner matching the configured positive Chat ID may operate.
	if chatID > 0 {
		if from == nil || from.ID != chatID {
			return false, "无权限操作此会话"
		}
		return true, ""
	}
	// Channel / Group / Supergroup (chatID < 0):
	// Anonymous group admins (posting as the group itself, sender_chat.id == chat.id) and
	// unsigned channel_post updates are restricted by Telegram itself to chat administrators.
	if senderChatID != 0 && senderChatID == chatID {
		return true, ""
	}
	if allowAnonChannelPost && from == nil {
		return true, ""
	}
	if from == nil || from.ID <= 0 {
		return false, "⛔ 仅限频道/群管理员操作"
	}
	if !s.isTelegramChatAdmin(ctx, apiBase, botToken, chatID, from.ID) {
		return false, "⛔ 仅限频道/群管理员操作"
	}
	return true, ""
}

func (s *Service) isTelegramChatAdmin(ctx context.Context, apiBase, botToken string, chatID, userID int64) bool {
	if chatID >= 0 || userID <= 0 {
		return false
	}
	now := s.now()
	cacheKey := fmt.Sprintf("%s|%d|%d", strings.TrimRight(apiBase, "/"), chatID, userID)

	s.adminCacheMu.Lock()
	if s.adminCache != nil {
		if entry, ok := s.adminCache[cacheKey]; ok && now.Before(entry.expiresAt) {
			s.adminCacheMu.Unlock()
			return entry.isAdmin
		}
	}
	s.adminCacheMu.Unlock()

	raw, err := json.Marshal(map[string]any{
		"chat_id": chatID,
		"user_id": userID,
	})
	if err != nil {
		return false
	}
	endpoint := fmt.Sprintf("%s/bot%s/getChatMember", strings.TrimRight(apiBase, "/"), normalizeTelegramBotToken(botToken))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		slog.Warn("telegram getChatMember request failed; denying action (fail-closed)", "chat_id", chatID, "user_id", userID, "err", err)
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		slog.Warn("telegram getChatMember non-2xx status; denying action (fail-closed)", "chat_id", chatID, "user_id", userID, "status", resp.StatusCode, "body", strings.TrimSpace(string(body)))
		return false
	}
	var parsed struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || !parsed.OK {
		slog.Warn("telegram getChatMember rejected; denying action (fail-closed)", "chat_id", chatID, "user_id", userID, "description", parsed.Description, "err", err)
		return false
	}

	status := strings.ToLower(strings.TrimSpace(parsed.Result.Status))
	isAdmin := status == "creator" || status == "administrator"
	ttl := tgAdminCacheDenyTTL
	if isAdmin {
		ttl = tgAdminCacheAllowTTL
	}

	s.adminCacheMu.Lock()
	if s.adminCache == nil {
		s.adminCache = make(map[string]tgAdminCacheEntry)
	}
	if len(s.adminCache) > 256 {
		for k, v := range s.adminCache {
			if !now.Before(v.expiresAt) {
				delete(s.adminCache, k)
			}
		}
	}
	s.adminCache[cacheKey] = tgAdminCacheEntry{
		isAdmin:   isAdmin,
		expiresAt: now.Add(ttl),
	}
	s.adminCacheMu.Unlock()

	return isAdmin
}

func (s *Service) handleCallbackQuery(ctx context.Context, apiBase, botToken, allowedChatID string, cb *tgCallbackQuery) {
	if cb == nil || cb.ID == "" {
		return
	}
	// Strictly verify chat ID and (for channels/groups) administrator identity via getChatMember.
	if cb.Message == nil {
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无权限操作此会话", true)
		return
	}
	if ok, denyMsg := s.authorizeTelegramActor(ctx, apiBase, botToken, allowedChatID, cb.Message.Chat.ID, cb.From, 0, false); !ok {
		var fromID int64
		if cb.From != nil {
			fromID = cb.From.ID
		}
		slog.Info("telegram callback denied", "chat_id", cb.Message.Chat.ID, "allowed_chat_id", allowedChatID, "from_id", fromID, "reason", denyMsg)
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, denyMsg, true)
		return
	}

	if s.handleBotMenuCallback(ctx, apiBase, botToken, cb) {
		return
	}

	parts := strings.Split(strings.TrimSpace(cb.Data), ":")
	if len(parts) < 3 {
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无效的按钮指令", false)
		return
	}

	action := parts[0]
	nodeUUID := parts[1]
	scopeCode := parts[2]
	scope := NodeSilenceScopeAll
	scopeLabel := "全部告警"
	if scopeCode == "l" {
		scope = NodeSilenceScopeLatency
		scopeLabel = "延迟告警"
	} else if scopeCode != "a" {
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无效的静默类型", false)
		return
	}

	switch action {
	case "m":
		if len(parts) < 4 {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "缺少静默时长", false)
			return
		}
		durRaw := parts[3]
		dur := durRaw
		if durRaw == "0" {
			dur = NodeSilenceDurForever
		}
		res, err := s.SetNodeSilence(ctx, UpsertNodeSilenceRequest{
			NodeUUID: nodeUUID,
			Scope:    scope,
			Duration: dur,
			Reason:   "Telegram 快捷静默",
		}, "telegram")
		if err != nil {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "设置静默失败: "+err.Error(), true)
			return
		}
		summary := formatSilenceShortSummary(scopeLabel, res.UntilAt)
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, fmt.Sprintf("已对 %s 开启%s", res.NodeName, summary), false)
		_ = s.editMessageReplyMarkup(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, buildSilencedMarkup(nodeUUID, scopeCode, summary))

	case "u":
		if err := s.DeleteNodeSilence(ctx, nodeUUID, scope); err != nil {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "取消静默失败: "+err.Error(), true)
			return
		}
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "已取消节点"+scopeLabel+"静默", false)
		restoreEv := Event{Type: EventReturnRoute, NodeUUID: nodeUUID}
		if scope == NodeSilenceScopeLatency {
			restoreEv.Meta = map[string]any{"subtype": "ewma_latency"}
		}
		_ = s.editMessageReplyMarkup(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, buildInlineKeyboard(restoreEv))

	default:
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "不支持的按钮操作", false)
	}
}

func formatSilenceShortSummary(scopeLabel string, untilAt *string) string {
	if untilAt == nil || *untilAt == "" {
		return "永久静默(" + scopeLabel + ")"
	}
	t, err := db.ParseUTC(*untilAt)
	if err != nil {
		return "静默中(" + scopeLabel + ")"
	}
	cst := time.FixedZone("CST", 8*3600)
	return fmt.Sprintf("静默%s至 %s", scopeLabel, t.In(cst).Format("01-02 15:04"))
}

func (s *Service) answerCallbackQuery(ctx context.Context, apiBase, botToken, callbackID, text string, showAlert bool) error {
	payload := map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
		"show_alert":        showAlert,
	}
	return s.postTelegramJSON(ctx, apiBase, botToken, "answerCallbackQuery", payload)
}

func (s *Service) editMessageReplyMarkup(ctx context.Context, apiBase, botToken string, chatID, messageID int64, markup *tgInlineKeyboardMarkup) error {
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	return s.postTelegramJSON(ctx, apiBase, botToken, "editMessageReplyMarkup", payload)
}

func (s *Service) postTelegramJSON(ctx context.Context, apiBase, botToken, method string, payload map[string]any) error {
	_, err := s.postTelegramJSONResp(ctx, apiBase, botToken, method, payload)
	return err
}

func (s *Service) postTelegramJSONResp(ctx context.Context, apiBase, botToken, method string, payload map[string]any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", strings.TrimRight(apiBase, "/"), normalizeTelegramBotToken(botToken), method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		slog.Warn("telegram api call failed", "method", method, "status", resp.StatusCode, "body", strings.TrimSpace(string(body)))
		return body, fmt.Errorf("telegram %s status %d: %s", method, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
