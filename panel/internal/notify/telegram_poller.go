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

type tgInlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineButton `json:"inline_keyboard"`
}

type tgCallbackQuery struct {
	ID      string `json:"id"`
	Data    string `json:"data"`
	Message *struct {
		MessageID int64 `json:"message_id"`
		Chat      struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Text      string `json:"text"`
	Chat      struct {
		ID int64 `json:"id"`
	} `json:"chat"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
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
				if tokenBytes, decErr := s.keys.Decrypt(crypto.PurposeTGToken, st.botTokenEnc, []byte(tgTokenAAD)); decErr == nil {
					s.registerBotCommands(ctx, st.cfg.APIBaseURL, normalizeTelegramBotToken(string(tokenBytes)))
				}
			}

			tokenBytes, err := s.keys.Decrypt(crypto.PurposeTGToken, st.botTokenEnc, []byte(tgTokenAAD))
			if err != nil {
				if !sleepContext(ctx, 10*time.Second) {
					return
				}
				continue
			}
			botToken := normalizeTelegramBotToken(string(tokenBytes))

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

			for _, upd := range updates {
				if upd.UpdateID >= offset {
					offset = upd.UpdateID + 1
				}
				if upd.Message != nil {
					s.handleIncomingMessage(ctx, st.cfg.APIBaseURL, botToken, st.cfg.ChatID, st.cfg.MessageThreadID, upd.Message)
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
		"%s/bot%s/getUpdates?offset=%d&timeout=%d&allowed_updates=%%5B%%22callback_query%%22,%%22message%%22%%5D",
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

func (s *Service) handleCallbackQuery(ctx context.Context, apiBase, botToken, allowedChatID string, cb *tgCallbackQuery) {
	if cb == nil || cb.ID == "" {
		return
	}
	// Strictly verify that the button click comes from the configured Chat ID.
	if cb.Message == nil || strconv.FormatInt(cb.Message.Chat.ID, 10) != strings.TrimSpace(allowedChatID) {
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无权限操作此会话", true)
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
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", strings.TrimRight(apiBase, "/"), normalizeTelegramBotToken(botToken), method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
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
