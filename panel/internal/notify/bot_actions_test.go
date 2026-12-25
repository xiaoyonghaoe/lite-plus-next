package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type stubBotActions struct {
	blockPublic bool
	nodes       map[string]*BotNodeSSHState
	panelCalls  []bool
	sshCalls    []string
}

func (s *stubBotActions) GetPanelAccessState(context.Context) (*BotPanelAccessState, error) {
	return &BotPanelAccessState{
		BlockPublicPanel: s.blockPublic,
		ListenPort:       27902,
	}, nil
}

func (s *stubBotActions) SetPanelPublicAccess(_ context.Context, open bool) (*BotPanelAccessState, error) {
	s.blockPublic = !open
	s.panelCalls = append(s.panelCalls, open)
	return &BotPanelAccessState{
		BlockPublicPanel: s.blockPublic,
		ListenPort:       27902,
	}, nil
}

func (s *stubBotActions) ListNodesSSH(context.Context) ([]BotNodeSSHState, error) {
	out := make([]BotNodeSSHState, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, *n)
	}
	return out, nil
}

func (s *stubBotActions) SetNodeSSHOpen(_ context.Context, nodeUUID string, open bool) (*BotNodeSSHState, error) {
	n := s.nodes[nodeUUID]
	n.SSHLocked = !open
	state := "close"
	if open {
		state = "open"
	}
	s.sshCalls = append(s.sshCalls, nodeUUID+":"+state)
	cp := *n
	return &cp, nil
}

func TestTelegramBotPermanentPanelAndSSHMenus(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "bot-actions.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var sentMessages []map[string]any
	var editedMessages []map[string]any
	var callbackAnswers []map[string]any

	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sentMessages = append(sentMessages, body)
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			editedMessages = append(editedMessages, body)
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			callbackAnswers = append(callbackAnswers, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgMock.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 2)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	svc := NewService(store.DB, keys, WithHTTPClient(tgMock.Client()))
	actions := &stubBotActions{
		blockPublic: true,
		nodes: map[string]*BotNodeSSHState{
			"node-1": {UUID: "node-1", Name: "node1", Online: true, SSHPort: 22, SSHLocked: true},
		},
	}
	svc.SetBotActionHandler(actions)

	tok := "123456:BOTTEST"
	if _, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:    true,
		BotToken:   &tok,
		ChatID:     "555666",
		APIBaseURL: tgMock.URL,
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}

	// 1. Unauthorized user sending /menu is ignored.
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, "555666", "", &tgMessage{
		From: &tgUser{ID: 999999},
		Text: "/menu",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: 999999},
	})
	if len(sentMessages) != 0 {
		t.Fatalf("expected unauthorized /menu ignored, got %d messages", len(sentMessages))
	}

	// 2. Authorized user sends /panel -> receives contextual menu (closed -> only "open" button).
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, "555666", "", &tgMessage{
		From: &tgUser{ID: 555666},
		Text: "/panel",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: 555666},
	})
	if len(sentMessages) != 1 || sentMessages[0]["reply_markup"] == nil {
		t.Fatalf("expected /panel menu message with reply_markup, got %+v", sentMessages)
	}
	firstRowOf := func(msg map[string]any) []any {
		rm := msg["reply_markup"].(map[string]any)
		kb := rm["inline_keyboard"].([]any)
		return kb[0].([]any)
	}
	if row := firstRowOf(sentMessages[0]); len(row) != 1 || row[0].(map[string]any)["callback_data"] != "bot:panel:open" {
		t.Fatalf("expected only bot:panel:open when panel is closed, got %+v", row)
	}

	// 3. Click permanent open public panel callback -> edited menu now only shows "close" button.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-panel-open",
		From: &tgUser{ID: 555666},
		Data: "bot:panel:open",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{MessageID: 42, Chat: struct {
			ID int64 `json:"id"`
		}{ID: 555666}},
	})
	if actions.blockPublic || len(actions.panelCalls) != 1 || !actions.panelCalls[0] {
		t.Fatalf("expected panel permanently opened, got blockPublic=%v calls=%+v", actions.blockPublic, actions.panelCalls)
	}
	if len(editedMessages) == 0 {
		t.Fatal("expected panel menu message updated via editMessageText")
	}
	if row := firstRowOf(editedMessages[len(editedMessages)-1]); len(row) != 1 || row[0].(map[string]any)["callback_data"] != "bot:panel:close" {
		t.Fatalf("expected only bot:panel:close when panel is open, got %+v", row)
	}

	// 4. Click permanent open SSH & permanent close SSH callbacks for node-1.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-ssh-open",
		From: &tgUser{ID: 555666},
		Data: "bot:ssh:open:node-1",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{MessageID: 43, Chat: struct {
			ID int64 `json:"id"`
		}{ID: 555666}},
	})
	if actions.nodes["node-1"].SSHLocked {
		t.Fatal("expected node-1 SSH permanently opened (SSHLocked=false)")
	}
	if row := firstRowOf(editedMessages[len(editedMessages)-1]); len(row) != 1 || row[0].(map[string]any)["callback_data"] != "bot:ssh:close:node-1" {
		t.Fatalf("expected only bot:ssh:close:node-1 when SSH is open, got %+v", row)
	}

	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-ssh-close",
		From: &tgUser{ID: 555666},
		Data: "bot:ssh:close:node-1",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{MessageID: 43, Chat: struct {
			ID int64 `json:"id"`
		}{ID: 555666}},
	})
	if !actions.nodes["node-1"].SSHLocked {
		t.Fatal("expected node-1 SSH permanently closed (SSHLocked=true)")
	}
	if row := firstRowOf(editedMessages[len(editedMessages)-1]); len(row) != 1 || row[0].(map[string]any)["callback_data"] != "bot:ssh:open:node-1" {
		t.Fatalf("expected only bot:ssh:open:node-1 when SSH is closed, got %+v", row)
	}
	if len(actions.sshCalls) != 2 || actions.sshCalls[0] != "node-1:open" || actions.sshCalls[1] != "node-1:close" {
		t.Fatalf("unexpected sshCalls: %+v", actions.sshCalls)
	}
	if len(callbackAnswers) < 3 {
		t.Fatalf("expected callback answers for all clicks, got %d", len(callbackAnswers))
	}
}

func TestTelegramChannelAndGroupAdminAuthorization(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "bot-channel-auth.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	const (
		channelID    int64 = -1001234567890
		channelIDStr       = "-1001234567890"
		creatorUID   int64 = 10001
		adminUID     int64 = 10002
		memberUID    int64 = 20001
		kickedUID    int64 = 20002
		errorUID     int64 = 20003
	)

	var (
		sentMessages       []map[string]any
		callbackAnswers    []map[string]any
		setMyCommandsCalls []map[string]any
		getChatMemberCalls atomic.Int64
		failAPI            atomic.Bool
	)

	memberStatus := map[int64]string{
		creatorUID: "creator",
		adminUID:   "administrator",
		memberUID:  "member",
		kickedUID:  "kicked",
	}

	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getChatMember"):
			getChatMemberCalls.Add(1)
			uid := int64(body["user_id"].(float64))
			if failAPI.Load() || uid == errorUID {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
				return
			}
			st, ok := memberStatus[uid]
			if !ok {
				st = "left"
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":{"status":"` + st + `"}}`))
			return
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sentMessages = append(sentMessages, body)
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			callbackAnswers = append(callbackAnswers, body)
		case strings.HasSuffix(r.URL.Path, "/setMyCommands"):
			setMyCommandsCalls = append(setMyCommandsCalls, body)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgMock.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 7)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	curNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc := NewService(store.DB, keys, WithHTTPClient(tgMock.Client()), WithClock(func() time.Time { return curNow }))
	actions := &stubBotActions{
		blockPublic: true,
		nodes: map[string]*BotNodeSSHState{
			"node-1": {UUID: "node-1", Name: "node1", Online: true, SSHPort: 22, SSHLocked: true},
		},
	}
	svc.SetBotActionHandler(actions)

	tok := "123456:CHANNELTEST"
	makeCB := func(id string, from *tgUser, data string) *tgCallbackQuery {
		return &tgCallbackQuery{
			ID:   id,
			From: from,
			Data: data,
			Message: &struct {
				MessageID int64 `json:"message_id"`
				Chat      struct {
					ID int64 `json:"id"`
				} `json:"chat"`
			}{
				MessageID: 100,
				Chat: struct {
					ID int64 `json:"id"`
				}{ID: channelID},
			},
		}
	}

	// 1. Regular channel subscriber (member) clicking SSH open -> DENIED with alert popup.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-member", &tgUser{ID: memberUID}, "bot:ssh:open:node-1"))
	if !actions.nodes["node-1"].SSHLocked {
		t.Fatal("expected member SSH open to be blocked")
	}
	if len(callbackAnswers) != 1 || callbackAnswers[0]["show_alert"] != true || !strings.Contains(callbackAnswers[0]["text"].(string), "仅限频道/群管理员") {
		t.Fatalf("expected admin-only alert popup for member, got %+v", callbackAnswers)
	}

	// 2. Kicked user, missing From, and getChatMember API error -> all DENIED (fail-closed).
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-kicked", &tgUser{ID: kickedUID}, "bot:panel:open"))
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-nil-from", nil, "bot:panel:open"))
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-api-err", &tgUser{ID: errorUID}, "bot:panel:open"))
	if !actions.blockPublic || len(actions.panelCalls) != 0 {
		t.Fatalf("expected panel access unchanged on denied clicks, got calls=%+v", actions.panelCalls)
	}

	// 3. Regular member clicking alert silence button -> also DENIED.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-member-mute", &tgUser{ID: memberUID}, "m:node-1:l:24h"))
	if list, _ := svc.ListNodeSilences(ctx); len(list) != 0 {
		t.Fatalf("expected 0 silences after member click, got %d", len(list))
	}

	// 4. Channel creator & administrator -> ALLOWED!
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-creator", &tgUser{ID: creatorUID}, "bot:ssh:open:node-1"))
	if actions.nodes["node-1"].SSHLocked {
		t.Fatal("expected channel creator to open SSH")
	}
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-admin", &tgUser{ID: adminUID}, "bot:ssh:close:node-1"))
	if !actions.nodes["node-1"].SSHLocked {
		t.Fatal("expected channel administrator to close SSH")
	}

	// 5. Cache hit: rapid second click by adminUID does NOT call getChatMember again within 2m TTL.
	callsBefore := getChatMemberCalls.Load()
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-admin-cached", &tgUser{ID: adminUID}, "bot:panel:open"))
	if actions.blockPublic {
		t.Fatal("expected cached admin to open panel")
	}
	if getChatMemberCalls.Load() != callsBefore {
		t.Fatalf("expected getChatMember cache hit, calls went from %d to %d", callsBefore, getChatMemberCalls.Load())
	}

	// 6. After TTL expires (3m later), getChatMember is re-queried and fail-closed if API fails.
	curNow = curNow.Add(3 * time.Minute)
	failAPI.Store(true)
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, channelIDStr, makeCB("cb-admin-expired-fail", &tgUser{ID: adminUID}, "bot:panel:close"))
	if actions.blockPublic {
		t.Fatal("expected expired cache + API failure to fail-closed")
	}
	if getChatMemberCalls.Load() != callsBefore+1 {
		t.Fatalf("expected getChatMember re-check after TTL expiry")
	}
	failAPI.Store(false)

	// 7. Group message /ssh: member is silently ignored, admin succeeds.
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, channelIDStr, "", &tgMessage{
		From: &tgUser{ID: memberUID},
		Text: "/ssh",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: channelID},
	})
	if len(sentMessages) != 0 {
		t.Fatalf("expected member /ssh ignored, got %d messages", len(sentMessages))
	}
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, channelIDStr, "", &tgMessage{
		From: &tgUser{ID: creatorUID},
		Text: "/ssh",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: channelID},
	})
	if len(sentMessages) != 1 {
		t.Fatalf("expected creator /ssh to send menu, got %d messages", len(sentMessages))
	}

	// 8. Unsigned channel_post /ssh in configured channel succeeds (Telegram restricts channel posts to admins).
	svc.handleIncomingChannelPost(ctx, tgMock.URL, tok, channelIDStr, "", &tgMessage{
		Text: "/ssh",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: channelID},
	})
	if len(sentMessages) != 2 {
		t.Fatalf("expected unsigned channel_post /ssh to send menu, got %d messages", len(sentMessages))
	}

	// 8b. Anonymous group admin (GroupAnonymousBot, sender_chat.id == chat.id) succeeds.
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, channelIDStr, "", &tgMessage{
		From: &tgUser{ID: 1087968824},
		SenderChat: &struct {
			ID int64 `json:"id"`
		}{ID: channelID},
		Text: "/panel",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: channelID},
	})
	if len(sentMessages) != 3 {
		t.Fatalf("expected anonymous group admin /panel to send menu, got %d messages", len(sentMessages))
	}

	// 9. registerBotCommands for negative chat ID sets chat_administrators scope.
	svc.registerBotCommands(ctx, tgMock.URL, tok, channelIDStr)
	var sawAdminScope bool
	for _, c := range setMyCommandsCalls {
		if scope, ok := c["scope"].(map[string]any); ok && scope["type"] == "chat_administrators" {
			sawAdminScope = true
		}
	}
	if !sawAdminScope {
		t.Fatalf("expected setMyCommands with chat_administrators scope, got %+v", setMyCommandsCalls)
	}
}

func TestTelegramBotMenuAutoDelete(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "bot-autodelete.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var (
		mu      sync.Mutex
		deleted []int64
	)
	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":777,"chat":{"id":555666}}}`))
			return
		case strings.HasSuffix(r.URL.Path, "/deleteMessage"):
			mu.Lock()
			deleted = append(deleted, int64(body["message_id"].(float64)))
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgMock.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 11)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	svc := NewService(store.DB, keys, WithHTTPClient(tgMock.Client()))
	svc.menuAutoDeleteTTL = 120 * time.Millisecond
	svc.SetBotActionHandler(&stubBotActions{
		blockPublic: true,
		nodes: map[string]*BotNodeSSHState{
			"node-1": {UUID: "node-1", Name: "node1", Online: true, SSHPort: 22, SSHLocked: true},
		},
	})

	tok := "123456:AUTODEL"
	// Trigger /menu (user msg 500 -> bot sends msg 777).
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, "555666", "", &tgMessage{
		MessageID: 500,
		From:      &tgUser{ID: 555666},
		Text:      "/menu",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: 555666},
	})

	// After 60ms, interact with bot msg 777 to reset its sliding timer.
	time.Sleep(60 * time.Millisecond)
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-keepalive",
		From: &tgUser{ID: 555666},
		Data: "bot:panel",
		Message: &struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}{
			MessageID: 777,
			Chat: struct {
				ID int64 `json:"id"`
			}{ID: 555666},
		},
	})

	// At 150ms from start (90ms after callback): msg 500 should be deleted, msg 777 should still be alive.
	time.Sleep(90 * time.Millisecond)
	mu.Lock()
	has500 := false
	has777Early := false
	for _, id := range deleted {
		if id == 500 {
			has500 = true
		}
		if id == 777 {
			has777Early = true
		}
	}
	mu.Unlock()
	if !has500 {
		t.Fatalf("expected triggering /menu command (msg 500) deleted after TTL, deleted=%v", deleted)
	}
	if has777Early {
		t.Fatalf("expected bot menu msg 777 timer to be reset on click, but it was already deleted: %v", deleted)
	}

	// After another 100ms (190ms after callback > 120ms TTL): msg 777 should now be deleted too.
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	has777 := false
	for _, id := range deleted {
		if id == 777 {
			has777 = true
		}
	}
	mu.Unlock()
	if !has777 {
		t.Fatalf("expected bot menu msg 777 deleted after idle TTL, deleted=%v", deleted)
	}
}
