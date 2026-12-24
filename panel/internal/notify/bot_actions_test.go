package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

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
		Text: "/menu",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: 999999},
	})
	if len(sentMessages) != 0 {
		t.Fatalf("expected unauthorized /menu ignored, got %d messages", len(sentMessages))
	}

	// 2. Authorized user sends /panel -> receives permanent open/close menu.
	svc.handleIncomingMessage(ctx, tgMock.URL, tok, "555666", "", &tgMessage{
		Text: "/panel",
		Chat: struct {
			ID int64 `json:"id"`
		}{ID: 555666},
	})
	if len(sentMessages) != 1 || sentMessages[0]["reply_markup"] == nil {
		t.Fatalf("expected /panel menu message with reply_markup, got %+v", sentMessages)
	}

	// 3. Click permanent open public panel callback.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-panel-open",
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

	// 4. Click permanent open SSH & permanent close SSH callbacks for node-1.
	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-ssh-open",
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

	svc.handleCallbackQuery(ctx, tgMock.URL, tok, "555666", &tgCallbackQuery{
		ID:   "cb-ssh-close",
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
	if len(actions.sshCalls) != 2 || actions.sshCalls[0] != "node-1:open" || actions.sshCalls[1] != "node-1:close" {
		t.Fatalf("unexpected sshCalls: %+v", actions.sshCalls)
	}
	if len(callbackAnswers) < 3 {
		t.Fatalf("expected callback answers for all clicks, got %d", len(callbackAnswers))
	}
}
