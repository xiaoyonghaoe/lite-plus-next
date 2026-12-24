package notify

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// BotNodeSSHState summarizes one managed node for Telegram Bot SSH control menus.
type BotNodeSSHState struct {
	UUID      string
	Name      string
	Online    bool
	SSHPort   int
	SSHLocked bool // true = ssh_whitelist_enabled (closed to public), false = open
}

// BotPanelAccessState summarizes panel public access status for Telegram Bot menus.
type BotPanelAccessState struct {
	BlockPublicPanel bool
	AdminProxyOnly   bool
	ListenPort       int
}

// BotActionHandler bridges Telegram Bot commands/buttons to panel access & node SSH operations
// without introducing circular imports between notify, nodemgt, and ops.
type BotActionHandler interface {
	GetPanelAccessState(ctx context.Context) (*BotPanelAccessState, error)
	SetPanelPublicAccess(ctx context.Context, open bool) (*BotPanelAccessState, error)
	ListNodesSSH(ctx context.Context) ([]BotNodeSSHState, error)
	SetNodeSSHOpen(ctx context.Context, nodeUUID string, open bool) (*BotNodeSSHState, error)
}

// SetBotActionHandler wires the optional panel/SSH control handler for Telegram Bot menus.
func (s *Service) SetBotActionHandler(h BotActionHandler) {
	s.botActions = h
}

func (s *Service) registerBotCommands(ctx context.Context, apiBase, botToken string) {
	payload := map[string]any{
		"commands": []map[string]string{
			{"command": "menu", "description": "打开面板与 SSH 快捷控制菜单"},
			{"command": "panel", "description": "永久开启或关闭面板公网访问"},
			{"command": "ssh", "description": "永久开启或关闭节点 SSH 端口"},
		},
	}
	_ = s.postTelegramJSON(ctx, apiBase, botToken, "setMyCommands", payload)
}

func (s *Service) handleIncomingMessage(ctx context.Context, apiBase, botToken, allowedChatID, threadID string, msg *tgMessage) {
	if msg == nil {
		return
	}
	if strconv.FormatInt(msg.Chat.ID, 10) != strings.TrimSpace(allowedChatID) {
		return
	}
	text := strings.TrimSpace(msg.Text)
	if !strings.HasPrefix(text, "/") {
		return
	}
	cmd := strings.Fields(text)[0]
	if idx := strings.Index(cmd, "@"); idx > 0 {
		cmd = cmd[:idx]
	}
	cmd = strings.ToLower(cmd)

	switch cmd {
	case "/start", "/menu":
		body, markup := s.renderMainMenu()
		_ = s.sendBotMenuMessage(ctx, apiBase, botToken, allowedChatID, threadID, body, markup)
	case "/panel":
		body, markup := s.renderPanelAccessMenu(ctx)
		_ = s.sendBotMenuMessage(ctx, apiBase, botToken, allowedChatID, threadID, body, markup)
	case "/ssh":
		body, markup := s.renderSSHNodesMenu(ctx)
		_ = s.sendBotMenuMessage(ctx, apiBase, botToken, allowedChatID, threadID, body, markup)
	}
}

func (s *Service) handleBotMenuCallback(ctx context.Context, apiBase, botToken string, cb *tgCallbackQuery) bool {
	data := strings.TrimSpace(cb.Data)
	if !strings.HasPrefix(data, "bot:") {
		return false
	}
	parts := strings.Split(data, ":")
	if len(parts) < 2 {
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无效菜单指令", false)
		return true
	}

	switch parts[1] {
	case "menu":
		body, markup := s.renderMainMenu()
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "", false)
		_ = s.editMessageText(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, body, markup)

	case "panel":
		if len(parts) == 2 {
			body, markup := s.renderPanelAccessMenu(ctx)
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "", false)
			_ = s.editMessageText(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, body, markup)
			return true
		}
		if s.botActions == nil {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "面板控制模块未就绪", true)
			return true
		}
		open := parts[2] == "open"
		if parts[2] != "open" && parts[2] != "close" {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无效操作", false)
			return true
		}
		if _, err := s.botActions.SetPanelPublicAccess(ctx, open); err != nil {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "操作失败: "+err.Error(), true)
			return true
		}
		toast := "已永久关闭面板公网访问（仅保留代理/内网访问）"
		if open {
			toast = "已永久开启面板公网访问"
		}
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, toast, false)
		body, markup := s.renderPanelAccessMenu(ctx)
		_ = s.editMessageText(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, body, markup)

	case "ssh":
		if len(parts) == 2 {
			body, markup := s.renderSSHNodesMenu(ctx)
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "", false)
			_ = s.editMessageText(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, body, markup)
			return true
		}
		if s.botActions == nil {
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "节点控制模块未就绪", true)
			return true
		}
		if parts[2] == "node" && len(parts) >= 4 {
			body, markup := s.renderSingleNodeSSHMenu(ctx, parts[3])
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "", false)
			_ = s.editMessageText(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, body, markup)
			return true
		}
		if (parts[2] == "open" || parts[2] == "close") && len(parts) >= 4 {
			open := parts[2] == "open"
			nodeUUID := parts[3]
			st, err := s.botActions.SetNodeSSHOpen(ctx, nodeUUID, open)
			if err != nil {
				_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "切换 SSH 失败: "+err.Error(), true)
				return true
			}
			toast := fmt.Sprintf("已永久关闭 %s 的公网 SSH (:%d)", st.Name, st.SSHPort)
			if open {
				toast = fmt.Sprintf("已永久开启 %s 的公网 SSH (:%d)", st.Name, st.SSHPort)
			}
			_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, toast, false)
			body, markup := s.renderSingleNodeSSHMenu(ctx, nodeUUID)
			_ = s.editMessageText(ctx, apiBase, botToken, cb.Message.Chat.ID, cb.Message.MessageID, body, markup)
			return true
		}
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "无效 SSH 指令", false)

	default:
		_ = s.answerCallbackQuery(ctx, apiBase, botToken, cb.ID, "不支持的菜单操作", false)
	}
	return true
}

func (s *Service) renderMainMenu() (string, *tgInlineKeyboardMarkup) {
	text := "🛠️ Lite-Plus Next 运维快捷菜单\n请选择要执行的操作："
	markup := &tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: "🌐 面板公网访问控制", CallbackData: "bot:panel"},
			},
			{
				{Text: "🔐 节点 SSH 端口开关", CallbackData: "bot:ssh"},
			},
		},
	}
	return text, markup
}

func (s *Service) renderPanelAccessMenu(ctx context.Context) (string, *tgInlineKeyboardMarkup) {
	if s.botActions == nil {
		return "⚠️ 面板控制模块未初始化", &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"}}},
		}
	}
	st, err := s.botActions.GetPanelAccessState(ctx)
	if err != nil {
		return "⚠️ 读取面板访问状态失败: " + err.Error(), &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"}}},
		}
	}
	pubStatus := "🟢 公网已开放"
	if st.BlockPublicPanel {
		pubStatus = "🔒 公网已关闭（仅代理/内网访问）"
	}
	proxyStatus := "未启用"
	if st.AdminProxyOnly {
		proxyStatus = "已启用（仅选中管理用户可经代理访问）"
	}
	text := fmt.Sprintf(
		"🌐 面板公网访问控制\n\n面板端口: :%d\n外网访问: %s\n管理代理用户限制: %s",
		st.ListenPort, pubStatus, proxyStatus,
	)
	markup := &tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: "🌐 永久开启公网访问", CallbackData: "bot:panel:open"},
				{Text: "🔒 关闭公网访问", CallbackData: "bot:panel:close"},
			},
			{
				{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"},
			},
		},
	}
	return text, markup
}

func (s *Service) renderSSHNodesMenu(ctx context.Context) (string, *tgInlineKeyboardMarkup) {
	if s.botActions == nil {
		return "⚠️ 节点控制模块未初始化", &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"}}},
		}
	}
	nodes, err := s.botActions.ListNodesSSH(ctx)
	if err != nil {
		return "⚠️ 读取节点列表失败: " + err.Error(), &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"}}},
		}
	}
	if len(nodes) == 0 {
		return "🔐 节点 SSH 端口开关\n\n当前暂无受管节点。", &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"}}},
		}
	}
	var rows [][]tgInlineButton
	for _, n := range nodes {
		onlineDot := "🔴"
		if n.Online {
			onlineDot = "🟢"
		}
		sshLabel := "SSH开放"
		if n.SSHLocked {
			sshLabel = "SSH关闭"
		}
		rows = append(rows, []tgInlineButton{
			{
				Text:         fmt.Sprintf("%s %s (:%d · %s)", onlineDot, n.Name, n.SSHPort, sshLabel),
				CallbackData: "bot:ssh:node:" + n.UUID,
			},
		})
	}
	rows = append(rows, []tgInlineButton{{Text: "⬅️ 返回主菜单", CallbackData: "bot:menu"}})
	return "🔐 节点 SSH 端口开关\n\n请选择要操作的节点：", &tgInlineKeyboardMarkup{InlineKeyboard: rows}
}

func (s *Service) renderSingleNodeSSHMenu(ctx context.Context, nodeUUID string) (string, *tgInlineKeyboardMarkup) {
	nodes, err := s.botActions.ListNodesSSH(ctx)
	if err != nil {
		return "⚠️ 读取节点状态失败: " + err.Error(), &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回节点列表", CallbackData: "bot:ssh"}}},
		}
	}
	var target *BotNodeSSHState
	for i := range nodes {
		if nodes[i].UUID == nodeUUID {
			target = &nodes[i]
			break
		}
	}
	if target == nil {
		return "⚠️ 未找到指定节点", &tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{{{Text: "⬅️ 返回节点列表", CallbackData: "bot:ssh"}}},
		}
	}
	onlineText := "离线"
	if target.Online {
		onlineText = "在线"
	}
	sshStatus := "🔓 公网已永久开放"
	if target.SSHLocked {
		sshStatus = "🔒 公网已永久关闭（仅白名单放行）"
	}
	text := fmt.Sprintf(
		"🔐 节点 SSH 端口控制\n\n节点: %s (%s)\nSSH 端口: :%d\n当前状态: %s",
		target.Name, onlineText, target.SSHPort, sshStatus,
	)
	markup := &tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: "🔓 永久开启 SSH", CallbackData: "bot:ssh:open:" + target.UUID},
				{Text: "🔒 永久关闭 SSH", CallbackData: "bot:ssh:close:" + target.UUID},
			},
			{
				{Text: "⬅️ 返回节点列表", CallbackData: "bot:ssh"},
			},
		},
	}
	return text, markup
}

func (s *Service) sendBotMenuMessage(ctx context.Context, apiBase, botToken, chatID, threadID, text string, markup *tgInlineKeyboardMarkup) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if threadID != "" {
		if tid, err := strconv.ParseInt(threadID, 10, 64); err == nil {
			payload["message_thread_id"] = tid
		}
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	return s.postTelegramJSON(ctx, apiBase, botToken, "sendMessage", payload)
}

func (s *Service) editMessageText(ctx context.Context, apiBase, botToken string, chatID, messageID int64, text string, markup *tgInlineKeyboardMarkup) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"message_id":               messageID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	return s.postTelegramJSON(ctx, apiBase, botToken, "editMessageText", payload)
}
