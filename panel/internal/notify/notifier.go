package notify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EventType identifies the exact 4 core notification event categories locked for v2.0.
type EventType string

const (
	EventLogin             EventType = "login"
	EventNodeOnlineOffline EventType = "node_online_offline"
	EventRenewalExpiry     EventType = "renewal_expiry"
	EventReturnRoute       EventType = "return_route"
)

// SilenceMode identifies the 5-tier global silence options.
const (
	SilenceOff     = "off"
	Silence24h     = "24h"
	Silence3d      = "3d"
	Silence7d      = "7d"
	SilenceForever = "forever"
)

// Severity levels aligned with alert_events.severity.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
	SeverityRecovery = "recovery"
)

// ValidEventTypes returns the 4 locked core event types.
func ValidEventTypes() []string {
	return []string{
		string(EventLogin),
		string(EventNodeOnlineOffline),
		string(EventRenewalExpiry),
		string(EventReturnRoute),
	}
}

// ValidSilenceModes returns the 5 locked global silence modes.
func ValidSilenceModes() []string {
	return []string{SilenceOff, Silence24h, Silence3d, Silence7d, SilenceForever}
}

// IsValidEventType reports whether t is one of the 4 locked event types.
func IsValidEventType(t EventType) bool {
	switch t {
	case EventLogin, EventNodeOnlineOffline, EventRenewalExpiry, EventReturnRoute:
		return true
	default:
		return false
	}
}

// IsValidSilenceMode reports whether m is one of the 5 locked silence modes.
func IsValidSilenceMode(m string) bool {
	switch m {
	case SilenceOff, Silence24h, Silence3d, Silence7d, SilenceForever:
		return true
	default:
		return false
	}
}

// Event represents a notification event dispatched through a Notifier channel.
type Event struct {
	Type       EventType      `json:"type"`
	Severity   string         `json:"severity,omitempty"`
	IsRecovery bool           `json:"is_recovery,omitempty"`
	NodeUUID   string         `json:"node_uuid,omitempty"`
	NodeName   string         `json:"node_name,omitempty"`
	Title      string         `json:"title"`
	Body       string         `json:"body"`
	OccurredAt time.Time      `json:"occurred_at,omitempty"`
	Meta       map[string]any `json:"meta,omitempty"`
}

// Notifier is the extensible notification channel interface (v2.0 ships Telegram Bot only).
type Notifier interface {
	ChannelName() string
	Send(ctx context.Context, ev Event) error
}

// RenderMessage builds a structured, readable message for Telegram delivery or live preview.
func RenderMessage(ev Event) string {
	icon := eventIcon(ev)
	title := strings.TrimSpace(ev.Title)
	if title == "" {
		title = defaultEventTitle(ev)
	}

	var b strings.Builder
	b.WriteString(icon)
	b.WriteString(" ")
	b.WriteString(title)

	if ev.NodeName != "" {
		b.WriteString("\n节点: ")
		b.WriteString(ev.NodeName)
	}
	if body := strings.TrimSpace(ev.Body); body != "" {
		b.WriteString("\n")
		b.WriteString(body)
	}
	ts := ev.OccurredAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	cst := time.FixedZone("CST", 8*3600)
	b.WriteString("\n时间: ")
	b.WriteString(ts.In(cst).Format("2006-01-02 15:04:05 CST"))
	return b.String()
}

func eventIcon(ev Event) string {
	if ev.IsRecovery || ev.Severity == SeverityRecovery {
		return "🟢"
	}
	switch ev.Type {
	case EventLogin:
		if ev.Severity == SeverityCritical || ev.Severity == SeverityWarning {
			return "🚨"
		}
		return "🔐"
	case EventNodeOnlineOffline:
		return "🔴"
	case EventRenewalExpiry:
		if ev.Meta != nil {
			if kind, _ := ev.Meta["subtype"].(string); kind == "auto_renewal" {
				return "🔄"
			}
		}
		return "⏳"
	case EventReturnRoute:
		return "🔀"
	default:
		return "ℹ️"
	}
}

func defaultEventTitle(ev Event) string {
	switch ev.Type {
	case EventLogin:
		if ev.Severity == SeverityCritical || ev.Severity == SeverityWarning {
			return "管理员登录安全锁定告警"
		}
		return "管理员登录成功通知"
	case EventNodeOnlineOffline:
		if ev.IsRecovery || ev.Severity == SeverityRecovery {
			return "服务器恢复上线"
		}
		return "服务器离线告警"
	case EventRenewalExpiry:
		if ev.Meta != nil {
			if kind, _ := ev.Meta["subtype"].(string); kind == "auto_renewal" {
				return "服务器自动续费完成"
			}
		}
		return "服务器续费到期提醒"
	case EventReturnRoute:
		if ev.IsRecovery || ev.Severity == SeverityRecovery {
			return "回程线路恢复正常"
		}
		return "回程线路切换告警"
	default:
		return fmt.Sprintf("系统通知 (%s)", ev.Type)
	}
}
