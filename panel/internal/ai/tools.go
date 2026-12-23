package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func buildToolCatalog() []ToolDefinition {
	return []ToolDefinition{
		// ── Read / Diagnostics (ai:read+) ───────────────────────────────────
		{
			Name:          "list_servers",
			Description:   "列出受管 VPS 节点列表，包含在线状态、地区、IP、SSH 状态与账单摘要（已脱敏，绝不返回 Agent Token）。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"search": map[string]any{"type": "string", "description": "按节点名称或 IP 关键字过滤"},
					"tag":    map[string]any{"type": "string", "description": "按标签过滤"},
					"region": map[string]any{"type": "string", "description": "按地区代码过滤（如 US/JP/HK）"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"items": map[string]any{"type": "array", "description": "受管节点对象列表（uuid/name/online/region/ipv4/ipv6/ssh_port/billing 等）"},
					"count": map[string]any{"type": "integer", "description": "返回的节点总数"},
				},
			},
		},
		{
			Name:          "get_server_metrics",
			Description:   "查询指定节点的实时系统负载与 1m / 5m / 1h 分级历史遥测指标（CPU、内存、磁盘、网络速率）。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid"},
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "目标服务器节点 UUID"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "节点 UUID"},
					"latest":    map[string]any{"type": "object", "description": "最新一次上报的实时系统指标快照"},
					"series_1m": map[string]any{"type": "array", "description": "1 分钟粒度时间序列"},
					"series_5m": map[string]any{"type": "array", "description": "5 分钟粒度时间序列"},
					"series_1h": map[string]any{"type": "array", "description": "1 小时粒度时间序列"},
				},
			},
		},
		{
			Name:          "list_inbounds",
			Description:   "查询物理代理入站及其下挂虚拟入站列表，可按节点 UUID 或协议过滤。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "按服务器节点 UUID 过滤"},
					"protocol":  map[string]any{"type": "string", "description": "按协议过滤（vless/vmess/trojan/shadowsocks/hysteria2/tuic/anytls/http/socks）"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"items": map[string]any{"type": "array", "description": "入站配置列表（含 virtual_inbounds、port、core、security 等）"},
					"count": map[string]any{"type": "integer", "description": "入站总数"},
				},
			},
		},
		{
			Name:          "list_outbounds",
			Description:   "查询单跳代理出站配置列表（已脱敏，不返回明文出站密钥）。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "按部署节点 UUID 过滤"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"items": map[string]any{"type": "array", "description": "出站对象列表（id/tag/protocol/address/port/node_uuids 等）"},
					"count": map[string]any{"type": "integer", "description": "出站总数"},
				},
			},
		},
		{
			Name:          "probe_outbound_latency",
			Description:   "在绑定在线节点上执行真实协议端到端 204 + TCP 握手双指标测速（支持已保存 outbound_id 或未保存 draft 预测）。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"outbound_id": map[string]any{"type": "string", "description": "已保存的出站 UUID"},
					"draft":       map[string]any{"type": "object", "description": "未保存的出站草稿配置（用于保存前预探测）"},
					"node_uuids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "指定执行测速的节点 UUID 列表"},
					"test_url":    map[string]any{"type": "string", "description": "204 探测地址（默认 https://www.gstatic.com/generate_204）"},
					"timeout_sec": map[string]any{"type": "integer", "minimum": 1, "maximum": 30, "description": "超时时间（秒，1~30）"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"results": map[string]any{"type": "array", "description": "各节点探测结果数组（node_uuid/ok/tcp_rtt_ms/http_rtt_ms/error）"},
				},
			},
		},
		{
			Name:          "test_route",
			Description:   "离线分流路由命中测试器，返回完整匹配轨迹、用户权限校验结果及 DNS/GeoIP 评估详情。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid", "target"},
				"properties": map[string]any{
					"node_uuid":          map[string]any{"type": "string", "description": "目标节点 UUID"},
					"inbound_id":         map[string]any{"type": "string", "description": "来源入站 UUID"},
					"virtual_inbound_id": map[string]any{"type": "integer", "description": "来源虚拟入站 ID"},
					"user_id":            map[string]any{"type": "string", "description": "模拟代理用户 UUID（可选）"},
					"target":             map[string]any{"type": "string", "description": "目标域名、URL 或 IP 地址"},
					"port":               map[string]any{"type": "integer", "description": "目标端口（如 443）"},
					"network":            map[string]any{"type": "string", "enum": []string{"tcp", "udp"}, "description": "传输层协议"},
					"protocol":           map[string]any{"type": "string", "enum": []string{"http", "tls", "quic", "bittorrent"}, "description": "嗅探协议"},
					"source_ip":          map[string]any{"type": "string", "description": "模拟客户端来源 IP"},
					"resolved_ips":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "预解析目标 IP 列表"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"matched_rule_id":   map[string]any{"type": "string", "description": "命中的路由规则 ID（未命中为空）"},
					"matched_rule_name": map[string]any{"type": "string", "description": "命中的路由规则名称"},
					"target_outbound":   map[string]any{"type": "string", "description": "最终走向的目标出站标识"},
					"trace":             map[string]any{"type": "array", "description": "逐条规则匹配与排除原因追踪列表"},
				},
			},
		},
		{
			Name:          "query_traffic_stats",
			Description:   "查询 3 档时间范围的节点/入站流量统计，以及 Top-20 根域名（eTLD+1）访问分析。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"range":         map[string]any{"type": "string", "enum": []string{"1d", "3d", "7d"}, "description": "节点流量统计时间范围"},
					"window":        map[string]any{"type": "string", "enum": []string{"30m", "24h", "7d", "custom"}, "description": "域名统计窗口"},
					"node_uuid":     map[string]any{"type": "string", "description": "按节点 UUID 过滤"},
					"user_id":       map[string]any{"type": "string", "description": "按用户 UUID 过滤"},
					"domain_search": map[string]any{"type": "string", "description": "根域名关键字筛选"},
					"from":          map[string]any{"type": "string", "description": "custom 窗口起始时间（RFC3339）"},
					"to":            map[string]any{"type": "string", "description": "custom 窗口结束时间（RFC3339）"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"stats_enabled": map[string]any{"type": "boolean", "description": "是否启用了流量域名统计"},
					"node_usage":    map[string]any{"type": "object", "description": "各节点与入站上下行流量汇总及序列"},
					"domain_stats":  map[string]any{"type": "object", "description": "Top-20 根域名流量与请求次数排行"},
				},
			},
		},
		{
			Name:          "get_billing_renewal_plan",
			Description:   "按北京时间自然月计算服务器续费账单计划，包含月末对齐、优惠折扣与多币种汇率折算。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"month":    map[string]any{"type": "string", "description": "目标北京时间月份 YYYY-MM（默认下月）"},
					"currency": map[string]any{"type": "string", "description": "展示币种（CNY/USD/EUR/GBP/CAD/HKD）"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_month":        map[string]any{"type": "string", "description": "计算的目标月份 YYYY-MM"},
					"display_currency":    map[string]any{"type": "string", "description": "汇总展示币种"},
					"payable_total_micros": map[string]any{"type": "integer", "description": "应付总额（百万分之一货币单位）"},
					"items":               map[string]any{"type": "array", "description": "各到期节点续费明细列表"},
				},
			},
		},
		{
			Name:          "list_active_alerts",
			Description:   "查询近期告警事件记录与已配置告警规则（涵盖离线、负载、延迟、回程切线、流量）。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":  map[string]any{"type": "string", "description": "按告警类别过滤（offline/latency/return_route/login/renewal）"},
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "最大返回事件条数"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"events": map[string]any{"type": "array", "description": "近期触发的告警事件列表"},
					"rules":  map[string]any{"type": "array", "description": "当前生效的告警规则列表"},
				},
			},
		},
		{
			Name:          "get_audit_logs",
			Description:   "查询主控结构化操作审计日志，支持按操作者角色（admin/ai/system/cf_edge）、动作与状态筛选。",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"actor_type": map[string]any{"type": "string", "enum": []string{"admin", "ai", "system", "cf_edge"}, "description": "操作者类型"},
					"action":     map[string]any{"type": "string", "description": "动作名称关键字过滤"},
					"status":     map[string]any{"type": "string", "enum": []string{"ok", "denied", "error"}, "description": "执行结果状态"},
					"limit":      map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "单页条数"},
					"offset":     map[string]any{"type": "integer", "minimum": 0, "description": "分页偏移量"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"items": map[string]any{"type": "array", "description": "审计日志条目列表（actor/action/resource/ip/status/detail）"},
					"total": map[string]any{"type": "integer", "description": "符合条件的总记录数"},
				},
			},
		},

		// ── Write / Orchestrate (ai:operate+ with dry_run & idempotency_key) ──
		{
			Name:          "upsert_inbound",
			Description:   "创建或更新代理入站，自动执行双内核合规校验、同节点端口防撞车、防火墙联动与单 IP 并发同步；支持 dry_run=true 预演与幂等键。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                   map[string]any{"type": "string", "description": "留空新建；填入已有入站 UUID 则更新"},
					"node_uuid":            map[string]any{"type": "string", "description": "所属节点 UUID"},
					"name":                 map[string]any{"type": "string", "description": "入站展示名称"},
					"enabled":              map[string]any{"type": "boolean", "description": "是否启用"},
					"protocol":             map[string]any{"type": "string", "description": "代理协议（vless/vmess/trojan/shadowsocks/hysteria2/tuic/anytls 等）"},
					"core":                 map[string]any{"type": "string", "enum": []string{"sing-box", "xray"}, "description": "运行内核"},
					"listen":               map[string]any{"type": "string", "description": "监听地址"},
					"stack":                map[string]any{"type": "string", "enum": []string{"ipv4", "ipv6", "dual"}, "description": "IP 地址栈"},
					"port":                 map[string]any{"type": "integer", "minimum": 1, "maximum": 65535, "description": "监听端口"},
					"transport":            map[string]any{"type": "string", "description": "传输方式（tcp/ws/grpc/xhttp/httpupgrade）"},
					"security":             map[string]any{"type": "string", "description": "加密方式（none/tls/reality）"},
					"cert_id":              map[string]any{"type": "string", "description": "关联 TLS 证书 ID"},
					"flow":                 map[string]any{"type": "string", "description": "流控参数（如 xtls-rprx-vision）"},
					"share_strategy":       map[string]any{"type": "string", "description": "订阅分享主机策略"},
					"public_host":          map[string]any{"type": "string", "description": "自定义分享域名或 IP"},
					"public_port":          map[string]any{"type": "integer", "description": "自定义分享端口"},
					"firewall_allow":       map[string]any{"type": "boolean", "description": "是否联动防火墙自动放行端口"},
					"firewall_allow_nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "仅放行指定中转节点 UUID 列表"},
					"max_conns_per_ip":     map[string]any{"type": "integer", "minimum": 0, "description": "单 IP 最大并发连接数"},
					"settings":             map[string]any{"type": "object", "description": "协议扩展设置（SNI、REALITY Dest、Path 等）"},
					"dry_run":              map[string]any{"type": "boolean", "description": "true 时仅预检与规划变更，不落库不推送"},
					"idempotency_key":      map[string]any{"type": "string", "description": "幂等请求键（防重复写入）"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":      map[string]any{"type": "string", "description": "新建或更新后的入站 UUID（dry_run 时返回预演计划对象）"},
					"name":    map[string]any{"type": "string", "description": "入站名称"},
					"dry_run": map[string]any{"type": "boolean", "description": "若为预演模式则包含 dry_run=true 及影响摘要"},
				},
			},
		},
		{
			Name:          "upsert_outbound",
			Description:   "创建或更新单跳代理出站（支持 direct / 引用入站 / 外部落地，禁止中转链）；支持 dry_run=true 与幂等键。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                map[string]any{"type": "string", "description": "留空新建；填入已有出站 UUID 则更新"},
					"tag":               map[string]any{"type": "string", "description": "出站唯一标识 Tag"},
					"protocol":          map[string]any{"type": "string", "description": "出站协议（direct/vless/vmess/trojan/shadowsocks/socks/http 等）"},
					"address":           map[string]any{"type": "string", "description": "落地服务器地址"},
					"port":              map[string]any{"type": "integer", "description": "落地端口"},
					"source_inbound_id": map[string]any{"type": "string", "description": "引用已有入站 ID 作为落地来源"},
					"node_uuids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "下发部署的目标节点 UUID 列表"},
					"settings":          map[string]any{"type": "object", "description": "协议与域名策略配置"},
					"secrets":           map[string]any{"type": "object", "description": "出站鉴权密钥（加密存库）"},
					"enabled":           map[string]any{"type": "boolean", "description": "是否启用"},
					"dry_run":           map[string]any{"type": "boolean", "description": "true 时仅预演校验不落库"},
					"idempotency_key":   map[string]any{"type": "string", "description": "幂等请求键"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":      map[string]any{"type": "string", "description": "出站 UUID（dry_run 时返回预演结果）"},
					"tag":     map[string]any{"type": "string", "description": "出站标识 Tag"},
					"dry_run": map[string]any{"type": "boolean", "description": "预演标记"},
				},
			},
		},
		{
			Name:          "upsert_route",
			Description:   "创建或更新按优先级排序的分流路由规则，自动执行跨内核拨号兼容性校验；支持 dry_run=true 与幂等键。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                  map[string]any{"type": "string", "description": "留空新建；填入已有路由 UUID 则更新"},
					"name":                map[string]any{"type": "string", "description": "路由规则名称"},
					"priority":            map[string]any{"type": "integer", "description": "优先级（数值越小越先匹配）"},
					"enabled":             map[string]any{"type": "boolean", "description": "是否启用"},
					"node_uuids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "生效节点 UUID 列表"},
					"route_sources":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "限定来源入站/虚拟入站列表"},
					"domains":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "域名或 geosite 规则数组"},
					"ips":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "IP/CIDR 或 geoip 规则数组"},
					"ports":               map[string]any{"type": "string", "description": "目标端口表达式（如 80,443）"},
					"network":             map[string]any{"type": "string", "description": "tcp / udp"},
					"protocols":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "嗅探协议列表"},
					"sources":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "来源 IP/CIDR 列表"},
					"target_outbound_tag": map[string]any{"type": "string", "description": "主目标出站 Tag（如 direct/block/自定义）"},
					"failover_policy":     map[string]any{"type": "string", "enum": []string{"none", "failover"}, "description": "故障切换策略"},
					"backup_outbound_tag": map[string]any{"type": "string", "description": "备用出站 Tag"},
					"backup_direct":       map[string]any{"type": "boolean", "description": "故障时是否回退直连"},
					"dry_run":             map[string]any{"type": "boolean", "description": "true 时仅预演校验不落库"},
					"idempotency_key":     map[string]any{"type": "string", "description": "幂等请求键"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                  map[string]any{"type": "string", "description": "路由规则 UUID（dry_run 时返回预演结果）"},
					"name":                map[string]any{"type": "string", "description": "规则名称"},
					"target_outbound_tag": map[string]any{"type": "string", "description": "目标出站标识"},
				},
			},
		},
		{
			Name:          "upsert_decoy_site",
			Description:   "创建或更新节点内置回环伪装站（127.0.0.1:8443/8080，免 Caddy/root，主控自动处理 CF DNS 与证书）；支持 dry_run=true。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":               map[string]any{"type": "string", "description": "留空新建；填入已有伪装站 ID 则更新"},
					"node_uuid":        map[string]any{"type": "string", "description": "目标服务器节点 UUID"},
					"domain":           map[string]any{"type": "string", "description": "伪装站域名"},
					"cert_id":          map[string]any{"type": "string", "description": "关联 TLS 证书 ID"},
					"cf_credential_id": map[string]any{"type": "string", "description": "用于自动解析 DNS 与签发证书的 CF 凭证 ID"},
					"disable_cf_auto":  map[string]any{"type": "boolean", "description": "禁用 CF 自动操作"},
					"sync_dns":         map[string]any{"type": "boolean", "description": "是否同步创建/更新 DNS A/AAAA 记录"},
					"template":         map[string]any{"type": "string", "enum": []string{"corporate", "blog", "saas", "status", "custom"}, "description": "内置或自定义模板标识"},
					"enable_http80":    map[string]any{"type": "boolean", "description": "是否开启公网 :80 跳转 HTTPS"},
					"max_conns":        map[string]any{"type": "integer", "description": "伪装站最大并发连接数"},
					"enabled":          map[string]any{"type": "boolean", "description": "是否启用"},
					"dry_run":          map[string]any{"type": "boolean", "description": "true 时仅预演校验不落库"},
					"idempotency_key":  map[string]any{"type": "string", "description": "幂等请求键"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":       map[string]any{"type": "string", "description": "伪装站 ID（dry_run 时返回预演结果）"},
					"domain":   map[string]any{"type": "string", "description": "绑定域名"},
					"template": map[string]any{"type": "string", "description": "生效模板名"},
				},
			},
		},
		{
			Name:          "manage_user_grant",
			Description:   "为代理用户授权、撤销或整体替换物理/虚拟入站访问权限（权密分离，保留用户独立凭据不断网）；支持 dry_run=true。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"user_id", "action", "inbound_id"},
				"properties": map[string]any{
					"user_id":            map[string]any{"type": "string", "description": "代理用户 UUID"},
					"action":             map[string]any{"type": "string", "enum": []string{"grant", "revoke", "replace"}, "description": "授权动作（新增授权 / 撤销 / 全量替换）"},
					"inbound_id":         map[string]any{"type": "string", "description": "目标入站 UUID"},
					"virtual_inbound_id": map[string]any{"type": "integer", "description": "目标虚拟入站 ID（可选）"},
					"grants":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "action=replace 时的完整授权列表"},
					"dry_run":            map[string]any{"type": "boolean", "description": "true 时仅预演不生效"},
					"idempotency_key":    map[string]any{"type": "string", "description": "幂等请求键"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":       map[string]any{"type": "string", "description": "代理用户 UUID（dry_run 时返回预演结果）"},
					"username": map[string]any{"type": "string", "description": "用户名"},
					"grants":   map[string]any{"type": "array", "description": "更新后的完整入站授权列表"},
				},
			},
		},
		{
			Name:          "manage_firewall_rule",
			Description:   "在指定节点上创建、更新或删除手动端口防火墙规则（绝不触碰 SSH 规则或入站联动规则）；支持 dry_run=true。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid"},
				"properties": map[string]any{
					"operation":       map[string]any{"type": "string", "enum": []string{"create", "update", "delete"}, "description": "操作类型（默认 create）"},
					"node_uuid":       map[string]any{"type": "string", "description": "目标节点 UUID"},
					"rule_id":         map[string]any{"type": "string", "description": "update/delete 时必填的规则 ID"},
					"action":          map[string]any{"type": "string", "enum": []string{"allow", "deny"}, "description": "放行或拒绝"},
					"protocol":        map[string]any{"type": "string", "enum": []string{"tcp", "udp", "both"}, "description": "协议类型"},
					"port":            map[string]any{"type": "string", "description": "端口或区间（如 443、8000-8080、*）"},
					"source":          map[string]any{"type": "string", "description": "来源 IP 或 CIDR"},
					"stack":           map[string]any{"type": "string", "enum": []string{"v4", "v6"}, "description": "地址栈"},
					"priority":        map[string]any{"type": "integer", "description": "规则优先级（2..9999）"},
					"enabled":         map[string]any{"type": "boolean", "description": "是否启用"},
					"comment":         map[string]any{"type": "string", "description": "规则备注"},
					"dry_run":         map[string]any{"type": "boolean", "description": "true 时仅预演不下发"},
					"idempotency_key": map[string]any{"type": "string", "description": "幂等请求键"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dry_run":         map[string]any{"type": "boolean", "description": "是否为预演结果"},
					"items":           map[string]any{"type": "array", "description": "operation=create 时返回的规则列表"},
					"rule":            map[string]any{"type": "object", "description": "operation=update 时返回的更新后规则"},
					"deleted_rule_id": map[string]any{"type": "string", "description": "operation=delete 时返回的已删除规则 ID"},
				},
			},
		},
		{
			Name:          "toggle_ssh_access",
			Description:   "在节点内核 nftables 集合中临时放行或立即收回 SSH 访问权限（到点自动过期）；支持 dry_run=true。",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid", "action"},
				"properties": map[string]any{
					"node_uuid":       map[string]any{"type": "string", "description": "目标服务器节点 UUID"},
					"action":          map[string]any{"type": "string", "enum": []string{"open", "close"}, "description": "开启临时放行或立即关闭"},
					"scope":           map[string]any{"type": "string", "enum": []string{"my_ip", "all"}, "description": "放行范围（仅当前 IP 或全网）"},
					"client_ip":       map[string]any{"type": "string", "description": "scope=my_ip 时指定客户端 IP（留空取请求来源 IP）"},
					"ttl_sec":         map[string]any{"type": "integer", "minimum": 60, "maximum": 86400, "description": "临时放行有效期（秒，60~86400）"},
					"dry_run":         map[string]any{"type": "boolean", "description": "true 时仅预演校验不下发"},
					"idempotency_key": map[string]any{"type": "string", "description": "幂等请求键"},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dry_run": map[string]any{"type": "boolean", "description": "是否为预演结果"},
					"grant":   map[string]any{"type": "object", "description": "临时 SSH 授权对象（id/node_uuid/scope/client_ip/ttl_sec/expires_at）"},
				},
			},
		},
	}
}

func (s *Service) executeTool(ctx context.Context, r *http.Request, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "list_servers":
		var in struct {
			Search string `json:"search"`
			Tag    string `json:"tag"`
			Region string `json:"region"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, err := s.ops.ListServers(ctx, in.Search, in.Tag, in.Region)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "count": len(items)}, nil

	case "get_server_metrics":
		var in struct {
			NodeUUID string `json:"node_uuid"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.NodeUUID) == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
		}
		return s.ops.GetServerMetrics(ctx, strings.TrimSpace(in.NodeUUID))

	case "list_inbounds":
		var in struct {
			NodeUUID string `json:"node_uuid"`
			Protocol string `json:"protocol"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, err := s.nodemgt.ListInbounds(ctx, in.NodeUUID, in.Protocol)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "count": len(items)}, nil

	case "list_outbounds":
		var in struct {
			NodeUUID string `json:"node_uuid"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, err := s.nodemgt.ListOutbounds(ctx, in.NodeUUID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "count": len(items)}, nil

	case "probe_outbound_latency":
		var in nodemgt.OutboundProbeRequest
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		results, err := s.nodemgt.ProbeOutbound(ctx, in)
		if err != nil {
			return nil, err
		}
		return map[string]any{"results": results}, nil

	case "test_route":
		var in nodemgt.RouteTestRequest
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		return s.nodemgt.TestRoute(ctx, in)

	case "query_traffic_stats":
		var in struct {
			Range        string `json:"range"`
			Window       string `json:"window"`
			NodeUUID     string `json:"node_uuid"`
			UserID       string `json:"user_id"`
			DomainSearch string `json:"domain_search"`
			From         string `json:"from"`
			To           string `json:"to"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		nodeUsage, err := s.nodemgt.QueryNodeUsageStats(ctx, in.Range, in.UserID)
		if err != nil {
			return nil, err
		}
		domainStats, err := s.nodemgt.QueryDomainStats(ctx, in.Window, in.NodeUUID, in.UserID, in.DomainSearch, in.From, in.To)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"stats_enabled": s.nodemgt.GetStatsEnabled(ctx),
			"node_usage":    nodeUsage,
			"domain_stats":  domainStats,
		}, nil

	case "get_billing_renewal_plan":
		var in struct {
			Month    string `json:"month"`
			Currency string `json:"currency"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		return s.billing.GetRenewalPlan(ctx, in.Month, in.Currency)

	case "list_active_alerts":
		var in struct {
			Kind  string `json:"kind"`
			Limit int    `json:"limit"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		events, err := s.ops.ListAlertEvents(ctx, in.Kind, in.Limit)
		if err != nil {
			return nil, err
		}
		rules, err := s.ops.ListAlertRules(ctx, in.Kind)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"events": events,
			"rules":  rules,
		}, nil

	case "get_audit_logs":
		var in struct {
			ActorType string `json:"actor_type"`
			Action    string `json:"action"`
			Status    string `json:"status"`
			Limit     int    `json:"limit"`
			Offset    int    `json:"offset"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, total, err := s.audit.List(ctx, audit.QueryFilter{
			ActorType: in.ActorType,
			Action:    in.Action,
			Status:    in.Status,
			Limit:     in.Limit,
			Offset:    in.Offset,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "total": total}, nil

	case "upsert_inbound":
		var in struct {
			ID string `json:"id"`
			nodemgt.InboundInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateInbound(ctx, strings.TrimSpace(in.ID), in.InboundInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateInbound(ctx, in.InboundInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "upsert_outbound":
		var in struct {
			ID string `json:"id"`
			nodemgt.OutboundInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateOutbound(ctx, strings.TrimSpace(in.ID), in.OutboundInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateOutbound(ctx, in.OutboundInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "upsert_route":
		var in struct {
			ID string `json:"id"`
			nodemgt.RouteInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateRoute(ctx, strings.TrimSpace(in.ID), in.RouteInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateRoute(ctx, in.RouteInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "upsert_decoy_site":
		var in struct {
			ID string `json:"id"`
			nodemgt.DecoySiteInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateDecoySite(ctx, strings.TrimSpace(in.ID), in.DecoySiteInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateDecoySite(ctx, in.DecoySiteInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "manage_user_grant":
		var in struct {
			UserID           string             `json:"user_id"`
			Action           string             `json:"action"` // grant | revoke | replace
			InboundID        string             `json:"inbound_id"`
			VirtualInboundID *int64             `json:"virtual_inbound_id,omitempty"`
			Grants           []nodemgt.GrantRef `json:"grants,omitempty"`
			DryRun           bool               `json:"dry_run"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		userID := strings.TrimSpace(in.UserID)
		if userID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "user_id is required").WithField("user_id")
		}
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action == "" {
			action = "grant"
		}
		if action != "grant" && action != "revoke" && action != "replace" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "action must be grant, revoke, or replace").
				WithField("action").WithAllowedValues("grant", "revoke", "replace")
		}
		user, err := s.nodemgt.GetUser(ctx, userID)
		if err != nil {
			return nil, err
		}

		nextGrants := make([]nodemgt.GrantRef, 0, len(user.Grants)+1)
		switch action {
		case "replace":
			nextGrants = append(nextGrants, in.Grants...)
		case "grant":
			if strings.TrimSpace(in.InboundID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "inbound_id is required for action=grant").WithField("inbound_id")
			}
			nextGrants = append(nextGrants, user.Grants...)
			exists := false
			for _, g := range nextGrants {
				if g.InboundID == in.InboundID && equalInt64Ptr(g.VirtualInboundID, in.VirtualInboundID) {
					exists = true
					break
				}
			}
			if !exists {
				nextGrants = append(nextGrants, nodemgt.GrantRef{
					InboundID:        strings.TrimSpace(in.InboundID),
					VirtualInboundID: in.VirtualInboundID,
				})
			}
		case "revoke":
			if strings.TrimSpace(in.InboundID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "inbound_id is required for action=revoke").WithField("inbound_id")
			}
			for _, g := range user.Grants {
				if g.InboundID == strings.TrimSpace(in.InboundID) && equalInt64Ptr(g.VirtualInboundID, in.VirtualInboundID) {
					continue
				}
				nextGrants = append(nextGrants, g)
			}
		}

		updated, dry, err := s.nodemgt.UpdateUser(ctx, userID, nodemgt.ProxyUserInput{
			Grants: &nextGrants,
			DryRun: in.DryRun,
		})
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return updated, nil

	case "manage_firewall_rule":
		var in struct {
			Operation string `json:"operation"` // create | update | delete
			NodeUUID  string `json:"node_uuid"`
			RuleID    string `json:"rule_id"`
			ops.UpsertFirewallRuleRequest
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		nodeUUID := strings.TrimSpace(in.NodeUUID)
		if nodeUUID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
		}
		op := strings.ToLower(strings.TrimSpace(in.Operation))
		if op == "" {
			op = "create"
		}
		switch op {
		case "create":
			rules, err := s.ops.CreateFirewallRule(ctx, nodeUUID, in.UpsertFirewallRuleRequest)
			if err != nil {
				return nil, err
			}
			return map[string]any{"dry_run": in.DryRun, "items": rules}, nil
		case "update":
			if strings.TrimSpace(in.RuleID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "rule_id is required for operation=update").WithField("rule_id")
			}
			rule, err := s.ops.UpdateFirewallRule(ctx, nodeUUID, strings.TrimSpace(in.RuleID), in.UpsertFirewallRuleRequest)
			if err != nil {
				return nil, err
			}
			return map[string]any{"dry_run": in.DryRun, "rule": rule}, nil
		case "delete":
			if strings.TrimSpace(in.RuleID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "rule_id is required for operation=delete").WithField("rule_id")
			}
			if in.DryRun {
				return map[string]any{"dry_run": true, "operation": "delete", "node_uuid": nodeUUID, "rule_id": in.RuleID}, nil
			}
			if err := s.ops.DeleteFirewallRule(ctx, nodeUUID, strings.TrimSpace(in.RuleID)); err != nil {
				return nil, err
			}
			return map[string]any{"ok": true, "deleted_rule_id": in.RuleID}, nil
		default:
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "operation must be create, update, or delete").
				WithField("operation").WithAllowedValues("create", "update", "delete")
		}

	case "toggle_ssh_access":
		var in struct {
			NodeUUID string `json:"node_uuid"`
			ops.SSHTempAccessRequest
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		nodeUUID := strings.TrimSpace(in.NodeUUID)
		if nodeUUID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
		}
		if strings.TrimSpace(in.ClientIP) == "" && r != nil {
			in.ClientIP = auth.ClientIP(r)
		}
		grant, err := s.ops.ApplySSHTempAccess(ctx, nodeUUID, in.SSHTempAccessRequest, "panel")
		if err != nil {
			return nil, err
		}
		return map[string]any{"dry_run": in.DryRun, "grant": grant}, nil

	default:
		return nil, apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("unknown MCP tool %q", name))
	}
}

func decodeArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return apierr.BadRequest(apierr.CodeInvalidArgument, "invalid tool arguments JSON: "+err.Error())
	}
	return nil
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
