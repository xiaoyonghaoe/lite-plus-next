package sub

import (
	"fmt"
	"html"
	"math"
	"strings"
	"time"
)

// KVSubNodePreview is the concrete per-node preview exported in KVSubPayload and rendered
// on both Panel-direct and CF Pages read-only subscription landing pages.
type KVSubNodePreview struct {
	Name      string   `json:"name"`
	Protocol  string   `json:"protocol"`
	Security  string   `json:"security"`
	Transport string   `json:"transport"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	URI       string   `json:"uri"`
	Targets   []string `json:"targets,omitempty"`
}

// LandingPageData holds strictly read-only summary and concrete node data for the browser HTML landing page.
type LandingPageData struct {
	Username      string
	Status        string
	UniversalURL  string
	UploadBytes   int64
	DownloadBytes int64
	UsedBytes     int64
	QuotaBytes    int64
	ExpiresAt     *time.Time
	ExpiresAtText string
	NodeCount     int
	Nodes         []KVSubNodePreview
}

// BuildNodesPreview projects normalized SubNodes into concrete KVSubNodePreview items
// (preserving physical inbounds, Chinese virtual inbounds, MTProto links, and extra links with share URIs).
func BuildNodesPreview(nodes []SubNode) []KVSubNodePreview {
	out := make([]KVSubNodePreview, 0, len(nodes))
	for _, n := range nodes {
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		sec := strings.ToLower(strings.TrimSpace(n.Security))
		tr := strings.ToLower(strings.TrimSpace(n.Transport))
		switch proto {
		case "hysteria2", "tuic":
			if tr == "" {
				tr = "quic"
			}
			if sec == "" {
				sec = "tls"
			}
		case "trojan", "anytls":
			if tr == "" {
				tr = "tcp"
			}
			if sec == "" {
				sec = "tls"
			}
		case "mtproto":
			if tr == "" {
				tr = "tcp"
			}
			if sec == "" {
				sec = "faketls"
			}
		default:
			if tr == "" {
				tr = "tcp"
			}
			if sec == "" {
				sec = "none"
			}
		}
		out = append(out, KVSubNodePreview{
			Name:      n.Name,
			Protocol:  proto,
			Security:  sec,
			Transport: tr,
			Address:   n.Server,
			Port:      n.Port,
			URI:       FormatNodeShareURI(n),
			Targets:   SupportedLandingTargetsForNode(n),
		})
	}
	return out
}

type landingClientDef struct {
	Label  string
	Desc   string
	Target string
	Accent string
}

var landingClients = []landingClientDef{
	{
		Label:  "全部节点",
		Desc:   "查看账号下全部已授权节点",
		Target: "",
		Accent: "#4f46e5",
	},
	{
		Label:  "Mihomo / Clash",
		Desc:   "Clash Verge · FlClash · Party",
		Target: TargetMihomo,
		Accent: "#6366f1",
	},
	{
		Label:  "sing-box",
		Desc:   "SFA · SFI · Karing · Hiddify",
		Target: TargetSingBox,
		Accent: "#10b981",
	},
	{
		Label:  "Shadowrocket",
		Desc:   "小火箭 · v2rayN · v2rayNG",
		Target: TargetV2Ray,
		Accent: "#0ea5e9",
	},
	{
		Label:  "Surge",
		Desc:   "Surge iOS · Surge macOS",
		Target: TargetSurge,
		Accent: "#8b5cf6",
	},
	{
		Label:  "Loon",
		Desc:   "Loon iOS · Loon tvOS",
		Target: TargetLoon,
		Accent: "#ec4899",
	},
	{
		Label:  "Stash",
		Desc:   "Stash iOS · Stash macOS",
		Target: TargetStash,
		Accent: "#f59e0b",
	},
	{
		Label:  "Telegram",
		Desc:   "MTProto 内置代理 · 一键直连",
		Target: TargetTelegram,
		Accent: "#0284c7",
	},
}

// RenderLandingHTML renders the strictly read-only Chinese modern subscription landing page:
//   - Light/Dark theme toggle persisted in localStorage matching Lite-Plus Next tokens
//   - Hero card with traffic progress bar (Upload/Download/Remaining/Total), expiry & remaining days, node count
//   - Universal link box with safe clipboard copy (navigator.clipboard + execCommand('copy') fallback) + QR modal
//   - 6 major client quick-import cards (App URL scheme + ?target= direct copy)
//   - Concrete node list (可用节点列表) with protocol/security/transport badges, host:port, per-node Copy URI & QR modal
//   - ZERO token rotation controls, ZERO panel origin callbacks, ZERO external CDN dependencies!
func RenderLandingHTML(d LandingPageData) string {
	nodeCount := d.NodeCount
	if nodeCount == 0 && len(d.Nodes) > 0 {
		nodeCount = len(d.Nodes)
	}

	used := d.UsedBytes
	if used == 0 && (d.UploadBytes > 0 || d.DownloadBytes > 0) {
		used = d.UploadBytes + d.DownloadBytes
	}
	upload := d.UploadBytes
	download := d.DownloadBytes
	if upload == 0 && download == 0 && used > 0 {
		download = used
	}

	pct := 0.0
	remainingText := "不限"
	barTone := "normal"
	if d.QuotaBytes > 0 {
		pct = float64(used) * 100.0 / float64(d.QuotaBytes)
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
		rem := d.QuotaBytes - used
		if rem < 0 {
			rem = 0
		}
		remainingText = formatBytes(rem)
		if pct >= 95 {
			barTone = "danger"
		} else if pct >= 80 {
			barTone = "warn"
		}
	}

	expText := strings.TrimSpace(d.ExpiresAtText)
	daysBadge := `<span class="chip chip-success">长期有效</span>`
	if d.ExpiresAt != nil {
		if expText == "" {
			expText = d.ExpiresAt.UTC().Format("2006-01-02")
		}
		hoursLeft := time.Until(d.ExpiresAt.UTC()).Hours()
		daysLeft := int(math.Ceil(hoursLeft / 24.0))
		if daysLeft <= 0 {
			daysBadge = `<span class="chip chip-danger">已到期</span>`
		} else if daysLeft <= 7 {
			daysBadge = fmt.Sprintf(`<span class="chip chip-warn">剩余 %d 天</span>`, daysLeft)
		} else {
			daysBadge = fmt.Sprintf(`<span class="chip chip-primary">剩余 %d 天</span>`, daysLeft)
		}
	} else if expText == "" {
		expText = "永久有效"
	} else {
		if t, err := time.Parse("2006-01-02", expText); err == nil {
			daysLeft := int(math.Ceil(time.Until(t.Add(24*time.Hour)).Hours() / 24.0))
			if daysLeft <= 0 {
				daysBadge = `<span class="chip chip-danger">已到期</span>`
			} else if daysLeft <= 7 {
				daysBadge = fmt.Sprintf(`<span class="chip chip-warn">剩余 %d 天</span>`, daysLeft)
			} else {
				daysBadge = fmt.Sprintf(`<span class="chip chip-primary">剩余 %d 天</span>`, daysLeft)
			}
		} else {
			daysBadge = `<span class="chip chip-primary">有效期内</span>`
		}
	}

	statusLabel := "正常启用"
	statusClass := "status-ok"
	switch strings.ToLower(strings.TrimSpace(d.Status)) {
	case "", "active":
		statusLabel = "正常启用"
		statusClass = "status-ok"
	case "disabled":
		statusLabel = "已停用"
		statusClass = "status-danger"
	case "expired":
		statusLabel = "已过期"
		statusClass = "status-warn"
	default:
		statusLabel = d.Status
		statusClass = "status-ok"
	}

	userEsc := html.EscapeString(defaultStr(d.Username, "Subscriber"))
	uEsc := html.EscapeString(d.UniversalURL)

	// Compute per-client supported node counts using exact backend compatibility targets.
	nodeTargets := make([][]string, len(d.Nodes))
	targetCounts := make(map[string]int, len(landingClients))
	for i, n := range d.Nodes {
		ts := n.Targets
		if len(ts) == 0 {
			ts = SupportedLandingTargetsForNode(SubNode{
				Protocol:  n.Protocol,
				Security:  n.Security,
				Transport: n.Transport,
			})
		}
		nodeTargets[i] = ts
		for _, t := range ts {
			targetCounts[t]++
		}
	}

	var clientCards strings.Builder
	for _, c := range landingClients {
		cnt := len(d.Nodes)
		isAll := c.Target == ""
		if !isAll {
			cnt = targetCounts[c.Target]
		}
		activeCls := ""
		ariaPressed := "false"
		if isAll {
			activeCls = " active"
			ariaPressed = "true"
		}
		zeroCls := ""
		if !isAll && cnt == 0 {
			zeroCls = " is-zero"
		}
		clientCards.WriteString(fmt.Sprintf(`
      <button type="button" class="client-card%s%s" data-client-filter="%s" data-client-label="%s" aria-pressed="%s">
        <div class="client-head">
          <div class="client-name"><span class="client-dot" style="background:%s"></span><span>%s</span></div>
          <span class="mono-pill">支持 %d 节点</span>
        </div>
        <p class="client-desc">%s</p>
      </button>`,
			activeCls,
			zeroCls,
			html.EscapeString(c.Target),
			html.EscapeString(c.Label),
			ariaPressed,
			html.EscapeString(c.Accent),
			html.EscapeString(c.Label),
			cnt,
			html.EscapeString(c.Desc),
		))
	}

	var nodeRows strings.Builder
	if len(d.Nodes) == 0 {
		nodeRows.WriteString(`<div class="empty-nodes">当前账号暂无已授权的可用节点，请联系管理员分配节点权限。</div>`)
	} else {
		for idx, n := range d.Nodes {
			protoLabel, protoClass := formatProtocolBadge(n.Protocol)
			secBadge := formatSecurityBadge(n.Security)
			trBadge := formatTransportBadge(n.Transport)
			hostPort := formatHostPort(n.Address, n.Port)
			searchText := strings.ToLower(n.Name + " " + protoLabel + " " + n.Security + " " + n.Transport + " " + hostPort)
			targetsAttr := strings.Join(nodeTargets[idx], ",")

			var secHTML string
			if secBadge != "" {
				secHTML = fmt.Sprintf(`<span class="badge badge-sec">%s</span>`, html.EscapeString(secBadge))
			}
			var trHTML string
			if trBadge != "" {
				trHTML = fmt.Sprintf(`<span class="badge badge-tr">%s</span>`, html.EscapeString(trBadge))
			}

			var openTgBtn string
			copyLabel := "复制 URI"
			if strings.EqualFold(n.Protocol, "mtproto") && strings.HasPrefix(n.URI, "tg://") {
				openTgBtn = fmt.Sprintf(`<a class="btn btn-tg btn-sm" href="%s">打开 Telegram</a>`, html.EscapeString(n.URI))
				copyLabel = "复制链接"
			}

			nodeRows.WriteString(fmt.Sprintf(`
        <div class="node-row" data-search="%s" data-targets="%s">
          <div class="node-main">
            <div class="node-title-line">
              <span class="node-name">%s</span>
              <span class="badge %s">%s</span>%s%s
            </div>
            <div class="node-addr">%s</div>
          </div>
          <div class="node-actions">
            %s<button type="button" class="btn btn-outline btn-sm" data-copy="%s">%s</button>
            <button type="button" class="btn btn-ghost btn-sm" data-qr="%s" data-qr-title="%s">二维码</button>
          </div>
        </div>`,
				html.EscapeString(searchText),
				html.EscapeString(targetsAttr),
				html.EscapeString(n.Name),
				protoClass,
				html.EscapeString(protoLabel),
				secHTML,
				trHTML,
				html.EscapeString(hostPort),
				openTgBtn,
				html.EscapeString(n.URI),
				copyLabel,
				html.EscapeString(n.URI),
				html.EscapeString(n.Name),
			))
		}
		nodeRows.WriteString(`<div id="nodes-filter-empty" class="empty-nodes" style="display:none">当前筛选条件下暂无该客户端支持的节点（再次点击已选客户端卡片可查看全部）</div>`)
	}

	quotaLabel := formatQuotaBytesZH(d.QuotaBytes)
	pctLabel := fmt.Sprintf("%.1f%%", pct)
	if d.QuotaBytes <= 0 {
		pctLabel = "无配额限制"
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>%s · Lite-Plus Next 订阅中心</title>
<script>
(function(){try{var t=localStorage.getItem('lite_sub_theme');if(t==='dark'||(!t&&window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches)){document.documentElement.classList.add('dark');}}catch(e){}})();
</script>
<style>
:root{
  --background:#f6f7fb;--foreground:#0f172a;--card:#ffffff;--card-border:#e6e9f2;
  --content:#f8f9fc;--border:#dfe4f0;--muted-foreground:#64748b;--primary:#4f46e5;
  --primary-2:#6366f1;--primary-foreground:#ffffff;--primary-soft:rgba(79,70,229,0.10);
  --success:#059669;--success-soft:rgba(16,185,129,0.12);
  --warning:#d97706;--warning-soft:rgba(245,158,11,0.14);
  --error:#e11d48;--error-soft:rgba(225,29,72,0.12);
  --tg:#0284c7;--tg-soft:rgba(14,165,233,0.13);
  --code-foreground:#1e293b;--shadow:0 1px 2px rgba(15,23,42,.04),0 12px 30px -10px rgba(15,23,42,.07);
}
.dark{
  --background:#090d16;--foreground:#f1f5f9;--card:#111827;--card-border:#1e293d;
  --content:#0d1422;--border:#25334a;--muted-foreground:#94a3b8;--primary:#818cf8;
  --primary-2:#6366f1;--primary-foreground:#ffffff;--primary-soft:rgba(129,140,248,0.15);
  --success:#34d399;--success-soft:rgba(52,211,153,0.14);
  --warning:#fbbf24;--warning-soft:rgba(251,191,36,0.15);
  --error:#fb7185;--error-soft:rgba(251,113,133,0.15);
  --tg:#38bdf8;--tg-soft:rgba(56,189,248,0.16);
  --code-foreground:#e2e8f0;--shadow:0 1px 0 rgba(255,255,255,.04) inset,0 14px 36px -12px rgba(0,0,0,.52);
}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--background);background-image:radial-gradient(ellipse 85%% 42%% at 50%% -12%%,rgba(79,70,229,0.10),transparent 70%%),radial-gradient(ellipse 50%% 30%% at 92%% 4%%,rgba(14,165,233,0.07),transparent 65%%);color:var(--foreground);font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;line-height:1.5;-webkit-font-smoothing:antialiased}
.dark body{background-image:radial-gradient(ellipse 85%% 42%% at 50%% -12%%,rgba(99,102,241,0.18),transparent 70%%),radial-gradient(ellipse 50%% 30%% at 92%% 4%%,rgba(56,189,248,0.10),transparent 65%%)}
.wrap{max-width:980px;margin:0 auto;padding:24px 16px 52px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:11px}
.brand-mark{width:38px;height:38px;border-radius:12px;background:linear-gradient(135deg,#4f46e5,#0ea5e9);color:#ffffff;display:flex;align-items:center;justify-content:center;box-shadow:0 6px 18px -4px rgba(79,70,229,.42);flex-shrink:0}
.brand-title{font-size:16.5px;font-weight:750;letter-spacing:-.02em}
.brand-sub{font-size:12px;color:var(--muted-foreground)}
.top-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.user-pill{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:999px;background:var(--card);border:1px solid var(--card-border);font-size:12.5px;font-weight:600;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.status-pill{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;font-size:12px;font-weight:600}
.status-dot{width:7px;height:7px;border-radius:999px;background:currentColor;box-shadow:0 0 0 3px currentColor;opacity:.85}
.status-ok{background:var(--success-soft);color:var(--success)}
.status-warn{background:var(--warning-soft);color:var(--warning)}
.status-danger{background:var(--error-soft);color:var(--error)}
.theme-btn{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:999px;border:1px solid var(--border);background:var(--card);color:var(--foreground);font-size:12px;font-weight:500;cursor:pointer;transition:border-color .15s,color .15s,background .15s}
.theme-btn:hover{border-color:var(--primary);color:var(--primary)}
.card{background:var(--card);border:1px solid var(--card-border);border-radius:18px;padding:20px 22px;box-shadow:var(--shadow);margin-bottom:16px}
.section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.section-title{margin:0;font-size:15px;font-weight:700;letter-spacing:-.01em;display:flex;align-items:center;gap:8px}
.section-hint{font-size:12px;color:var(--muted-foreground)}
.stats-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.stat-box{background:var(--content);border:1px solid var(--card-border);border-radius:14px;padding:14px 16px}
.stat-label{font-size:12px;color:var(--muted-foreground);display:flex;align-items:center;justify-content:space-between;gap:6px}
.stat-value{font-size:21px;font-weight:750;margin-top:6px;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.stat-sub{font-size:12px;color:var(--muted-foreground);margin-top:4px;font-variant-numeric:tabular-nums}
.progress-wrap{margin-top:14px;padding:14px 16px;border-radius:14px;background:var(--content);border:1px solid var(--card-border)}
.progress-meta{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;font-size:12px;color:var(--muted-foreground);margin-bottom:8px;font-variant-numeric:tabular-nums}
.progress-meta strong{color:var(--foreground)}
.bar-track{height:8px;border-radius:999px;background:var(--border);overflow:hidden}
.bar-fill{height:100%%;border-radius:999px;background:linear-gradient(90deg,#4f46e5,#0ea5e9);transition:width .25s ease}
.bar-fill.warn{background:linear-gradient(90deg,#f59e0b,#f97316)}
.bar-fill.danger{background:linear-gradient(90deg,#f43f5e,#e11d48)}
.chip{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:600}
.chip-primary{background:var(--primary-soft);color:var(--primary)}
.chip-success{background:var(--success-soft);color:var(--success)}
.chip-warn{background:var(--warning-soft);color:var(--warning)}
.chip-danger{background:var(--error-soft);color:var(--error)}
.universal-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
.url-input{flex:1;min-width:220px;padding:10px 13px;border-radius:11px;border:1px solid var(--border);background:var(--content);color:var(--code-foreground);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;outline:none;transition:border-color .15s,box-shadow .15s}
.url-input:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-soft)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:5px;padding:9px 15px;border-radius:11px;border:1px solid transparent;font-size:13px;font-weight:600;text-decoration:none;cursor:pointer;white-space:nowrap;transition:transform .12s,background .15s,border-color .15s,color .15s,filter .15s}
.btn:active{transform:scale(.98)}
.btn-primary{background:linear-gradient(135deg,#4f46e5,#6366f1);color:#ffffff;box-shadow:0 4px 12px -3px rgba(79,70,229,.42)}
.btn-primary:hover{filter:brightness(1.07)}
.btn-tg{background:linear-gradient(135deg,#0284c7,#0ea5e9);color:#ffffff;box-shadow:0 4px 12px -4px rgba(14,165,233,.45)}
.btn-tg:hover{filter:brightness(1.06)}
.btn-outline{background:var(--card);border-color:var(--border);color:var(--foreground)}
.btn-outline:hover{border-color:var(--primary);color:var(--primary);background:var(--primary-soft)}
.btn-ghost{background:var(--content);border-color:var(--card-border);color:var(--foreground)}
.btn-ghost:hover{border-color:var(--primary);color:var(--primary)}
.btn-sm{padding:6px 11px;font-size:12px;border-radius:9px}
.btn-copied{background:var(--success-soft)!important;border-color:var(--success)!important;color:var(--success)!important;box-shadow:none!important}
.clients-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.client-card{appearance:none;width:100%%;text-align:left;font-family:inherit;color:inherit;border:1px solid var(--card-border);border-radius:13px;padding:12px 13px;background:var(--content);display:flex;flex-direction:column;justify-content:space-between;gap:6px;cursor:pointer;transition:border-color .15s,background .15s,box-shadow .15s,transform .12s}
.client-card:hover{border-color:var(--primary);background:var(--card);transform:translateY(-1px)}
.client-card.is-zero{opacity:.68}
.client-card.is-zero:hover{opacity:1}
.client-card.active{opacity:1;border-color:var(--primary);background:var(--primary-soft);box-shadow:0 0 0 2px var(--primary-soft)}
.client-card.active .mono-pill{border-color:var(--primary);color:var(--primary);background:var(--card);font-weight:700}
.client-head{display:flex;align-items:center;justify-content:space-between;gap:6px;width:100%%}
.client-name{display:inline-flex;align-items:center;gap:7px;font-size:13px;font-weight:700;min-width:0}
.client-name span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.client-dot{width:8px;height:8px;border-radius:999px;flex-shrink:0}
.mono-pill{font-size:10.5px;padding:2px 7px;border-radius:999px;border:1px solid var(--border);background:var(--card);color:var(--muted-foreground);font-family:ui-monospace,monospace;white-space:nowrap;flex-shrink:0}
.client-desc{margin:0;font-size:11.5px;color:var(--muted-foreground);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.filter-reset-btn{display:none;align-items:center;gap:4px;padding:3px 10px;border-radius:999px;border:1px solid var(--primary);background:var(--primary-soft);color:var(--primary);font-size:11.5px;font-weight:600;cursor:pointer}
.filter-reset-btn.show{display:inline-flex}
.search-input{padding:7px 12px;border-radius:10px;border:1px solid var(--border);background:var(--content);color:var(--foreground);font-size:12.5px;min-width:210px;outline:none;transition:border-color .15s,box-shadow .15s}
.search-input:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-soft)}
.nodes-list{display:flex;flex-direction:column;gap:9px}
.node-row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:13px 15px;border-radius:13px;border:1px solid var(--card-border);background:var(--content);transition:border-color .15s,background .15s}
.node-row:hover{border-color:var(--primary);background:var(--card)}
.node-main{min-width:0;flex:1}
.node-title-line{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.node-name{font-size:14px;font-weight:650;word-break:break-word}
.node-addr{margin-top:4px;font-size:12px;color:var(--muted-foreground);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.node-actions{display:flex;align-items:center;gap:6px;flex-shrink:0}
.badge{display:inline-flex;align-items:center;padding:2px 7.5px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.02em;font-family:ui-monospace,monospace}
.proto-vless{background:rgba(79,70,229,0.13);color:#4f46e5}
.dark .proto-vless{color:#a5b4fc}
.proto-anytls{background:rgba(139,92,246,0.14);color:#7c3aed}
.dark .proto-anytls{color:#c4b5fd}
.proto-hy2{background:rgba(16,185,129,0.14);color:#059669}
.dark .proto-hy2{color:#34d399}
.proto-trojan{background:rgba(245,158,11,0.15);color:#d97706}
.dark .proto-trojan{color:#fbbf24}
.proto-ss{background:rgba(6,182,212,0.14);color:#0891b2}
.dark .proto-ss{color:#22d3ee}
.proto-tg{background:var(--tg-soft);color:var(--tg)}
.proto-other{background:var(--primary-soft);color:var(--primary)}
.badge-sec{background:var(--success-soft);color:var(--success)}
.badge-tr{background:var(--card);border:1px solid var(--border);color:var(--muted-foreground);font-weight:600}
.empty-nodes{padding:28px 16px;text-align:center;color:var(--muted-foreground);font-size:13px;border:1px dashed var(--border);border-radius:13px}
.foot{text-align:center;font-size:12px;color:var(--muted-foreground);margin-top:22px}
.modal-mask{position:fixed;inset:0;background:rgba(9,13,22,.64);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;padding:16px;z-index:50}
.modal-mask.open{display:flex}
.modal-box{background:var(--card);border:1px solid var(--card-border);border-radius:18px;padding:20px;max-width:380px;width:100%%;box-shadow:0 24px 60px rgba(0,0,0,.4)}
.modal-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:14px}
.modal-title{margin:0;font-size:15px;font-weight:700;word-break:break-word}
.qr-stage{background:#ffffff;border-radius:14px;padding:14px;display:flex;align-items:center;justify-content:center;border:1px solid #e6e9f2;margin-bottom:12px;min-height:240px}
.qr-stage svg{width:224px;height:224px;display:block}
.qr-uri{width:100%%;padding:8px 10px;border-radius:9px;border:1px solid var(--border);background:var(--content);color:var(--code-foreground);font-family:ui-monospace,monospace;font-size:11.5px;margin-bottom:12px}
.modal-actions{display:flex;gap:8px;justify-content:flex-end}
.toast{position:fixed;bottom:22px;left:50%%;transform:translateX(-50%%);background:var(--foreground);color:var(--background);padding:8px 16px;border-radius:999px;font-size:12.5px;font-weight:600;opacity:0;pointer-events:none;transition:opacity .18s;z-index:60}
.toast.show{opacity:1}
@media (max-width:760px){
  .stats-grid{grid-template-columns:1fr}
  .clients-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media (max-width:600px){
  .wrap{padding:14px 12px 36px}
  .card{padding:16px}
  .node-actions{width:100%%}
  .node-actions .btn{flex:1}
}
</style>
</head>
<body>
<main class="wrap">
  <header class="topbar">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M9.5 12.5L11.2 14.2 15 10.4"/></svg>
      </div>
      <div>
        <div class="brand-title">Lite-Plus Next</div>
        <div class="brand-sub">个人只读订阅中心 · 自动识别客户端</div>
      </div>
    </div>
    <div class="top-right">
      <span class="user-pill">%s</span>
      <span class="status-pill %s"><span class="status-dot"></span>%s</span>
      <button type="button" id="theme-toggle" class="theme-btn" aria-label="切换浅色或深色主题">切换主题</button>
    </div>
  </header>

  <section class="card">
    <div class="section-head">
      <h1 class="section-title">订阅状态与流量概览</h1>
      <span class="section-hint">每 24 小时自动更新配置</span>
    </div>
    <div class="stats-grid">
      <div class="stat-box">
        <div class="stat-label"><span>剩余可用流量</span><span class="chip chip-primary">%s</span></div>
        <div class="stat-value">%s</div>
        <div class="stat-sub">总配额 %s · 已用 %s</div>
      </div>
      <div class="stat-box">
        <div class="stat-label"><span>到期时间</span>%s</div>
        <div class="stat-value">%s</div>
        <div class="stat-sub">UTC 计费周期</div>
      </div>
      <div class="stat-box">
        <div class="stat-label"><span>可用节点数</span><span class="chip chip-success">实时生效</span></div>
        <div class="stat-value">%d</div>
        <div class="stat-sub">包含物理入站与虚拟入站</div>
      </div>
    </div>
    <div class="progress-wrap">
      <div class="progress-meta">
        <span>已用 <strong>%s</strong> / 总配额 <strong>%s</strong></span>
        <span>↑ 上传 <strong>%s</strong> · ↓ 下载 <strong>%s</strong></span>
      </div>
      <div class="bar-track"><div class="bar-fill %s" style="width:%.1f%%"></div></div>
    </div>
  </section>

  <section class="card">
    <div class="section-head">
      <h2 class="section-title">通用订阅链接</h2>
      <span class="section-hint">客户端自动识别 UA，无需手动选择格式</span>
    </div>
    <div class="universal-row">
      <input id="universal-url" class="url-input" type="text" readonly value="%s" aria-label="通用订阅链接">
      <button type="button" id="btn-copy-universal" class="btn btn-primary" data-copy="%s">一键复制</button>
      <button type="button" id="btn-qr-universal" class="btn btn-outline" data-qr="%s" data-qr-title="通用订阅链接">二维码</button>
    </div>
  </section>

  <section class="card">
    <div class="section-head">
      <h2 class="section-title">客户端支持筛选</h2>
      <span class="section-hint">点击客户端查看其实际支持的节点，再次点击恢复展示全部</span>
    </div>
    <div class="clients-grid">%s
    </div>
  </section>

  <section class="card">
    <div class="section-head">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <h2 class="section-title">可用节点列表 <span id="node-count-chip" class="chip chip-primary">%d</span></h2>
        <button type="button" id="client-filter-reset" class="filter-reset-btn" aria-label="清除客户端筛选"></button>
      </div>
      <input id="node-filter" class="search-input" type="search" placeholder="筛选节点名称 / 协议 / 地址..." aria-label="筛选节点">
    </div>
    <div id="nodes-list" class="nodes-list">%s
    </div>
  </section>

  <p class="foot">Lite-Plus Next 只读订阅分发页 · 如需变更账号权限或订阅凭证请联系管理员</p>
</main>

<div id="qr-modal" class="modal-mask" role="dialog" aria-modal="true" aria-labelledby="qr-modal-title">
  <div class="modal-box">
    <div class="modal-head">
      <h3 id="qr-modal-title" class="modal-title">订阅二维码</h3>
      <button type="button" id="qr-close" class="btn btn-ghost btn-sm">关闭</button>
    </div>
    <div id="qr-stage" class="qr-stage"></div>
    <input id="qr-uri" class="qr-uri" type="text" readonly aria-label="二维码内容">
    <div class="modal-actions">
      <button type="button" id="qr-copy" class="btn btn-primary btn-sm">复制链接</button>
    </div>
  </div>
</div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
(function () {
  'use strict';

  var toastEl = document.getElementById('toast');
  var toastTimer = null;
  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.classList.remove('show'); }, 1800);
  }

  // Theme toggle persisted in localStorage
  var themeBtn = document.getElementById('theme-toggle');
  function syncThemeLabel() {
    if (!themeBtn) return;
    var isDark = document.documentElement.classList.contains('dark');
    themeBtn.textContent = isDark ? '☀ 浅色模式' : '☾ 深色模式';
  }
  syncThemeLabel();
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var isDark = document.documentElement.classList.toggle('dark');
      try { localStorage.setItem('lite_sub_theme', isDark ? 'dark' : 'light'); } catch (e) {}
      syncThemeLabel();
    });
  }

  // Hydrate relative universal URLs (e.g. /s/<token>) with window.location.origin
  var uniInput = document.getElementById('universal-url');
  if (uniInput && uniInput.value && uniInput.value.charAt(0) === '/' && window.location && window.location.origin) {
    var absBase = window.location.origin + uniInput.value;
    uniInput.value = absBase;
    var copyUni = document.getElementById('btn-copy-universal');
    var qrUni = document.getElementById('btn-qr-universal');
    if (copyUni) copyUni.setAttribute('data-copy', absBase);
    if (qrUni) qrUni.setAttribute('data-qr', absBase);
  }

  // Safe clipboard copy with automatic hidden <textarea> + document.execCommand('copy') fallback
  function fallbackExecCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try { ta.setSelectionRange(0, text.length); } catch (e) {}
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function copyText(text) {
    if (!text) return Promise.resolve(false);
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () {
        return fallbackExecCopy(text);
      });
    }
    return Promise.resolve(fallbackExecCopy(text));
  }

  function flashButton(btn, ok) {
    if (!btn) return;
    if (!ok) { showToast('复制失败，请手动长按选择复制'); return; }
    var prev = btn.getAttribute('data-orig-label') || btn.textContent;
    btn.setAttribute('data-orig-label', prev);
    btn.textContent = '已复制 ✓';
    btn.classList.add('btn-copied');
    showToast('已复制到剪贴板 ✓');
    if (btn._copyTimer) clearTimeout(btn._copyTimer);
    btn._copyTimer = setTimeout(function () {
      btn.textContent = prev;
      btn.classList.remove('btn-copied');
    }, 1800);
  }

  document.addEventListener('click', function (ev) {
    var copyBtn = ev.target.closest ? ev.target.closest('[data-copy]') : null;
    if (copyBtn) {
      var val = copyBtn.getAttribute('data-copy') || '';
      copyText(val).then(function (ok) { flashButton(copyBtn, ok); });
      return;
    }
    var qrBtn = ev.target.closest ? ev.target.closest('[data-qr]') : null;
    if (qrBtn) {
      openQRModal(qrBtn.getAttribute('data-qr-title') || '二维码', qrBtn.getAttribute('data-qr') || '');
    }
  });

  // Interactive client compatibility filter + search box filter
  var filterInput = document.getElementById('node-filter');
  var countChip = document.getElementById('node-count-chip');
  var resetBtn = document.getElementById('client-filter-reset');
  var emptyHint = document.getElementById('nodes-filter-empty');
  var activeClient = '';
  var activeClientLabel = '';

  function applyNodeFilters() {
    var q = filterInput ? (filterInput.value || '').trim().toLowerCase() : '';
    var rows = document.querySelectorAll('#nodes-list .node-row');
    var visible = 0;
    rows.forEach(function (row) {
      var hay = row.getAttribute('data-search') || '';
      var targets = (row.getAttribute('data-targets') || '').split(',');
      var matchSearch = !q || hay.indexOf(q) !== -1;
      var matchClient = !activeClient || targets.indexOf(activeClient) !== -1;
      var show = matchSearch && matchClient;
      row.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    if (countChip) {
      countChip.textContent = (activeClient || q) ? (visible + ' / ' + rows.length) : String(rows.length);
    }
    if (resetBtn) {
      if (activeClient) {
        resetBtn.textContent = activeClientLabel + ' · 点击显示全部 ×';
        resetBtn.classList.add('show');
      } else {
        resetBtn.classList.remove('show');
      }
    }
    if (emptyHint) {
      emptyHint.style.display = (rows.length > 0 && visible === 0) ? '' : 'none';
    }
    document.querySelectorAll('[data-client-filter]').forEach(function (card) {
      var target = card.getAttribute('data-client-filter') || '';
      var isOn = activeClient ? target === activeClient : target === '';
      card.classList.toggle('active', !!isOn);
      card.setAttribute('aria-pressed', isOn ? 'true' : 'false');
    });
  }

  document.querySelectorAll('[data-client-filter]').forEach(function (card) {
    card.addEventListener('click', function () {
      var target = card.getAttribute('data-client-filter') || '';
      if (!target || activeClient === target) {
        activeClient = '';
        activeClientLabel = '';
      } else {
        activeClient = target;
        activeClientLabel = card.getAttribute('data-client-label') || target;
      }
      applyNodeFilters();
    });
  });
  if (resetBtn) {
    resetBtn.addEventListener('click', function () {
      activeClient = '';
      activeClientLabel = '';
      applyNodeFilters();
    });
  }
  if (filterInput) {
    filterInput.addEventListener('input', applyNodeFilters);
  }

  // Self-contained ISO/IEC 18004 QR Code Generator (Byte mode, ECC Level L, Versions 1..15, up to 520 bytes)
  var QR_SPECS = [
    [1,26,7,[[1,19]],[]],
    [2,44,10,[[1,34]],[6,18]],
    [3,70,15,[[1,55]],[6,22]],
    [4,100,20,[[1,80]],[6,26]],
    [5,134,26,[[1,108]],[6,30]],
    [6,172,18,[[2,68]],[6,34]],
    [7,196,20,[[2,78]],[6,22,38]],
    [8,242,24,[[2,97]],[6,24,42]],
    [9,292,30,[[2,116]],[6,26,46]],
    [10,346,18,[[2,68],[2,69]],[6,28,50]],
    [11,404,20,[[4,81]],[6,30,54]],
    [12,466,24,[[2,92],[2,93]],[6,32,58]],
    [13,532,26,[[4,107]],[6,34,62]],
    [14,581,30,[[3,115],[1,116]],[6,26,46,66]],
    [15,655,22,[[5,87],[1,88]],[6,26,48,70]]
  ];
  var GF_EXP = new Uint8Array(512), GF_LOG = new Uint8Array(256);
  (function () {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      GF_EXP[i] = x; GF_LOG[x] = i;
      x <<= 1; if (x & 0x100) x ^= 0x11d;
    }
    for (var j = 255; j < 512; j++) GF_EXP[j] = GF_EXP[j - 255];
  })();
  function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]; }
  function rsRem(data, ecLen) {
    var gen = [1];
    for (var i = 0; i < ecLen; i++) {
      var nxt = new Array(gen.length + 1).fill(0);
      for (var j = 0; j < gen.length; j++) {
        nxt[j] ^= gen[j];
        nxt[j + 1] ^= gfMul(gen[j], GF_EXP[i]);
      }
      gen = nxt;
    }
    var rem = new Uint8Array(ecLen);
    for (var k = 0; k < data.length; k++) {
      var f = data[k] ^ rem[0];
      for (var m = 0; m < ecLen - 1; m++) rem[m] = rem[m + 1];
      rem[ecLen - 1] = 0;
      if (f !== 0) { for (var n = 0; n < ecLen; n++) rem[n] ^= gfMul(gen[n + 1], f); }
    }
    return rem;
  }
  function utf8Bytes(str) {
    if (window.TextEncoder) return new TextEncoder().encode(str);
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 128) out.push(c);
      else if (c < 2048) out.push(192 | (c >> 6), 128 | (c & 63));
      else out.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63));
    }
    return new Uint8Array(out);
  }
  function buildQRMatrix(text) {
    var bytes = utf8Bytes(text);
    var spec = null, dataCap = 0;
    for (var si = 0; si < QR_SPECS.length; si++) {
      var sp = QR_SPECS[si], cap = 0;
      for (var bi = 0; bi < sp[3].length; bi++) cap += sp[3][bi][0] * sp[3][bi][1];
      var cBits = sp[0] <= 9 ? 8 : 16;
      if (Math.ceil((4 + cBits + bytes.length * 8) / 8) <= cap) { spec = sp; dataCap = cap; break; }
    }
    if (!spec) return null;
    var ver = spec[0], totalCW = spec[1], ecLen = spec[2], blocks = spec[3], align = spec[4];
    var bits = [];
    function pushBits(v, len) { for (var i = len - 1; i >= 0; i--) bits.push((v >>> i) & 1); }
    pushBits(4, 4);
    pushBits(bytes.length, ver <= 9 ? 8 : 16);
    for (var i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
    var term = Math.min(4, dataCap * 8 - bits.length);
    pushBits(0, term);
    while (bits.length %% 8 !== 0) bits.push(0);
    var data = new Uint8Array(dataCap), di = 0;
    for (var b = 0; b < bits.length; b += 8) {
      var v = 0; for (var k = 0; k < 8; k++) v = (v << 1) | bits[b + k];
      data[di++] = v;
    }
    var pad = [0xec, 0x11], pi = 0;
    while (di < dataCap) { data[di++] = pad[pi %% 2]; pi++; }
    var dBlks = [], eBlks = [], off = 0, maxD = 0;
    for (var g = 0; g < blocks.length; g++) {
      for (var c = 0; c < blocks[g][0]; c++) {
        var sl = data.slice(off, off + blocks[g][1]);
        off += blocks[g][1];
        dBlks.push(sl); eBlks.push(rsRem(sl, ecLen));
        if (sl.length > maxD) maxD = sl.length;
      }
    }
    var cw = new Uint8Array(totalCW), oi = 0;
    for (var i2 = 0; i2 < maxD; i2++) for (var j2 = 0; j2 < dBlks.length; j2++) if (i2 < dBlks[j2].length) cw[oi++] = dBlks[j2][i2];
    for (var i3 = 0; i3 < ecLen; i3++) for (var j3 = 0; j3 < eBlks.length; j3++) cw[oi++] = eBlks[j3][i3];
    var size = ver * 4 + 17;
    var mod = [], fn = [];
    for (var r = 0; r < size; r++) { mod.push(new Uint8Array(size)); fn.push(new Uint8Array(size)); }
    function setFn(r, c, d) { if (r >= 0 && r < size && c >= 0 && c < size) { mod[r][c] = d ? 1 : 0; fn[r][c] = 1; } }
    function finder(t, l) {
      for (var dr = -1; dr <= 7; dr++) for (var dc = -1; dc <= 7; dc++) {
        var inO = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        var bdr = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        var ctr = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFn(t + dr, l + dc, inO && (bdr || ctr));
      }
    }
    finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
    for (var a1 = 0; a1 < align.length; a1++) for (var a2 = 0; a2 < align.length; a2++) {
      var rc = align[a1], cc = align[a2];
      if (fn[rc][cc]) continue;
      for (var dr = -2; dr <= 2; dr++) for (var dc = -2; dc <= 2; dc++) setFn(rc + dr, cc + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    }
    for (var ti = 8; ti < size - 8; ti++) { if (!fn[6][ti]) setFn(6, ti, ti %% 2 === 0); if (!fn[ti][6]) setFn(ti, 6, ti %% 2 === 0); }
    for (var fi = 0; fi <= 8; fi++) { if (!fn[8][fi]) setFn(8, fi, 0); if (!fn[fi][8]) setFn(fi, 8, 0); }
    for (var fi2 = size - 8; fi2 < size; fi2++) { if (!fn[8][fi2]) setFn(8, fi2, 0); if (!fn[fi2][8]) setFn(fi2, 8, 0); }
    setFn(size - 8, 8, 1);
    if (ver >= 7) {
      var vr = ver << 12;
      for (var vi = 17; vi >= 12; vi--) if ((vr >>> vi) & 1) vr ^= 0x1f25 << (vi - 12);
      var vb = (ver << 12) | vr;
      for (var vk = 0; vk < 18; vk++) {
        var vd = (vb >>> vk) & 1, va = Math.floor(vk / 3), vc = size - 11 + (vk %% 3);
        setFn(va, vc, vd); setFn(vc, va, vd);
      }
    }
    var bi2 = 0, totB = cw.length * 8;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      var up = ((right + 1) & 2) === 0;
      for (var vert = 0; vert < size; vert++) {
        var rr = up ? size - 1 - vert : vert;
        for (var jj = 0; jj < 2; jj++) {
          var cc2 = right - jj;
          if (!fn[rr][cc2]) {
            var dk = 0;
            if (bi2 < totB) { dk = (cw[bi2 >>> 3] >>> (7 - (bi2 & 7))) & 1; bi2++; }
            mod[rr][cc2] = dk;
          }
        }
      }
    }
    function maskFn(m, r, c) {
      if (m === 0) return (r + c) %% 2 === 0;
      if (m === 1) return r %% 2 === 0;
      if (m === 2) return c %% 3 === 0;
      if (m === 3) return (r + c) %% 3 === 0;
      if (m === 4) return (Math.floor(r / 2) + Math.floor(c / 3)) %% 2 === 0;
      if (m === 5) return ((r * c) %% 2) + ((r * c) %% 3) === 0;
      if (m === 6) return (((r * c) %% 2) + ((r * c) %% 3)) %% 2 === 0;
      return (((r + c) %% 2) + ((r * c) %% 3)) %% 2 === 0;
    }
    function fmtBits(m) {
      var d = (1 << 3) | (m & 7), rm = d << 10;
      for (var i = 14; i >= 10; i--) if ((rm >>> i) & 1) rm ^= 0x537 << (i - 10);
      return ((d << 10) | rm) ^ 0x5412;
    }
    var bestM = null, bestP = 1e9;
    for (var mk = 0; mk < 8; mk++) {
      var cand = [];
      for (var r2 = 0; r2 < size; r2++) {
        var row = new Uint8Array(size);
        for (var c2 = 0; c2 < size; c2++) row[c2] = fn[r2][c2] ? mod[r2][c2] : (mod[r2][c2] ^ (maskFn(mk, r2, c2) ? 1 : 0));
        cand.push(row);
      }
      var fb = fmtBits(mk);
      for (var i4 = 0; i4 <= 5; i4++) {
        cand[8][i4] = (fb >>> (14 - i4)) & 1;
        cand[5 - i4][8] = (fb >>> (5 - i4)) & 1;
      }
      cand[8][7] = (fb >>> 8) & 1; cand[8][8] = (fb >>> 7) & 1; cand[7][8] = (fb >>> 6) & 1;
      for (var i5 = 0; i5 < 7; i5++) cand[size - 1 - i5][8] = (fb >>> (14 - i5)) & 1;
      for (var i6 = 0; i6 < 8; i6++) cand[8][size - 8 + i6] = (fb >>> (7 - i6)) & 1;
      var pen = 0, dark = 0;
      for (var r3 = 0; r3 < size; r3++) {
        var run = 1;
        for (var c3 = 0; c3 < size; c3++) {
          if (cand[r3][c3]) dark++;
          if (c3 > 0) { if (cand[r3][c3] === cand[r3][c3 - 1]) run++; else { if (run >= 5) pen += 3 + (run - 5); run = 1; } }
        }
        if (run >= 5) pen += 3 + (run - 5);
      }
      for (var c4 = 0; c4 < size; c4++) {
        var run2 = 1;
        for (var r4 = 1; r4 < size; r4++) {
          if (cand[r4][c4] === cand[r4 - 1][c4]) run2++; else { if (run2 >= 5) pen += 3 + (run2 - 5); run2 = 1; }
        }
        if (run2 >= 5) pen += 3 + (run2 - 5);
      }
      pen += Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5) * 10;
      if (pen < bestP) { bestP = pen; bestM = cand; }
    }
    return bestM;
  }

  function renderQRSVG(text) {
    var mat = buildQRMatrix(text);
    if (!mat) return '<div style="font-size:12px;color:#64748b;text-align:center;padding:12px">链接过长，请直接点击下方按钮复制</div>';
    var n = mat.length, q = 4, total = n + q * 2;
    var path = '';
    for (var r = 0; r < n; r++) {
      for (var c = 0; c < n; c++) {
        if (mat[r][c]) path += 'M' + (c + q) + ',' + (r + q) + 'h1v1h-1z';
      }
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + total + ' ' + total + '" shape-rendering="crispEdges"><rect width="' + total + '" height="' + total + '" fill="#fff"/><path d="' + path + '" fill="#0f172a"/></svg>';
  }

  var modal = document.getElementById('qr-modal');
  var modalTitle = document.getElementById('qr-modal-title');
  var qrStage = document.getElementById('qr-stage');
  var qrUriInput = document.getElementById('qr-uri');
  var qrCopyBtn = document.getElementById('qr-copy');
  var qrCloseBtn = document.getElementById('qr-close');

  function openQRModal(title, uri) {
    if (!modal) return;
    modalTitle.textContent = title;
    qrUriInput.value = uri;
    qrStage.innerHTML = renderQRSVG(uri);
    modal.classList.add('open');
  }
  function closeQRModal() {
    if (modal) modal.classList.remove('open');
  }
  if (qrCloseBtn) qrCloseBtn.addEventListener('click', closeQRModal);
  if (modal) modal.addEventListener('click', function (ev) { if (ev.target === modal) closeQRModal(); });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') closeQRModal(); });
  if (qrCopyBtn) {
    qrCopyBtn.addEventListener('click', function () {
      copyText(qrUriInput.value || '').then(function (ok) { flashButton(qrCopyBtn, ok); });
    });
  }
})();
</script>
</body>
</html>`,
		userEsc,
		userEsc, statusClass, html.EscapeString(statusLabel),
		html.EscapeString(pctLabel), html.EscapeString(remainingText), html.EscapeString(quotaLabel), html.EscapeString(formatBytes(used)),
		daysBadge, html.EscapeString(expText),
		nodeCount,
		html.EscapeString(formatBytes(used)), html.EscapeString(quotaLabel),
		html.EscapeString(formatBytes(upload)), html.EscapeString(formatBytes(download)),
		barTone, pct,
		uEsc, uEsc, uEsc,
		clientCards.String(),
		len(d.Nodes),
		nodeRows.String(),
	)
}

func formatProtocolBadge(proto string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless":
		return "VLESS", "proto-vless"
	case "anytls":
		return "AnyTLS", "proto-anytls"
	case "hysteria2", "hy2":
		return "Hysteria2", "proto-hy2"
	case "trojan":
		return "Trojan", "proto-trojan"
	case "shadowsocks", "ss":
		return "SS", "proto-ss"
	case "vmess":
		return "VMess", "proto-vless"
	case "tuic":
		return "TUIC", "proto-hy2"
	case "http":
		return "HTTP", "proto-other"
	case "socks", "socks5":
		return "SOCKS5", "proto-other"
	case "mtproto":
		return "MTProto", "proto-tg"
	default:
		if proto == "" {
			return "PROXY", "proto-other"
		}
		return strings.ToUpper(proto), "proto-other"
	}
}

func formatSecurityBadge(sec string) string {
	switch strings.ToLower(strings.TrimSpace(sec)) {
	case "reality":
		return "REALITY"
	case "tls":
		return "TLS"
	case "faketls":
		return "Fake-TLS"
	default:
		return ""
	}
}

func formatTransportBadge(tr string) string {
	switch strings.ToLower(strings.TrimSpace(tr)) {
	case "tcp":
		return "TCP"
	case "ws":
		return "WS"
	case "grpc":
		return "gRPC"
	case "quic":
		return "QUIC"
	case "httpupgrade":
		return "HTTPUpgrade"
	case "xhttp":
		return "XHTTP"
	case "":
		return ""
	default:
		return strings.ToUpper(tr)
	}
}

func formatBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatQuotaBytesZH(q int64) string {
	if q <= 0 {
		return "不限"
	}
	return formatBytes(q)
}
