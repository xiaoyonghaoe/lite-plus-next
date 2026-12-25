import {
  PUBLIC_KV_KEYS,
  type EdgeEnv,
  type SubNodePreview,
  type SubSnapshotKV,
  type SubscriptionTarget,
} from '../types';

export const ALLOWED_TARGETS: readonly SubscriptionTarget[] = [
  'mihomo',
  'clash',
  'stash',
  'loon',
  'surge',
  'surge-mac',
  'sing-box',
  'v2ray',
];

export function isAllowedTarget(raw: string | null): raw is SubscriptionTarget {
  if (!raw) {
    return false;
  }
  return (ALLOWED_TARGETS as readonly string[]).includes(raw);
}

/**
 * 8-level UA priority detection locked by Spec Section 2.8:
 * loon -> surge-mac -> surge -> stash -> sing-box -> v2ray -> mihomo -> clash
 */
export function detectTargetFromUA(userAgent: string): SubscriptionTarget | null {
  const ua = userAgent.toLowerCase();
  if (ua.includes('loon')) return 'loon';
  if (ua.includes('surge') && ua.includes('mac')) return 'surge-mac';
  if (ua.includes('surge')) return 'surge';
  if (ua.includes('stash')) return 'stash';
  if (
    ua.includes('sing-box') ||
    ua.includes('sfa') ||
    ua.includes('sfi') ||
    ua.includes('sfm') ||
    ua.includes('karing') ||
    ua.includes('hiddify') ||
    ua.includes('nekobox')
  ) {
    return 'sing-box';
  }
  if (
    ua.includes('shadowrocket') ||
    ua.includes('v2ray') ||
    ua.includes('happ') ||
    ua.includes('streisand') ||
    ua.includes('foxray') ||
    ua.includes('v2box')
  ) {
    return 'v2ray';
  }
  if (
    ua.includes('mihomo') ||
    ua.includes('clash.meta') ||
    ua.includes('clash-verge') ||
    ua.includes('flclash') ||
    ua.includes('clashmi') ||
    ua.includes('nyanpasu') ||
    ua.includes('sparkle')
  ) {
    return 'mihomo';
  }
  if (ua.includes('clash')) return 'clash';
  return null;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx] ?? 'B'}`;
}

function safeNonNegInt(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.floor(value);
}

function formatEndpoint(address: string, port: number): string {
  const cleanAddr = (address || '').trim();
  const safePort = safeNonNegInt(port);
  if (!cleanAddr) return `:${safePort}`;
  if (cleanAddr.includes(':') && !cleanAddr.startsWith('[')) {
    return `[${cleanAddr}]:${safePort}`;
  }
  return `${cleanAddr}:${safePort}`;
}

function formatExpiryInfo(expiresAt: string | null | undefined, nowMs: number): {
  dateText: string;
  countdownText: string;
  expired: boolean;
} {
  if (!expiresAt) {
    return { dateText: '永久有效', countdownText: '无到期限制', expired: false };
  }
  const ts = Date.parse(expiresAt);
  const dateText = expiresAt.slice(0, 10);
  if (Number.isNaN(ts)) {
    return { dateText, countdownText: '', expired: false };
  }
  const diffMs = ts - nowMs;
  if (diffMs <= 0) {
    return { dateText, countdownText: '已过期', expired: true };
  }
  const days = Math.ceil(diffMs / 86_400_000);
  return { dateText, countdownText: `剩余 ${days} 天`, expired: false };
}

export function buildUserinfoHeader(snapshot: SubSnapshotKV): string {
  if (typeof snapshot.userinfo === 'string' && snapshot.userinfo.trim().length > 0) {
    return snapshot.userinfo.trim();
  }
  const upload = safeNonNegInt(snapshot.upload_bytes);
  const used = safeNonNegInt(snapshot.used_bytes);
  const download =
    typeof snapshot.download_bytes === 'number' && Number.isFinite(snapshot.download_bytes)
      ? safeNonNegInt(snapshot.download_bytes)
      : Math.max(0, used - upload);
  const total = safeNonNegInt(snapshot.quota_bytes);
  let expire = 0;
  if (snapshot.expires_at) {
    const ts = Date.parse(snapshot.expires_at);
    if (!Number.isNaN(ts)) {
      expire = Math.floor(ts / 1000);
    }
  }
  return `upload=${upload}; download=${download}; total=${total}; expire=${expire}`;
}

interface ClientFilterDef {
  label: string;
  target: SubscriptionTarget | 'telegram' | '';
  desc: string;
  accent: string;
}

const LANDING_CLIENT_FILTERS: readonly ClientFilterDef[] = [
  {
    label: '全部节点',
    target: '',
    desc: '查看账号下全部已授权节点',
    accent: '#4f46e5',
  },
  {
    label: 'Mihomo / Clash',
    target: 'mihomo',
    desc: 'Clash Verge · FlClash · Party',
    accent: '#6366f1',
  },
  {
    label: 'sing-box',
    target: 'sing-box',
    desc: 'SFA · SFI · Karing · Hiddify',
    accent: '#10b981',
  },
  {
    label: 'Shadowrocket',
    target: 'v2ray',
    desc: '小火箭 · v2rayN · v2rayNG',
    accent: '#0ea5e9',
  },
  {
    label: 'Surge',
    target: 'surge',
    desc: 'Surge iOS · Surge macOS',
    accent: '#8b5cf6',
  },
  {
    label: 'Loon',
    target: 'loon',
    desc: 'Loon iOS · Loon tvOS',
    accent: '#ec4899',
  },
  {
    label: 'Stash',
    target: 'stash',
    desc: 'Stash iOS · Stash macOS',
    accent: '#f59e0b',
  },
  {
    label: 'Telegram',
    target: 'telegram',
    desc: 'MTProto 内置代理 · 一键直连',
    accent: '#0284c7',
  },
];

function inferNodeTargets(node: SubNodePreview): string[] {
  if (Array.isArray(node.targets) && node.targets.length > 0) {
    return node.targets;
  }
  const proto = (node.protocol || '').toLowerCase();
  const sec = (node.security || '').toLowerCase();
  const tr = (node.transport || '').toLowerCase();
  if (proto === 'mtproto') {
    return ['telegram'];
  }
  const out: string[] = [];
  if (tr !== 'xhttp') {
    out.push('mihomo', 'sing-box');
  }
  out.push('v2ray');
  if (
    proto !== 'vless' &&
    sec !== 'reality' &&
    tr !== 'xhttp' &&
    tr !== 'grpc'
  ) {
    out.push('surge');
  }
  if (!(proto === 'anytls' && sec === 'reality') && tr !== 'xhttp') {
    out.push('loon', 'stash');
  }
  return out;
}

function renderNodesPreviewSection(nodes: readonly SubNodePreview[]): string {
  if (nodes.length === 0) {
    return `<section class="card">
      <div class="sec-head">
        <h2 class="sec-title">可用节点列表</h2>
        <span id="node-count-chip" class="badge">0 个节点</span>
      </div>
      <p class="empty-tip">当前账号暂无已授权的可用节点，请联系管理员在后台分配入站权限。</p>
    </section>`;
  }

  const rowsHtml = nodes
    .map((node, idx) => {
      const safeName = escapeHtml(node.name || `节点 ${idx + 1}`);
      const rawProto = (node.protocol || 'proxy').toLowerCase();
      const protoLabel = rawProto === 'mtproto' ? 'MTProto' : rawProto.toUpperCase();
      const rawSec = (node.security || 'none').toLowerCase();
      const secLabel = rawSec === 'faketls' ? 'Fake-TLS' : rawSec.toUpperCase();
      const safeProto = escapeHtml(protoLabel);
      const safeSec = escapeHtml(secLabel);
      const safeTrans = escapeHtml((node.transport || 'tcp').toUpperCase());
      const safeEndpoint = escapeHtml(formatEndpoint(node.address, node.port));
      const safeUri = escapeHtml(node.uri || '');
      const targets = inferNodeTargets(node);
      const searchText = `${node.name || ''} ${rawProto} ${rawSec} ${node.transport || ''} ${node.address || ''}`.toLowerCase();
      const openTgBtn =
        rawProto === 'mtproto' && (node.uri || '').startsWith('tg://')
          ? `<a class="btn tg" href="${safeUri}">打开 Telegram</a>`
          : '';
      const copyLabel = rawProto === 'mtproto' ? '复制链接' : '复制 URI';
      const protoClass =
        rawProto === 'mtproto'
          ? 'tg'
          : rawProto === 'hysteria2' || rawProto === 'tuic'
            ? 'hy2'
            : rawProto === 'anytls'
              ? 'anytls'
              : rawProto === 'trojan'
                ? 'trojan'
                : rawProto === 'shadowsocks'
                  ? 'ss'
                  : 'proto';

      return `<div class="node-row" data-search="${escapeHtml(searchText)}" data-targets="${escapeHtml(targets.join(','))}">
        <div class="node-main">
          <div class="node-title-line">
            <span class="node-name">${safeName}</span>
            <span class="pill ${protoClass}">${safeProto}</span>
            ${rawSec && rawSec !== 'none' ? `<span class="pill sec">${safeSec}</span>` : ''}
            ${node.transport ? `<span class="pill trans">${safeTrans}</span>` : ''}
          </div>
          <div class="node-addr">${safeEndpoint}</div>
        </div>
        <div class="node-actions">
          ${openTgBtn}
          <button type="button" class="btn" data-copy="${safeUri}">${copyLabel}</button>
          <button type="button" class="btn" data-qr="${safeUri}" data-qr-title="${safeName}">二维码</button>
        </div>
      </div>`;
    })
    .join('\n');

  return `<section class="card">
    <div class="sec-head">
      <div class="sec-head-left">
        <div>
          <div class="sec-title-row">
            <h2 class="sec-title">可用节点列表</h2>
            <span id="node-count-chip" class="badge">${nodes.length} 个节点</span>
            <button type="button" id="client-filter-reset" class="filter-reset-btn" aria-label="清除客户端筛选"></button>
          </div>
          <p class="sub">支持单节点直拷与本地离线二维码扫码（零外部 CDN 请求）</p>
        </div>
      </div>
      <input id="node-filter" class="search-input" type="search" placeholder="筛选节点名称 / 协议 / 地址..." aria-label="筛选节点" />
    </div>
    <div id="nodes-list" class="node-list">
      ${rowsHtml}
      <div id="nodes-filter-empty" class="empty-filter" style="display:none">当前筛选条件下暂无该客户端支持的节点（再次点击已选客户端卡片可查看全部）</div>
    </div>
  </section>`;
}

/**
 * Renders the strictly read-only browser subscription landing page.
 * Hard red line: ZERO token rotation button, ZERO panel origin callbacks, ZERO external CDN calls.
 */
export function renderReadOnlySubLandingHtml(
  snapshot: SubSnapshotKV,
  baseSubUrl: string,
  nowMs: number = Date.now(),
): string {
  const safeUser = escapeHtml(snapshot.username || 'Subscriber');
  const safeBaseUrl = escapeHtml(baseSubUrl);
  const quotaBytes = safeNonNegInt(snapshot.quota_bytes);
  const usedBytes = safeNonNegInt(snapshot.used_bytes);
  const previewNodes: readonly SubNodePreview[] = Array.isArray(snapshot.nodes_preview)
    ? snapshot.nodes_preview
    : [];
  const rawNodeCount = safeNonNegInt(snapshot.node_count);
  const nodeCount = rawNodeCount > 0 ? rawNodeCount : previewNodes.length;
  const quotaText = quotaBytes > 0 ? formatBytes(quotaBytes) : '不限';
  const usedText = formatBytes(usedBytes);
  const pct = quotaBytes > 0 ? Math.min(100, Math.round((usedBytes / quotaBytes) * 100)) : 0;
  const barBg =
    pct >= 90
      ? 'linear-gradient(90deg,#f43f5e,#e11d48)'
      : pct >= 75
        ? 'linear-gradient(90deg,#f59e0b,#f97316)'
        : 'linear-gradient(90deg,#4f46e5,#0ea5e9)';
  const expiry = formatExpiryInfo(snapshot.expires_at, nowMs);

  const targetCounts: Record<string, number> = {};
  for (const node of previewNodes) {
    for (const t of inferNodeTargets(node)) {
      targetCounts[t] = (targetCounts[t] ?? 0) + 1;
    }
  }

  const cardsHtml = LANDING_CLIENT_FILTERS.map((client) => {
    const isAll = client.target === '';
    const cnt = isAll ? previewNodes.length : (targetCounts[client.target] ?? 0);
    const cls = `client-card${isAll ? ' active' : ''}${!isAll && cnt === 0 ? ' is-zero' : ''}`;
    return `<button type="button" class="${cls}" data-client-filter="${escapeHtml(client.target)}" data-client-label="${escapeHtml(client.label)}" aria-pressed="${isAll ? 'true' : 'false'}">
      <div class="client-head">
        <span class="client-name"><span class="client-dot" style="background:${escapeHtml(client.accent)}"></span><span>${escapeHtml(client.label)}</span></span>
        <span class="badge">支持 ${cnt} 节点</span>
      </div>
      <p class="desc">${escapeHtml(client.desc)}</p>
    </button>`;
  }).join('\n');

  const nodesSectionHtml = renderNodesPreviewSection(previewNodes);

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <title>Lite-Plus Next · 只读订阅中心</title>
  <style>
    :root {
      --bg:#f6f7fb; --card:#ffffff; --subtle:#f8f9fc; --fg:#0f172a; --muted:#64748b;
      --border:#e4e8f2; --primary:#4f46e5; --primary-soft:rgba(79,70,229,.10); --success:#059669;
      --success-soft:rgba(16,185,129,.12); --warn:#d97706; --danger:#e11d48; --tg:#0284c7;
      --tg-soft:rgba(14,165,233,.13); --shadow:0 1px 2px rgba(15,23,42,.04),0 12px 30px -10px rgba(15,23,42,.07);
    }
    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg:#090d16; --card:#111827; --subtle:#0d1422; --fg:#f1f5f9; --muted:#94a3b8;
        --border:#1e293d; --primary:#818cf8; --primary-soft:rgba(129,140,248,.15); --success:#34d399;
        --success-soft:rgba(52,211,153,.14); --warn:#fbbf24; --danger:#fb7185; --tg:#38bdf8;
        --tg-soft:rgba(56,189,248,.16); --shadow:0 1px 0 rgba(255,255,255,.04) inset,0 14px 36px -12px rgba(0,0,0,.52);
      }
    }
    :root[data-theme="dark"] {
      --bg:#090d16; --card:#111827; --subtle:#0d1422; --fg:#f1f5f9; --muted:#94a3b8;
      --border:#1e293d; --primary:#818cf8; --primary-soft:rgba(129,140,248,.15); --success:#34d399;
      --success-soft:rgba(52,211,153,.14); --warn:#fbbf24; --danger:#fb7185; --tg:#38bdf8;
      --tg-soft:rgba(56,189,248,.16); --shadow:0 1px 0 rgba(255,255,255,.04) inset,0 14px 36px -12px rgba(0,0,0,.52);
    }
    * { box-sizing:border-box; }
    body { margin:0; min-height:100vh; font-family:system-ui,-apple-system,BlinkMacSystemFont,"PingFang SC","Segoe UI",sans-serif; background:var(--bg); background-image:radial-gradient(ellipse 85% 42% at 50% -12%,rgba(79,70,229,.10),transparent 70%),radial-gradient(ellipse 50% 30% at 92% 4%,rgba(14,165,233,.07),transparent 65%); color:var(--fg); padding:24px 16px 48px; line-height:1.5; -webkit-font-smoothing:antialiased; }
    :root[data-theme="dark"] body { background-image:radial-gradient(ellipse 85% 42% at 50% -12%,rgba(99,102,241,.18),transparent 70%),radial-gradient(ellipse 50% 30% at 92% 4%,rgba(56,189,248,.10),transparent 65%); }
    .wrap { max-width:980px; margin:0 auto; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:18px; padding:20px 22px; margin-bottom:16px; box-shadow:var(--shadow); }
    .top { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; }
    .brand { display:flex; align-items:center; gap:11px; }
    .brand-mark { width:38px; height:38px; border-radius:12px; background:linear-gradient(135deg,#4f46e5,#0ea5e9); color:#fff; display:flex; align-items:center; justify-content:center; box-shadow:0 6px 18px -4px rgba(79,70,229,.42); flex-shrink:0; }
    .top-right { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
    .title { font-size:17.5px; font-weight:750; margin:0; letter-spacing:-.02em; }
    .sec-head { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-bottom:14px; }
    .sec-title { font-size:15px; font-weight:700; margin:0; letter-spacing:-.01em; }
    .sub { font-size:12px; color:var(--muted); margin:3px 0 0; }
    .stats { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-top:16px; }
    .stat { padding:13px 15px; border:1px solid var(--border); border-radius:14px; background:var(--subtle); }
    .stat-label { font-size:11.5px; color:var(--muted); }
    .stat-val { font-size:19px; font-weight:750; margin-top:5px; font-variant-numeric:tabular-nums; letter-spacing:-.02em; }
    .stat-sub { font-size:11.5px; color:var(--muted); margin-top:3px; }
    .stat-sub.expired { color:var(--danger); font-weight:600; }
    .bar-wrap { margin-top:14px; padding:12px 14px; border-radius:13px; background:var(--subtle); border:1px solid var(--border); }
    .bar-meta { display:flex; justify-content:space-between; font-size:11.5px; color:var(--muted); margin-bottom:7px; font-variant-numeric:tabular-nums; }
    .bar { height:8px; border-radius:999px; background:var(--border); overflow:hidden; }
    .bar > span { display:block; height:100%; background:${barBg}; width:${pct}%; border-radius:999px; transition:width .25s ease; }
    .universal { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }
    .universal input { flex:1; min-width:220px; padding:10px 13px; border-radius:11px; border:1px solid var(--border); background:var(--subtle); color:var(--fg); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; outline:none; transition:border-color .15s,box-shadow .15s; }
    .universal input:focus { border-color:var(--primary); box-shadow:0 0 0 3px var(--primary-soft); }
    .grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; }
    .client-card { appearance:none; width:100%; text-align:left; font-family:inherit; color:inherit; border:1px solid var(--border); border-radius:13px; padding:12px 13px; background:var(--subtle); display:flex; flex-direction:column; gap:6px; cursor:pointer; transition:border-color .15s,background .15s,box-shadow .15s,transform .12s; }
    .client-card:hover { border-color:var(--primary); background:var(--card); transform:translateY(-1px); }
    .client-card.is-zero { opacity:.68; }
    .client-card.is-zero:hover { opacity:1; }
    .client-card.active { opacity:1; border-color:var(--primary); background:var(--primary-soft); box-shadow:0 0 0 2px var(--primary-soft); }
    .client-card.active .badge { border-color:var(--primary); color:var(--primary); background:var(--card); font-weight:700; }
    .client-head { display:flex; justify-content:space-between; align-items:center; gap:6px; font-size:13px; width:100%; }
    .client-name { display:inline-flex; align-items:center; gap:7px; font-weight:700; min-width:0; }
    .client-name span:last-child { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .client-dot { width:8px; height:8px; border-radius:999px; flex-shrink:0; }
    .badge { font-size:10.5px; padding:2px 8px; border-radius:999px; border:1px solid var(--border); background:var(--card); color:var(--muted); font-family:ui-monospace,monospace; white-space:nowrap; flex-shrink:0; }
    .desc { font-size:11.5px; color:var(--muted); margin:0; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
    .sec-head-left { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
    .sec-title-row { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
    .filter-reset-btn { display:none; align-items:center; gap:4px; padding:3px 10px; border-radius:999px; border:1px solid var(--primary); background:var(--primary-soft); color:var(--primary); font-size:11px; font-weight:600; cursor:pointer; }
    .filter-reset-btn.show { display:inline-flex; }
    .search-input { padding:7px 12px; border-radius:10px; border:1px solid var(--border); background:var(--subtle); color:var(--fg); font-size:12px; min-width:210px; outline:none; transition:border-color .15s,box-shadow .15s; }
    .search-input:focus { border-color:var(--primary); box-shadow:0 0 0 3px var(--primary-soft); }
    .btn { display:inline-flex; align-items:center; justify-content:center; gap:4px; padding:7.5px 13px; border-radius:10px; border:1px solid var(--border); background:var(--card); color:var(--fg); text-decoration:none; font-size:12px; cursor:pointer; font-weight:600; transition:transform .12s,border-color .15s,background .15s,color .15s,filter .15s; }
    .btn:active { transform:scale(.98); }
    .btn:hover { border-color:var(--primary); color:var(--primary); background:var(--primary-soft); }
    .btn.primary { background:linear-gradient(135deg,#4f46e5,#6366f1); border-color:transparent; color:#fff; box-shadow:0 4px 12px -3px rgba(79,70,229,.42); }
    .btn.primary:hover { filter:brightness(1.07); color:#fff; }
    .btn.tg { background:linear-gradient(135deg,#0284c7,#0ea5e9); border-color:transparent; color:#fff; box-shadow:0 4px 12px -4px rgba(14,165,233,.45); }
    .btn.tg:hover { filter:brightness(1.06); color:#fff; }
    .btn.copied { border-color:var(--success); color:var(--success); background:var(--success-soft); box-shadow:none; }
    .node-list { display:flex; flex-direction:column; gap:9px; }
    .node-row { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; padding:13px 15px; border-radius:13px; border:1px solid var(--border); background:var(--subtle); transition:border-color .15s,background .15s; }
    .node-row:hover { border-color:var(--primary); background:var(--card); }
    .node-main { min-width:0; flex:1; }
    .node-title-line { display:flex; flex-wrap:wrap; align-items:center; gap:6px; }
    .node-name { font-size:13.5px; font-weight:650; }
    .node-addr { font-size:11.5px; color:var(--muted); font-family:ui-monospace,monospace; margin-top:4px; word-break:break-all; }
    .pill { font-size:10.5px; padding:1.5px 7.5px; border-radius:6px; font-family:ui-monospace,monospace; font-weight:700; }
    .pill.proto { background:var(--primary-soft); color:var(--primary); }
    .pill.anytls { background:rgba(139,92,246,.14); color:#7c3aed; }
    .pill.hy2 { background:var(--success-soft); color:var(--success); }
    .pill.trojan { background:rgba(245,158,11,.15); color:var(--warn); }
    .pill.ss { background:rgba(6,182,212,.14); color:#0891b2; }
    .pill.tg { background:var(--tg-soft); color:var(--tg); }
    .pill.sec { background:var(--success-soft); color:var(--success); }
    .pill.trans { background:var(--card); border:1px solid var(--border); color:var(--muted); font-weight:600; }
    .node-actions { display:flex; gap:6px; flex-shrink:0; }
    .empty-tip { font-size:12px; color:var(--muted); margin:0; }
    .empty-filter { padding:24px 14px; text-align:center; color:var(--muted); font-size:12.5px; border:1px dashed var(--border); border-radius:13px; }
    .foot { text-align:center; font-size:11.5px; color:var(--muted); margin-top:14px; }
    .toast { position:fixed; bottom:20px; left:50%; transform:translateX(-50%); background:var(--fg); color:var(--bg); padding:8px 16px; border-radius:999px; font-size:12px; font-weight:600; opacity:0; pointer-events:none; transition:opacity .2s; z-index:60; }
    .toast.show { opacity:1; }
    .qr-backdrop { position:fixed; inset:0; background:rgba(9,13,22,.64); backdrop-filter:blur(4px); display:none; align-items:center; justify-content:center; padding:16px; z-index:50; }
    .qr-backdrop.open { display:flex; }
    .qr-dialog { width:100%; max-width:360px; background:var(--card); border:1px solid var(--border); border-radius:18px; padding:18px; box-shadow:0 24px 60px rgba(0,0,0,.4); }
    .qr-head { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:12px; }
    .qr-head h3 { margin:0; font-size:14.5px; }
    .qr-box { display:flex; align-items:center; justify-content:center; background:#fff; padding:12px; border-radius:13px; border:1px solid #e4e8f2; min-height:220px; }
    .qr-box svg { width:216px; height:216px; display:block; shape-rendering:crispEdges; }
    .qr-uri { margin-top:10px; padding:8px 10px; border-radius:9px; border:1px solid var(--border); background:var(--subtle); font-family:ui-monospace,monospace; font-size:11px; max-height:76px; overflow:auto; word-break:break-all; color:var(--muted); }
    .qr-foot { display:flex; justify-content:flex-end; gap:8px; margin-top:12px; }
    @media (max-width:760px) {
      .stats { grid-template-columns:repeat(2,minmax(0,1fr)); }
      .grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
    }
    @media (max-width:560px) {
      body { padding:14px 12px 36px; }
      .card { padding:16px; }
      .node-actions { width:100%; }
      .node-actions .btn { flex:1; }
    }
  </style>
</head>
<body>
  <main class="wrap">
    <section class="card">
      <div class="top">
        <div class="brand">
          <div class="brand-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M9.5 12.5L11.2 14.2 15 10.4"/></svg>
          </div>
          <div>
            <h1 class="title">Lite-Plus Next · 个人订阅中心</h1>
            <p class="sub">用户：${safeUser} · 自动识别 8 级客户端 UA</p>
          </div>
        </div>
        <div class="top-right">
          <span class="badge">更新周期 24h</span>
          <button type="button" id="theme-toggle" class="btn" aria-label="切换浅色或深色主题">🌓 切换主题</button>
        </div>
      </div>

      <div class="stats">
        <div class="stat">
          <div class="stat-label">已用流量</div>
          <div class="stat-val">${escapeHtml(usedText)}</div>
          <div class="stat-sub">${quotaBytes > 0 ? `已使用 ${pct}%` : '无限配额'}</div>
        </div>
        <div class="stat">
          <div class="stat-label">流量上限</div>
          <div class="stat-val">${escapeHtml(quotaText)}</div>
          <div class="stat-sub">实时周期统计</div>
        </div>
        <div class="stat">
          <div class="stat-label">可用节点数</div>
          <div class="stat-val">${nodeCount}</div>
          <div class="stat-sub">多协议自动编译</div>
        </div>
        <div class="stat">
          <div class="stat-label">到期时间</div>
          <div class="stat-val">${escapeHtml(expiry.dateText)}</div>
          <div class="stat-sub${expiry.expired ? ' expired' : ''}">${escapeHtml(expiry.countdownText)}</div>
        </div>
      </div>

      ${
        quotaBytes > 0
          ? `<div class="bar-wrap">
        <div class="bar-meta"><span>流量配额进度</span><span>${escapeHtml(usedText)} / ${escapeHtml(quotaText)} (${pct}%)</span></div>
        <div class="bar"><span></span></div>
      </div>`
          : ''
      }

      <div class="universal">
        <input id="universal-url" type="text" readonly value="${safeBaseUrl}" aria-label="通用订阅地址" />
        <button type="button" class="btn primary" data-copy="${safeBaseUrl}">复制通用链接</button>
        <button type="button" class="btn" data-qr="${safeBaseUrl}" data-qr-title="通用订阅链接二维码">二维码</button>
      </div>
    </section>

    <section class="card">
      <div class="sec-head">
        <div>
          <h2 class="sec-title">客户端支持筛选</h2>
          <p class="sub">点击客户端查看其实际支持的节点，再次点击恢复展示全部</p>
        </div>
      </div>
      <div class="grid">
        ${cardsHtml}
      </div>
    </section>

    ${nodesSectionHtml}

    <p class="foot">Edge Read-Only Subscription · 纯只读页面，如需重置订阅链接请联系管理员在主控后台操作</p>
  </main>

  <div id="qr-modal" class="qr-backdrop" role="dialog" aria-modal="true" aria-labelledby="qr-title">
    <div class="qr-dialog">
      <div class="qr-head">
        <h3 id="qr-title">节点二维码</h3>
        <button type="button" id="qr-close" class="btn" aria-label="关闭二维码弹窗">✕</button>
      </div>
      <div id="qr-box" class="qr-box"></div>
      <div id="qr-uri" class="qr-uri"></div>
      <div class="qr-foot">
        <button type="button" id="qr-copy" class="btn primary">复制链接</button>
        <button type="button" id="qr-done" class="btn">关闭</button>
      </div>
    </div>
  </div>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <script>
    (function () {
      var toastEl = document.getElementById('toast');
      var toastTimer = null;
      function showToast(msg) {
        if (!toastEl) return;
        toastEl.textContent = msg;
        toastEl.classList.add('show');
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { toastEl.classList.remove('show'); }, 2000);
      }

      // Theme toggle (light/dark)
      var root = document.documentElement;
      var themeBtn = document.getElementById('theme-toggle');
      try {
        var saved = localStorage.getItem('lite_sub_theme');
        if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved);
      } catch (e) {}
      function updateThemeLabel() {
        if (!themeBtn) return;
        var cur = root.getAttribute('data-theme');
        var isDark = cur === 'dark' || (!cur && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
        themeBtn.textContent = isDark ? '☀️ 浅色模式' : '🌙 深色模式';
      }
      updateThemeLabel();
      if (themeBtn) {
        themeBtn.addEventListener('click', function () {
          var cur = root.getAttribute('data-theme');
          var isDark = cur === 'dark' || (!cur && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
          var next = isDark ? 'light' : 'dark';
          root.setAttribute('data-theme', next);
          try { localStorage.setItem('lite_sub_theme', next); } catch (e) {}
          updateThemeLabel();
        });
      }

      // Safe clipboard copy with textarea + document.execCommand('copy') fallback
      function fallbackCopy(text) {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.readOnly = true;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.top = '-9999px';
          ta.style.left = '-9999px';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.focus();
          ta.select();
          ta.setSelectionRange(0, text.length);
          var ok = document.execCommand('copy');
          document.body.removeChild(ta);
          return Boolean(ok);
        } catch (e) {
          return false;
        }
      }
      function copyText(text) {
        if (!text) return Promise.resolve(false);
        if (window.isSecureContext && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return fallbackCopy(text); });
        }
        return Promise.resolve(fallbackCopy(text));
      }

      function bindCopyButton(btn, getText) {
        btn.addEventListener('click', function () {
          var val = getText();
          copyText(val).then(function (ok) {
            if (ok) {
              var old = btn.getAttribute('data-label') || btn.textContent;
              btn.setAttribute('data-label', old);
              btn.textContent = '已复制 ✓';
              btn.classList.add('copied');
              showToast('已复制到剪贴板 ✓');
              setTimeout(function () {
                btn.textContent = old;
                btn.classList.remove('copied');
              }, 1600);
            } else {
              showToast('复制受限，请手动选中文本复制');
            }
          });
        });
      }

      document.querySelectorAll('[data-copy]').forEach(function (btn) {
        bindCopyButton(btn, function () { return btn.getAttribute('data-copy') || ''; });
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
          countChip.textContent = (activeClient || q) ? (visible + ' / ' + rows.length + ' 个节点') : (rows.length + ' 个节点');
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

      // Pure inline ISO/IEC 18004 QR Code Generator (Byte mode, ECC-L, Versions 1-20, Zero CDN)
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
        [15,655,22,[[5,87],[1,88]],[6,26,48,70]],
        [16,733,24,[[5,98],[1,99]],[6,26,50,74]],
        [17,815,28,[[1,107],[5,108]],[6,30,54,78]],
        [18,901,30,[[5,120],[1,121]],[6,30,56,82]],
        [19,991,28,[[3,113],[4,114]],[6,30,58,86]],
        [20,1085,28,[[3,107],[5,108]],[6,34,62,90]]
      ];
      var GF_EXP = new Uint8Array(512), GF_LOG = new Uint8Array(256);
      (function () {
        var x = 1;
        for (var i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 256) x ^= 285; }
        for (var j = 255; j < 512; j++) GF_EXP[j] = GF_EXP[j - 255];
      })();
      function gfMul(a, b) { return a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0; }
      function rsRem(data, ec) {
        var gen = [1];
        for (var i = 0; i < ec; i++) {
          var next = new Array(gen.length + 1).fill(0);
          var f = GF_EXP[i];
          for (var j = 0; j < gen.length; j++) { next[j] ^= gen[j]; next[j + 1] ^= gfMul(gen[j], f); }
          gen = next;
        }
        var rem = new Uint8Array(ec);
        for (var k = 0; k < data.length; k++) {
          var fac = data[k] ^ rem[0];
          for (var m = 0; m < ec - 1; m++) rem[m] = rem[m + 1];
          rem[ec - 1] = 0;
          if (fac) for (var n = 0; n < ec; n++) rem[n] ^= gfMul(gen[n + 1], fac);
        }
        return rem;
      }
      function makeQrSvg(text) {
        var bytes = new TextEncoder().encode(text);
        var spec = null;
        for (var s = 0; s < QR_SPECS.length; s++) {
          var sp = QR_SPECS[s];
          var cap = 0;
          for (var b = 0; b < sp[3].length; b++) cap += sp[3][b][0] * sp[3][b][1];
          var cbits = sp[0] <= 9 ? 8 : 16;
          if (Math.ceil((4 + cbits + bytes.length * 8) / 8) <= cap) { spec = sp; break; }
        }
        if (!spec) return null;
        var ver = spec[0], totalCw = spec[1], ecLen = spec[2], groups = spec[3], align = spec[4];
        var dataCap = 0;
        for (var g = 0; g < groups.length; g++) dataCap += groups[g][0] * groups[g][1];
        var bits = [];
        function push(v, len) { for (var i = len - 1; i >= 0; i--) bits.push((v >>> i) & 1); }
        push(4, 4); push(bytes.length, ver <= 9 ? 8 : 16);
        for (var bi = 0; bi < bytes.length; bi++) push(bytes[bi], 8);
        push(0, Math.min(4, dataCap * 8 - bits.length));
        while (bits.length % 8) bits.push(0);
        var dataBytes = new Uint8Array(dataCap), di = 0;
        for (var p = 0; p < bits.length; p += 8) {
          var v = 0; for (var q = 0; q < 8; q++) v = (v << 1) | bits[p + q];
          dataBytes[di++] = v;
        }
        var pad = [236, 17], pi = 0;
        while (di < dataCap) { dataBytes[di++] = pad[pi & 1]; pi++; }
        var dBlks = [], eBlks = [], off = 0, maxD = 0;
        for (var gi = 0; gi < groups.length; gi++) {
          for (var gc = 0; gc < groups[gi][0]; gc++) {
            var sl = dataBytes.slice(off, off + groups[gi][1]);
            off += groups[gi][1];
            dBlks.push(sl); eBlks.push(rsRem(sl, ecLen));
            if (sl.length > maxD) maxD = sl.length;
          }
        }
        var cw = new Uint8Array(totalCw), ci = 0;
        for (var x = 0; x < maxD; x++) for (var db = 0; db < dBlks.length; db++) if (x < dBlks[db].length) cw[ci++] = dBlks[db][x];
        for (var y = 0; y < ecLen; y++) for (var eb = 0; eb < eBlks.length; eb++) cw[ci++] = eBlks[eb][y];

        var size = ver * 4 + 17;
        var mod = Array.from({ length: size }, function () { return new Array(size).fill(false); });
        var fn = Array.from({ length: size }, function () { return new Array(size).fill(false); });
        function setFn(r, c, d) { if (r >= 0 && r < size && c >= 0 && c < size) { mod[r][c] = d; fn[r][c] = true; } }
        function finder(t, l) {
          for (var dr = -1; dr <= 7; dr++) for (var dc = -1; dc <= 7; dc++) {
            var inO = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
            var onB = dr === 0 || dr === 6 || dc === 0 || dc === 6;
            var inC = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
            setFn(t + dr, l + dc, inO && (onB || inC));
          }
        }
        finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
        for (var ar = 0; ar < align.length; ar++) for (var ac = 0; ac < align.length; ac++) {
          var rc = align[ar], cc = align[ac];
          if (fn[rc][cc]) continue;
          for (var dr2 = -2; dr2 <= 2; dr2++) for (var dc2 = -2; dc2 <= 2; dc2++) setFn(rc + dr2, cc + dc2, Math.max(Math.abs(dr2), Math.abs(dc2)) !== 1);
        }
        for (var ti = 8; ti < size - 8; ti++) { if (!fn[6][ti]) setFn(6, ti, ti % 2 === 0); if (!fn[ti][6]) setFn(ti, 6, ti % 2 === 0); }
        for (var fi = 0; fi <= 8; fi++) { if (!fn[8][fi]) setFn(8, fi, false); if (!fn[fi][8]) setFn(fi, 8, false); }
        for (var fj = size - 8; fj < size; fj++) { if (!fn[8][fj]) setFn(8, fj, false); if (!fn[fj][8]) setFn(fj, 8, false); }
        setFn(size - 8, 8, true);
        if (ver >= 7) {
          var vr = ver << 12;
          for (var vi = 17; vi >= 12; vi--) if ((vr >>> vi) & 1) vr ^= 0x1f25 << (vi - 12);
          var vb = (ver << 12) | vr;
          for (var vk = 0; vk < 18; vk++) {
            var dk = Boolean((vb >>> vk) & 1), a = Math.floor(vk / 3), b2 = size - 11 + (vk % 3);
            setFn(a, b2, dk); setFn(b2, a, dk);
          }
        }
        var bitIdx = 0, totBits = cw.length * 8;
        for (var right = size - 1; right >= 1; right -= 2) {
          if (right === 6) right = 5;
          var up = ((right + 1) & 2) === 0;
          for (var vt = 0; vt < size; vt++) {
            var rr = up ? size - 1 - vt : vt;
            for (var jj = 0; jj < 2; jj++) {
              var cc2 = right - jj;
              if (!fn[rr][cc2]) {
                var dark = false;
                if (bitIdx < totBits) { dark = Boolean((cw[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1); bitIdx++; }
                mod[rr][cc2] = dark;
              }
            }
          }
        }
        // Apply mask 0 ((r + c) % 2 === 0) with ECC Level L (01) format bits
        for (var mr = 0; mr < size; mr++) for (var mc = 0; mc < size; mc++) if (!fn[mr][mc] && (mr + mc) % 2 === 0) mod[mr][mc] = !mod[mr][mc];
        var fData = (1 << 3) | 0, fRem = fData << 10;
        for (var fb = 14; fb >= 10; fb--) if ((fRem >>> fb) & 1) fRem ^= 0x537 << (fb - 10);
        var fBits = ((fData << 10) | fRem) ^ 0x5412;
        for (var fk = 0; fk <= 5; fk++) { mod[8][fk] = Boolean((fBits >>> (14 - fk)) & 1); mod[size - 1 - fk][8] = Boolean((fBits >>> fk) & 1); }
        mod[8][7] = Boolean((fBits >>> 8) & 1); mod[8][8] = Boolean((fBits >>> 7) & 1); mod[7][8] = Boolean((fBits >>> 6) & 1);
        for (var fm = 9; fm < 15; fm++) mod[14 - fm][8] = Boolean((fBits >>> (14 - fm)) & 1);
        mod[size - 7][8] = Boolean((fBits >>> 6) & 1);
        for (var fn2 = 0; fn2 < 8; fn2++) mod[8][size - 8 + fn2] = Boolean((fBits >>> (7 - fn2)) & 1);

        var padM = 4, full = size + padM * 2, paths = [];
        for (var pr = 0; pr < size; pr++) for (var pc = 0; pc < size; pc++) if (mod[pr][pc]) paths.push('M' + (pc + padM) + ',' + (pr + padM) + 'h1v1h-1z');
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + full + ' ' + full + '" role="img"><rect width="' + full + '" height="' + full + '" fill="#fff"/><path d="' + paths.join('') + '" fill="#0f172a"/></svg>';
      }

      // QR Modal wiring
      var qrModal = document.getElementById('qr-modal');
      var qrTitle = document.getElementById('qr-title');
      var qrBox = document.getElementById('qr-box');
      var qrUri = document.getElementById('qr-uri');
      var qrCopy = document.getElementById('qr-copy');
      var currentQrText = '';
      function closeQr() { if (qrModal) qrModal.classList.remove('open'); }
      document.querySelectorAll('[data-qr]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          currentQrText = btn.getAttribute('data-qr') || '';
          if (qrTitle) qrTitle.textContent = btn.getAttribute('data-qr-title') || '节点二维码';
          if (qrUri) qrUri.textContent = currentQrText;
          var svg = makeQrSvg(currentQrText);
          if (qrBox) qrBox.innerHTML = svg || '<div style="font-size:12px;color:#64748b;padding:16px;text-align:center;">链接过长，请直接点击下方「复制链接」</div>';
          if (qrModal) qrModal.classList.add('open');
        });
      });
      if (qrCopy) bindCopyButton(qrCopy, function () { return currentQrText; });
      var qrClose = document.getElementById('qr-close');
      var qrDone = document.getElementById('qr-done');
      if (qrClose) qrClose.addEventListener('click', closeQr);
      if (qrDone) qrDone.addEventListener('click', closeQr);
      if (qrModal) qrModal.addEventListener('click', function (ev) { if (ev.target === qrModal) closeQr(); });
    })();
  </script>
</body>
</html>`;
}

export async function handleSubscriptionRequest(
  request: Request,
  env: EdgeEnv,
  token: string,
): Promise<Response> {
  if (!token || token.length < 16 || !/^[A-Za-z0-9_-]+$/.test(token)) {
    return new Response('Not Found', { status: 404 });
  }

  const rawSnapshot = await env.PUBLIC_KV.get(`${PUBLIC_KV_KEYS.subPrefix}${token}`);
  if (!rawSnapshot) {
    return new Response('Not Found', { status: 404 });
  }

  let snapshot: SubSnapshotKV;
  try {
    const parsed = JSON.parse(rawSnapshot) as unknown;
    if (typeof parsed !== 'object' || parsed === null) {
      return new Response('Not Found', { status: 404 });
    }
    snapshot = parsed as SubSnapshotKV;
  } catch {
    return new Response('Not Found', { status: 404 });
  }
  const url = new URL(request.url);
  const queryTarget = url.searchParams.get('target');
  const accept = request.headers.get('Accept') ?? '';
  const ua = request.headers.get('User-Agent') ?? '';

  let target: SubscriptionTarget | null = null;
  if (isAllowedTarget(queryTarget)) {
    target = queryTarget;
  } else {
    target = detectTargetFromUA(ua);
  }

  // Browser landing page (strictly read-only, ZERO rotate button, ZERO panel origin)
  if (!target && accept.includes('text/html')) {
    const cleanBaseUrl = `${url.origin}${url.pathname}`;
    const html = renderReadOnlySubLandingHtml(snapshot, cleanBaseUrl);
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        Vary: 'User-Agent',
        'X-Robots-Tag': 'noindex, nofollow',
      },
    });
  }

  const resolvedTarget: SubscriptionTarget = target ?? 'v2ray';
  const targets = snapshot.targets ?? {};
  const payload = targets[resolvedTarget] ?? targets['v2ray'] ?? '';

  const headers = new Headers({
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    Vary: 'User-Agent',
    'X-Subscription-Client': resolvedTarget,
    'Profile-Update-Interval': '24',
    'Subscription-Userinfo': buildUserinfoHeader(snapshot),
  });

  if (snapshot.profile_title) {
    const trimmedTitle = snapshot.profile_title.trim();
    if (trimmedTitle.startsWith('base64:')) {
      headers.set('Profile-Title', trimmedTitle);
    } else if (trimmedTitle.length > 0) {
      const utf8 = new TextEncoder().encode(trimmedTitle);
      let bin = '';
      for (let i = 0; i < utf8.length; i += 1) {
        const b = utf8[i];
        if (b !== undefined) bin += String.fromCharCode(b);
      }
      headers.set('Profile-Title', `base64:${btoa(bin)}`);
    }
  }

  return new Response(payload, {
    status: 200,
    headers,
  });
}
