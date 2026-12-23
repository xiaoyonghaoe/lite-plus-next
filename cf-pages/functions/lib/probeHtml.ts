import type { SSHNodeStatusKV } from '../types';

export interface ProbeHtmlOptions {
  mode: 'public' | 'admin';
  siteTitle?: string;
  initialSshStatuses?: Record<string, SSHNodeStatusKV>;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Renders the Cloudflare Pages Edge Probe HTML.
 *
 * Hard Security Red Lines:
 * - When `mode === 'public'` (`/`): ZERO SSH buttons, ZERO `/api/ssh/knock`, ZERO admin UUID references.
 * - When `mode === 'admin'` (`/<probe_admin_uuid>`): Renders per-server SSH Open/Close controls & TOTP modal,
 *   while NEVER leaking `ssh:totp_secret` or `probe:admin_uuid` into HTML/JS.
 */
export function renderProbePageHtml(options: ProbeHtmlOptions): string {
  const isAdmin = options.mode === 'admin';
  const title = escapeHtml(options.siteTitle || 'Lite-Plus Next');
  const pageTitle = isAdmin ? `${title} · Admin Probe` : `${title} · Public Probe`;

  const adminModalHtml = isAdmin
    ? `<div id="ssh-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true">
    <div class="modal-card">
      <div class="modal-head">
        <div>
          <strong id="ssh-modal-title">SSH 临时开关 (2FA 校验)</strong>
          <div id="ssh-modal-sub" class="muted">服务端校验 6 位 TOTP · 内核 nftables 到点自动关门</div>
        </div>
        <button type="button" class="icon-btn" id="ssh-modal-close">✕</button>
      </div>
      <form id="ssh-knock-form" class="modal-body">
        <input type="hidden" id="ssh-node-uuid" />
        <label class="field">
          <span>操作动作</span>
          <select id="ssh-action">
            <option value="open">临时开启 SSH 端口</option>
            <option value="close">立即关闭临时 SSH 放行</option>
          </select>
        </label>
        <div id="ssh-open-fields" class="grid-2">
          <label class="field">
            <span>放行范围</span>
            <select id="ssh-scope">
              <option value="my_ip">仅当前公网 IP (CF-Connecting-IP · 推荐)</option>
              <option value="all">全公网 0.0.0.0/0 (临时)</option>
            </select>
          </label>
          <label class="field">
            <span>自动关门 TTL</span>
            <select id="ssh-ttl">
              <option value="900">15 分钟</option>
              <option value="1800" selected>30 分钟（推荐）</option>
              <option value="7200">2 小时</option>
              <option value="21600">6 小时</option>
            </select>
          </label>
        </div>
        <label class="field">
          <span>6 位 TOTP 验证码</span>
          <input id="ssh-totp" type="text" maxlength="6" inputmode="numeric" placeholder="000000" required />
        </label>
        <div id="ssh-feedback" class="feedback hidden"></div>
        <div class="modal-foot">
          <button type="button" class="btn" id="ssh-cancel-btn">取消</button>
          <button type="submit" class="btn primary" id="ssh-submit-btn">提交 2FA 指令</button>
        </div>
      </form>
    </div>
  </div>`
    : '';

  const adminScriptChunk = isAdmin
    ? `
    const INITIAL_SSH_STATUSES = ${JSON.stringify(options.initialSshStatuses ?? {}).replace(/</g, '\\u003c')};
    const sshModal = document.getElementById('ssh-modal');
    const sshForm = document.getElementById('ssh-knock-form');
    const sshActionEl = document.getElementById('ssh-action');
    const sshOpenFields = document.getElementById('ssh-open-fields');
    const sshFeedback = document.getElementById('ssh-feedback');

    function openSshModal(uuid, name, defaultAction) {
      document.getElementById('ssh-node-uuid').value = uuid;
      document.getElementById('ssh-modal-title').textContent = 'SSH 2FA 控制 · ' + name;
      sshActionEl.value = defaultAction || 'open';
      sshOpenFields.style.display = sshActionEl.value === 'open' ? 'grid' : 'none';
      document.getElementById('ssh-totp').value = '';
      sshFeedback.className = 'feedback hidden';
      sshFeedback.textContent = '';
      sshModal.classList.remove('hidden');
    }
    function closeSshModal() {
      sshModal.classList.add('hidden');
    }
    document.getElementById('ssh-modal-close').addEventListener('click', closeSshModal);
    document.getElementById('ssh-cancel-btn').addEventListener('click', closeSshModal);
    sshActionEl.addEventListener('change', function () {
      sshOpenFields.style.display = sshActionEl.value === 'open' ? 'grid' : 'none';
    });
    sshForm.addEventListener('submit', async function (e) {
      e.preventDefault();
      const payload = {
        node_uuid: document.getElementById('ssh-node-uuid').value,
        action: sshActionEl.value,
        scope: document.getElementById('ssh-scope').value,
        ttl_sec: Number(document.getElementById('ssh-ttl').value),
        totp_code: document.getElementById('ssh-totp').value.trim(),
      };
      sshFeedback.className = 'feedback';
      sshFeedback.textContent = '正在校验 TOTP 并下发指令...';
      try {
        const res = await fetch('/api/ssh/knock', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) {
          sshFeedback.className = 'feedback err';
          sshFeedback.textContent = data.message || '校验失败';
          return;
        }
        sshFeedback.className = 'feedback ok';
        sshFeedback.textContent = data.message || '指令已入队，预计 10~15 秒生效';
      } catch (err) {
        sshFeedback.className = 'feedback err';
        sshFeedback.textContent = '网络请求失败';
      }
    });
    function renderSshControls(node) {
      const st = INITIAL_SSH_STATUSES[node.uuid];
      const statusHtml = st && st.open && st.expires_at
        ? '<span class="pill ok">SSH 已开放至 ' + escapeHtml(st.expires_at.slice(11, 16)) + '</span>'
        : '<span class="pill">SSH 收紧中</span>';
      return '<div class="ssh-row">' + statusHtml +
        '<div class="ssh-btns">' +
        '<button type="button" class="btn xs primary" data-ssh-open="' + escapeHtml(node.uuid) + '" data-ssh-name="' + escapeHtml(node.name) + '">开启 SSH</button>' +
        '<button type="button" class="btn xs" data-ssh-close="' + escapeHtml(node.uuid) + '" data-ssh-name="' + escapeHtml(node.name) + '">关闭 SSH</button>' +
        '</div></div>';
    }
    function bindSshControlEvents(root) {
      root.querySelectorAll('[data-ssh-open]').forEach(function (btn) {
        btn.addEventListener('click', function (ev) {
          ev.stopPropagation();
          openSshModal(btn.getAttribute('data-ssh-open'), btn.getAttribute('data-ssh-name'), 'open');
        });
      });
      root.querySelectorAll('[data-ssh-close]').forEach(function (btn) {
        btn.addEventListener('click', function (ev) {
          ev.stopPropagation();
          openSshModal(btn.getAttribute('data-ssh-close'), btn.getAttribute('data-ssh-name'), 'close');
        });
      });
    }`
    : `
    function renderSshControls() { return ''; }
    function bindSshControlEvents() {}`;

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  ${isAdmin ? '<meta name="robots" content="noindex,nofollow" />' : ''}
  <title>${pageTitle}</title>
  <style>
    :root { --bg:#f4f6f9; --card:#fff; --content:#f8fafc; --fg:#0f172a; --muted:#64748b; --border:#dde3ee; --primary:#2563eb; --success:#16a34a; --warning:#d97706; --error:#dc2626; --purple:#9333ea; }
    .dark { --bg:#0b1120; --card:#111a2e; --content:#0f172a; --fg:#f1f5f9; --muted:#94a3b8; --border:#24324f; --primary:#3b82f6; --success:#22c55e; --warning:#f59e0b; --error:#ef4444; --purple:#a855f7; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); font-size:13px; }
    .topbar { position:sticky; top:0; z-index:10; background:var(--card); border-bottom:1px solid var(--border); padding:12px 20px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; }
    .brand { display:flex; align-items:center; gap:10px; font-weight:700; font-size:15px; }
    .mark { display:grid; grid-template-columns:1fr 1fr; gap:2px; width:22px; height:22px; }
    .mark span { border-radius:3px; }
    .controls { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
    input, select { padding:7px 10px; border-radius:8px; border:1px solid var(--border); background:var(--content); color:var(--fg); font-size:12px; }
    .btn { padding:7px 12px; border-radius:8px; border:1px solid var(--border); background:var(--card); color:var(--fg); font-size:12px; cursor:pointer; }
    .btn.primary { background:var(--primary); border-color:var(--primary); color:#fff; }
    .btn.xs { padding:4px 8px; font-size:11px; }
    .wrap { max-width:1320px; margin:0 auto; padding:20px; display:flex; flex-direction:column; gap:18px; }
    .hero { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:20px; display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:20px; }
    .health-row { display:flex; align-items:center; gap:20px; margin-top:12px; }
    .donut { position:relative; width:90px; height:90px; flex-shrink:0; }
    .donut-label { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; font-weight:700; font-size:18px; }
    .kpis { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; flex:1; }
    .kpi-v { font-size:22px; font-weight:700; font-variant-numeric:tabular-nums; }
    .muted { color:var(--muted); font-size:11px; }
    .toolbar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:14px; }
    .grid.list-mode { grid-template-columns:1fr; }
    .node-card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:14px; cursor:pointer; transition:border-color .15s; display:flex; flex-direction:column; gap:10px; }
    .node-card:hover { border-color:var(--primary); }
    .node-head { display:flex; justify-content:space-between; align-items:flex-start; gap:8px; }
    .dot { width:9px; height:9px; border-radius:999px; display:inline-block; flex-shrink:0; margin-top:4px; }
    .dot.on { background:var(--success); } .dot.off { background:var(--error); }
    .speeds { display:grid; grid-template-columns:1fr 1fr; gap:8px; background:var(--content); padding:8px 10px; border-radius:10px; font-variant-numeric:tabular-nums; }
    .res-grid { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
    .bar-bg { height:6px; border-radius:999px; background:var(--border); overflow:hidden; margin-top:4px; }
    .bar-fill { height:100%; border-radius:999px; }
    .net-box { border-top:1px solid var(--border); padding-top:8px; display:flex; flex-direction:column; gap:6px; }
    .net-row { display:flex; align-items:center; gap:8px; font-size:11px; }
    .bars12 { display:flex; gap:2px; flex:1; }
    .bars12 i { height:12px; flex:1; border-radius:2px; display:block; }
    .bars12 i.ok { background:var(--success); } .bars12 i.warn { background:var(--warning); } .bars12 i.down { background:var(--error); }
    .ssh-row { border-top:1px dashed var(--border); padding-top:8px; display:flex; align-items:center; justify-content:space-between; gap:8px; }
    .ssh-btns { display:flex; gap:6px; }
    .pill { display:inline-flex; align-items:center; white-space:nowrap; padding:2px 8px; border-radius:999px; font-size:11px; border:1px solid var(--border); color:var(--muted); }
    .pill.ok { color:var(--success); border-color:var(--success); }
    .modal-backdrop { position:fixed; inset:0; background:rgba(0,0,0,.55); display:flex; align-items:center; justify-content:center; padding:16px; z-index:50; }
    .hidden { display:none !important; }
    .modal-card { width:100%; max-width:520px; background:var(--card); border:1px solid var(--border); border-radius:16px; overflow:hidden; }
    .modal-head { padding:14px 18px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; }
    .modal-body { padding:16px 18px; display:flex; flex-direction:column; gap:12px; }
    .modal-foot { display:flex; justify-content:flex-end; gap:8px; padding-top:6px; }
    .field { display:flex; flex-direction:column; gap:4px; font-size:12px; }
    .grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
    .icon-btn { background:none; border:none; color:var(--muted); cursor:pointer; font-size:15px; }
    .feedback { padding:8px 10px; border-radius:8px; font-size:12px; border:1px solid var(--border); }
    .feedback.ok { color:var(--success); border-color:var(--success); }
    .feedback.err { color:var(--error); border-color:var(--error); }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <div class="mark">
        <span style="background:var(--fg)"></span><span style="background:var(--success)"></span>
        <span style="background:var(--error)"></span><span style="background:var(--primary)"></span>
      </div>
      <span>${title}</span>
      <span class="pill" id="sync-badge">${isAdmin ? 'Admin Edge · 2FA' : 'KV Public Snapshot'}</span>
    </div>
    <div class="controls">
      <input id="search-input" type="text" placeholder="搜索服务器 / 地区..." />
      <button type="button" class="btn" id="theme-btn">暗色</button>
    </div>
  </header>

  <main class="wrap" id="${isAdmin ? 'admin-probe-root' : 'public-probe-root'}" data-mode="${isAdmin ? 'admin-ssh-2fa' : 'public-readonly'}">
    <section class="hero">
      <div>
        <div class="muted" style="font-weight:600;letter-spacing:.06em;color:var(--success)">SYSTEM HEALTH</div>
        <div style="font-size:16px;font-weight:700;margin-top:2px">全球运行态势</div>
        <div class="health-row">
          <div class="donut">
            <svg viewBox="0 0 100 100" style="width:100%;height:100%;transform:rotate(-90deg)">
              <circle cx="50" cy="50" r="40" fill="none" stroke="var(--border)" stroke-width="10"/>
              <circle id="online-arc" cx="50" cy="50" r="40" fill="none" stroke="var(--success)" stroke-width="10" stroke-linecap="round" stroke-dasharray="251.3" stroke-dashoffset="251.3"/>
            </svg>
            <div class="donut-label"><span id="online-pct">0%</span><span class="muted" style="font-size:10px">在线率</span></div>
          </div>
          <div class="kpis">
            <div><div class="muted">服务器</div><div class="kpi-v" id="kpi-total">0</div></div>
            <div><div class="muted">在线</div><div class="kpi-v" style="color:var(--success)" id="kpi-online">0</div></div>
            <div><div class="muted">离线</div><div class="kpi-v" style="color:var(--error)" id="kpi-offline">0</div></div>
            <div style="grid-column:1 / -1;font-size:11px" class="muted" id="region-count-label">分布 0 个区域</div>
          </div>
        </div>
      </div>
      <div>
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
          <div>
            <div class="muted" style="font-weight:600;letter-spacing:.06em;color:var(--primary)">LIVE TRAFFIC</div>
            <div style="margin-top:4px;font-size:18px;font-weight:700;font-variant-numeric:tabular-nums">
              <span id="tot-up">0 B</span> <span class="muted">上传</span> · <span id="tot-down">0 B</span> <span class="muted">下载</span>
            </div>
          </div>
          <div style="text-align:right;font-variant-numeric:tabular-nums">
            <div class="muted">当前聚合速率</div>
            <div id="agg-speed" style="font-weight:600;margin-top:2px">↑ 0 B/s · ↓ 0 B/s</div>
          </div>
        </div>
        <svg id="traffic-svg" viewBox="0 0 600 84" style="width:100%;height:86px;margin-top:10px;border:1px solid var(--border);border-radius:10px;background:var(--content)"></svg>
      </div>
    </section>

    <section class="toolbar">
      <div><strong>全部服务器</strong> <span class="muted" id="node-count-label">0 台</span></div>
      <div class="controls">
        <select id="sort-select">
          <option value="default">默认排序</option>
          <option value="online">在线优先</option>
          <option value="cpu">CPU 从高到低</option>
          <option value="latency">延迟从低到高</option>
          <option value="traffic">流量使用率</option>
        </select>
        <button type="button" class="btn" id="layout-btn">列表视图</button>
      </div>
    </section>

    <section id="server-grid" class="grid"></section>
  </main>

  <div id="detail-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true">
    <div class="modal-card">
      <div class="modal-head">
        <strong id="detail-title">节点详情</strong>
        <button type="button" class="icon-btn" id="detail-close">✕</button>
      </div>
      <div class="modal-body" id="detail-body"></div>
    </div>
  </div>

  ${adminModalHtml}

  <script>
    let allNodes = [];
    let listMode = false;

    function escapeHtml(s) {
      return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }
    function fmtBytes(b) {
      if (!b || b <= 0) return '0 B';
      const u = ['B','KiB','MiB','GiB','TiB'];
      let i = 0, v = b;
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return v.toFixed(v >= 100 ? 0 : 1) + ' ' + u[i];
    }
    function fmtSpeed(bps) { return fmtBytes(bps) + '/s'; }

    document.getElementById('theme-btn').addEventListener('click', function () {
      const dark = document.documentElement.classList.toggle('dark');
      this.textContent = dark ? '浅色' : '暗色';
    });
    document.getElementById('layout-btn').addEventListener('click', function () {
      listMode = !listMode;
      document.getElementById('server-grid').classList.toggle('list-mode', listMode);
      this.textContent = listMode ? '卡片视图' : '列表视图';
    });
    document.getElementById('detail-close').addEventListener('click', function () {
      document.getElementById('detail-modal').classList.add('hidden');
    });

    ${adminScriptChunk}

    function openDetail(node) {
      document.getElementById('detail-title').textContent = node.name + ' · ' + (node.region || 'Global');
      const routes = (node.return_routes || []).map(function (r) {
        return '<span class="pill ' + (r.ok ? 'ok' : '') + '">' + escapeHtml(r.isp + ': ' + r.route) + '</span>';
      }).join(' ');
      document.getElementById('detail-body').innerHTML =
        '<div class="muted">系统：' + escapeHtml(node.os + ' · ' + node.arch) + '</div>' +
        '<div class="res-grid">' +
          '<div>CPU: <strong>' + Math.round(node.cpu_pct) + '%</strong></div>' +
          '<div>内存: <strong>' + Math.round(node.mem_pct) + '%</strong></div>' +
          '<div>磁盘: <strong>' + Math.round(node.disk_pct) + '%</strong></div>' +
          '<div>Load: <strong>' + Number(node.load_1 || 0).toFixed(2) + '</strong></div>' +
        '</div>' +
        '<div>本月流量：' + fmtBytes(node.month_used_bytes) + (node.month_limit_bytes > 0 ? ' / ' + fmtBytes(node.month_limit_bytes) : ' / 不限') + '</div>' +
        (routes ? '<div style="display:flex;flex-wrap:wrap;gap:6px">' + routes + '</div>' : '');
      document.getElementById('detail-modal').classList.remove('hidden');
    }

    function renderGrid() {
      const q = (document.getElementById('search-input').value || '').trim().toLowerCase();
      const sort = document.getElementById('sort-select').value;
      let list = allNodes.filter(function (n) {
        return !q || (n.name || '').toLowerCase().includes(q) || (n.region || '').toLowerCase().includes(q);
      });
      if (sort === 'online') list.sort((a,b) => Number(b.online) - Number(a.online));
      if (sort === 'cpu') list.sort((a,b) => (b.cpu_pct || 0) - (a.cpu_pct || 0));
      if (sort === 'traffic') {
        const ratio = (x) => x.month_limit_bytes > 0 ? x.month_used_bytes / x.month_limit_bytes : 0;
        list.sort((a,b) => ratio(b) - ratio(a));
      }
      if (sort === 'latency') {
        const avg = (x) => {
          const vals = (x.latency_targets || []).map(t => t.rtt_ms).filter(v => typeof v === 'number');
          return vals.length ? vals.reduce((s,v) => s + v, 0) / vals.length : 9999;
        };
        list.sort((a,b) => avg(a) - avg(b));
      }
      document.getElementById('node-count-label').textContent = list.length + ' 台';
      const grid = document.getElementById('server-grid');
      if (!list.length) {
        grid.innerHTML = '<div class="muted">暂无公开探针节点快照</div>';
        return;
      }
      grid.innerHTML = list.map(function (n) {
        const nets = (n.latency_targets || []).map(function (t) {
          const bars = (t.bars_1h || []).slice(-12).map(s => '<i class="' + escapeHtml(s) + '"></i>').join('');
          return '<div class="net-row"><span style="width:70px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + escapeHtml(t.name) + '</span><span class="bars12">' + bars + '</span><span style="width:46px;text-align:right;font-variant-numeric:tabular-nums">' + (t.rtt_ms == null ? '--' : Math.round(t.rtt_ms) + 'ms') + '</span></div>';
        }).join('');
        const monthUsed = Number(n.month_used_bytes || 0);
        const monthLim = Number(n.month_limit_bytes || n.traffic_limit_bytes || 0);
        const monthPct = monthLim > 0 ? Math.min(100, Math.round((monthUsed / monthLim) * 100)) : 0;
        const monthBar = '<div style="display:flex;flex-direction:column;gap:4px"><div style="display:flex;justify-content:space-between;font-size:11px"><span class="muted">本月流量</span><span style="font-variant-numeric:tabular-nums">' + fmtBytes(monthUsed) + (monthLim > 0 ? ' / ' + fmtBytes(monthLim) + ' (' + monthPct + '%)' : ' / 不限') + '</span></div><div class="bar-bg"><div class="bar-fill" style="width:' + (monthLim > 0 ? Math.max(2, monthPct) : 18) + '%;background:var(--primary)"></div></div></div>';
        return '<article class="node-card" data-node-uuid="' + escapeHtml(n.uuid) + '">' +
          '<div class="node-head"><div><strong>' + escapeHtml(n.name) + '</strong><div class="muted">' + escapeHtml((n.region || '') + ' · ' + (n.os || '') + ' ' + (n.arch || '')) + '</div></div><span class="dot ' + (n.online ? 'on' : 'off') + '"></span></div>' +
          '<div class="speeds"><div><div class="muted">↑ 上传</div><strong>' + fmtSpeed(n.net_up_bps) + '</strong></div><div><div class="muted">↓ 下载</div><strong>' + fmtSpeed(n.net_down_bps) + '</strong></div></div>' +
          '<div class="res-grid">' +
            '<div><div class="muted">CPU ' + Math.round(n.cpu_pct) + '%</div><div class="bar-bg"><div class="bar-fill" style="width:' + Math.min(100,n.cpu_pct) + '%;background:var(--primary)"></div></div></div>' +
            '<div><div class="muted">内存 ' + Math.round(n.mem_pct) + '%</div><div class="bar-bg"><div class="bar-fill" style="width:' + Math.min(100,n.mem_pct) + '%;background:var(--purple)"></div></div></div>' +
            '<div><div class="muted">存储 ' + Math.round(n.disk_pct) + '%</div><div class="bar-bg"><div class="bar-fill" style="width:' + Math.min(100,n.disk_pct) + '%;background:var(--warning)"></div></div></div>' +
            '<div><div class="muted">负载 ' + Number(n.load_1 || 0).toFixed(2) + '</div><div class="bar-bg"><div class="bar-fill" style="width:' + Math.min(100,(n.load_1 || 0)*25) + '%;background:var(--success)"></div></div></div>' +
          '</div>' +
          monthBar +
          (nets ? '<div class="net-box"><div class="muted">网络质量 · 最近 1 小时</div>' + nets + '</div>' : '') +
          renderSshControls(n) +
        '</article>';
      }).join('');
      grid.querySelectorAll('[data-node-uuid]').forEach(function (card) {
        const uuid = card.getAttribute('data-node-uuid');
        const found = list.find(x => x.uuid === uuid);
        if (found) card.addEventListener('click', () => openDetail(found));
      });
      bindSshControlEvents(grid);
    }

    function renderTrafficSvg(points) {
      const svg = document.getElementById('traffic-svg');
      if (!points || points.length < 2) {
        svg.innerHTML = '<text x="300" y="46" text-anchor="middle" fill="var(--muted)" font-size="11">等待 probe:history 快照...</text>';
        return;
      }
      const maxVal = Math.max(1, ...points.map(p => Math.max(p.up_bps || 0, p.down_bps || 0)));
      const toPath = (key) => points.map((p, i) => {
        const x = (i / (points.length - 1)) * 600;
        const y = 76 - ((p[key] || 0) / maxVal) * 64;
        return (i === 0 ? 'M' : 'L') + x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
      const toArea = (key) => toPath(key) + ' L600,82 L0,82 Z';
      svg.innerHTML =
        '<defs>' +
          '<linearGradient id="gradDown" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--primary)" stop-opacity="0.28"/><stop offset="100%" stop-color="var(--primary)" stop-opacity="0.02"/></linearGradient>' +
          '<linearGradient id="gradUp" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--success)" stop-opacity="0.22"/><stop offset="100%" stop-color="var(--success)" stop-opacity="0.02"/></linearGradient>' +
        '</defs>' +
        '<path d="' + toArea('down_bps') + '" fill="url(#gradDown)"/>' +
        '<path d="' + toArea('up_bps') + '" fill="url(#gradUp)"/>' +
        '<path d="' + toPath('down_bps') + '" fill="none" stroke="var(--primary)" stroke-width="2.2"/>' +
        '<path d="' + toPath('up_bps') + '" fill="none" stroke="var(--success)" stroke-width="2.2"/>';
    }

    document.getElementById('search-input').addEventListener('input', renderGrid);
    document.getElementById('sort-select').addEventListener('change', renderGrid);

    async function loadData() {
      try {
        const [pubRes, histRes] = await Promise.all([fetch('/api/public'), fetch('/api/records/load')]);
        const pub = await pubRes.json();
        const hist = await histRes.json();
        const nodes = (pub.live && Array.isArray(pub.live.nodes)) ? pub.live.nodes : [];
        allNodes = nodes;
        const total = nodes.length;
        const online = nodes.filter(n => n.online).length;
        const pct = total ? Math.round((online / total) * 100) : 0;
        document.getElementById('kpi-total').textContent = String(total);
        document.getElementById('kpi-online').textContent = String(online);
        document.getElementById('kpi-offline').textContent = String(total - online);
        const regions = new Set(nodes.map(n => (n.region || 'Global').trim())).size;
        const regEl = document.getElementById('region-count-label');
        if (regEl) regEl.textContent = '分布 ' + regions + ' 个区域';
        document.getElementById('online-pct').textContent = pct + '%';
        document.getElementById('online-arc').setAttribute('stroke-dashoffset', (251.3 * (1 - pct / 100)).toFixed(1));
        const totUp = nodes.reduce((s, n) => s + (n.total_up_bytes || 0), 0);
        const totDown = nodes.reduce((s, n) => s + (n.total_down_bytes || 0), 0);
        const spdUp = nodes.reduce((s, n) => s + (n.net_up_bps || 0), 0);
        const spdDown = nodes.reduce((s, n) => s + (n.net_down_bps || 0), 0);
        document.getElementById('tot-up').textContent = fmtBytes(totUp);
        document.getElementById('tot-down').textContent = fmtBytes(totDown);
        document.getElementById('agg-speed').textContent = '↑ ' + fmtSpeed(spdUp) + ' · ↓ ' + fmtSpeed(spdDown);
        renderTrafficSvg(hist.aggregate || []);
        renderGrid();
      } catch (_err) {
        document.getElementById('server-grid').innerHTML = '<div class="muted">加载 KV 快照失败</div>';
      }
    }
    loadData();
  </script>
</body>
</html>`;
}
