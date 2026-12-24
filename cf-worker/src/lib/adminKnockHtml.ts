import type { SSHNodeStatusKV } from '../types';

function escapeHtml(s: string): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(v: unknown): string {
  return JSON.stringify(v).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

export interface AdminKnockHtmlOptions {
  siteTitle: string;
  initialSshStatuses?: Record<string, SSHNodeStatusKV>;
}

/**
 * Hidden Admin SSH & Panel Access Knock page served exclusively at `/<probe_admin_uuid>`
 * (verified against isolated SSH_SECRET_KV). Never exposed on `/`, never ships `totp_secret`
 * to client JS, and reads node list from `/api/servers`.
 */
export function renderAdminKnockPageHtml(opts: AdminKnockHtmlOptions): string {
  const title = escapeHtml(opts.siteTitle || 'Lite-Plus Next');
  const sshStatusesJson = safeJsonForScript(opts.initialSshStatuses ?? {});

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${title} · 2FA 应急通道</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; min-height: 100vh; padding: 24px 16px; }
    .wrap { max-width: 960px; margin: 0 auto; }
    .hdr { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }
    .title { font-size: 18px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
    .badge { font-size: 11px; padding: 3px 10px; border-radius: 999px; background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
    .panel-card { background: linear-gradient(135deg, rgba(30, 41, 59, 0.95), rgba(15, 23, 42, 0.95)); border: 1px solid #334155; border-radius: 14px; padding: 16px 18px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; }
    .panel-info h2 { margin: 0 0 4px; font-size: 15px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
    .panel-info p { margin: 0; font-size: 12px; color: #94a3b8; line-height: 1.5; }
    .panel-btns { display: flex; gap: 8px; flex-wrap: wrap; }
    .section-title { font-size: 13px; font-weight: 600; color: #94a3b8; margin: 0 0 10px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; }
    .name { font-weight: 600; font-size: 15px; }
    .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; font-weight: 600; }
    .pill.on { background: rgba(34, 197, 94, 0.18); color: #4ade80; }
    .pill.off { background: rgba(239, 68, 68, 0.18); color: #f87171; }
    .meta { font-size: 12px; color: #94a3b8; margin-bottom: 12px; }
    .btn { width: 100%; padding: 8px 14px; border-radius: 8px; border: 1px solid #475569; background: #2563eb; color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; transition: background 0.15s; }
    .btn:hover { background: #1d4ed8; }
    .btn-inline { width: auto; }
    .btn-emerald { background: #059669; border-color: #10b981; }
    .btn-emerald:hover { background: #047857; }
    .btn-amber { background: transparent; border-color: rgba(245, 158, 11, 0.55); color: #fbbf24; }
    .btn-amber:hover { background: rgba(245, 158, 11, 0.14); }
    .modal-bg { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.72); display: none; align-items: center; justify-content: center; padding: 16px; z-index: 50; }
    .modal-bg.open { display: flex; }
    .modal { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 20px; width: 100%; max-width: 400px; }
    .field { margin-bottom: 12px; }
    .field label { display: block; font-size: 12px; color: #94a3b8; margin-bottom: 4px; }
    .field input, .field select { width: 100%; padding: 8px 10px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 13px; }
    .actions { display: flex; gap: 8px; margin-top: 14px; }
    .btn-ghost { background: transparent; border: 1px solid #475569; color: #cbd5e1; }
    .btn-ghost:hover { background: rgba(148, 163, 184, 0.12); }
    .msg { font-size: 12px; margin-top: 10px; color: #38bdf8; min-height: 18px; line-height: 1.5; }
    .msg.err { color: #f87171; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div id="admin-probe-root" class="wrap">
    <div class="hdr">
      <div class="title">${title} <span class="badge">2FA 应急通道</span></div>
      <a href="/" style="color:#93c5fd;font-size:13px;text-decoration:none">← 返回公开探针</a>
    </div>

    <div class="panel-card">
      <div class="panel-info">
        <h2>主控面板公网访问应急开关</h2>
        <p>使用管理员 6 位 TOTP 验证码，远程永久开启或关闭面板端口的公网访问（自动同步宿主机防火墙 DROP 策略）。</p>
      </div>
      <div class="panel-btns">
        <button id="btn-panel-open" class="btn btn-inline btn-emerald" type="button" onclick="openPanelModal('panel_open')">开启面板公网访问</button>
        <button id="btn-panel-close" class="btn btn-inline btn-amber" type="button" onclick="openPanelModal('panel_close')">关闭面板公网访问</button>
      </div>
    </div>

    <div class="section-title">节点 SSH 临时开关</div>
    <div id="nodes-grid" class="grid"><div style="color:#94a3b8;font-size:13px">正在加载节点...</div></div>
  </div>

  <div id="knock-modal" class="modal-bg">
    <div class="modal">
      <div style="font-weight:700;font-size:15px;margin-bottom:12px" id="m-title">SSH 临时开关</div>
      <div id="ssh-fields">
        <div class="field"><label>操作</label><select id="m-action"><option value="open">开启 SSH</option><option value="close">关闭 SSH</option></select></div>
        <div class="field"><label>放行范围</label><select id="m-scope"><option value="my_ip">仅当前来源 IP</option><option value="all">全部 IP</option></select></div>
        <div class="field"><label>有效期（秒）</label><input id="m-ttl" type="number" value="1800" min="60" max="21600" /></div>
      </div>
      <div id="panel-desc" class="meta hidden"></div>
      <div class="field"><label>6 位管理员 TOTP 验证码</label><input id="m-totp" type="text" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" /></div>
      <div class="actions">
        <button class="btn btn-ghost" type="button" onclick="closeModal()">取消</button>
        <button class="btn" type="button" onclick="submitKnock()">确认提交</button>
      </div>
      <div id="m-msg" class="msg"></div>
    </div>
  </div>
  <script>
    const INITIAL_SSH = ${sshStatusesJson};
    let modalMode = 'ssh';
    let activeUuid = '';
    let pendingPanelAction = 'panel_open';

    function openModal(uuid, name) {
      modalMode = 'ssh';
      activeUuid = uuid;
      document.getElementById('m-title').textContent = 'SSH 临时开关 · ' + name;
      document.getElementById('ssh-fields').classList.remove('hidden');
      document.getElementById('panel-desc').classList.add('hidden');
      document.getElementById('m-totp').value = '';
      const msg = document.getElementById('m-msg');
      msg.textContent = '';
      msg.className = 'msg';
      document.getElementById('knock-modal').classList.add('open');
      setTimeout(() => document.getElementById('m-totp').focus(), 50);
    }

    function openPanelModal(action) {
      modalMode = 'panel';
      pendingPanelAction = action;
      const isOpen = action === 'panel_open';
      document.getElementById('m-title').textContent = isOpen ? '永久开启面板公网访问' : '关闭面板公网访问';
      document.getElementById('ssh-fields').classList.add('hidden');
      const desc = document.getElementById('panel-desc');
      desc.textContent = isOpen
        ? '验证通过后将通知主控立即解除面板公网访问限制并移除宿主机防火墙 DROP 规则。'
        : '验证通过后将通知主控关闭面板公网直连，仅允许通过已纳管代理节点访问。';
      desc.classList.remove('hidden');
      document.getElementById('m-totp').value = '';
      const msg = document.getElementById('m-msg');
      msg.textContent = '';
      msg.className = 'msg';
      document.getElementById('knock-modal').classList.add('open');
      setTimeout(() => document.getElementById('m-totp').focus(), 50);
    }

    function closeModal() {
      document.getElementById('knock-modal').classList.remove('open');
    }

    async function submitKnock() {
      const msg = document.getElementById('m-msg');
      msg.className = 'msg';
      msg.textContent = '提交中...';
      try {
        const payload = modalMode === 'panel'
          ? {
              action: pendingPanelAction,
              totp_code: document.getElementById('m-totp').value.trim(),
            }
          : {
              node_uuid: activeUuid,
              action: document.getElementById('m-action').value,
              scope: document.getElementById('m-scope').value,
              ttl_sec: Number(document.getElementById('m-ttl').value) || 1800,
              totp_code: document.getElementById('m-totp').value.trim(),
            };
        const res = await fetch('/api/ssh/knock', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (res.ok) {
          msg.textContent = data.message || ('指令已入队 (' + (data.client_ip || '') + ')');
        } else {
          msg.className = 'msg err';
          msg.textContent = data.message || data.error || data.code || '提交失败';
        }
      } catch (e) {
        msg.className = 'msg err';
        msg.textContent = '网络请求失败';
      }
    }

    async function load() {
      const grid = document.getElementById('nodes-grid');
      try {
        const res = await fetch('/api/servers');
        const data = await res.json();
        const list = Array.isArray(data.servers) ? data.servers : [];
        if (!list.length) { grid.innerHTML = '<div style="color:#94a3b8;font-size:13px">暂无公开节点</div>'; return; }
        grid.innerHTML = list.map((s) => {
          const st = INITIAL_SSH[s.id];
          const sshTxt = st && st.open ? 'SSH 已开放' : 'SSH 默认受控';
          return '<div class="card"><div class="row"><span class="name">' + s.name + '</span><span class="pill ' + (s.is_online ? 'on' : 'off') + '">' + (s.is_online ? '在线' : '离线') + '</span></div><div class="meta">' + (s.region || '--') + ' · ' + sshTxt + '</div><button class="btn ssh-knock-btn" type="button" data-uuid="' + s.id + '" data-name="' + s.name + '">开启 / 关闭 SSH</button></div>';
        }).join('');
        grid.querySelectorAll('.ssh-knock-btn').forEach((btn) => {
          btn.addEventListener('click', () => openModal(btn.dataset.uuid || '', btn.dataset.name || ''));
        });
      } catch (e) {
        grid.innerHTML = '<div style="color:#f87171;font-size:13px">加载节点失败</div>';
      }
    }
    load();
  </script>
</body>
</html>`;
}
