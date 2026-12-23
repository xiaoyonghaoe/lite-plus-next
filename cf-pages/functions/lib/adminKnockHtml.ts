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
 * Hidden Admin SSH Knock page served exclusively at `/<probe_admin_uuid>` (verified against SSH_SECRET_KV).
 * Never exposed on `/`, never ships `totp_secret` to client JS, and reads node list from `/api/servers`.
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
  <title>${title} · SSH 应急开关</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; min-height: 100vh; padding: 24px 16px; }
    .wrap { max-width: 960px; margin: 0 auto; }
    .hdr { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }
    .title { font-size: 18px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
    .badge { font-size: 11px; padding: 3px 10px; border-radius: 999px; background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; }
    .name { font-weight: 600; font-size: 15px; }
    .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; font-weight: 600; }
    .pill.on { background: rgba(34, 197, 94, 0.18); color: #4ade80; }
    .pill.off { background: rgba(239, 68, 68, 0.18); color: #f87171; }
    .meta { font-size: 12px; color: #94a3b8; margin-bottom: 12px; }
    .btn { width: 100%; padding: 8px 12px; border-radius: 8px; border: 1px solid #475569; background: #2563eb; color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; }
    .btn:hover { background: #1d4ed8; }
    .modal-bg { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.72); display: none; align-items: center; justify-content: center; padding: 16px; }
    .modal-bg.open { display: flex; }
    .modal { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 20px; width: 100%; max-width: 400px; }
    .field { margin-bottom: 12px; }
    .field label { display: block; font-size: 12px; color: #94a3b8; margin-bottom: 4px; }
    .field input, .field select { width: 100%; padding: 8px 10px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 13px; }
    .actions { display: flex; gap: 8px; margin-top: 14px; }
    .btn-ghost { background: transparent; border: 1px solid #475569; color: #cbd5e1; }
    .msg { font-size: 12px; margin-top: 10px; color: #38bdf8; min-height: 18px; }
  </style>
</head>
<body>
  <div id="admin-probe-root" class="wrap">
    <div class="hdr">
      <div class="title">${title} <span class="badge">SSH 2FA 应急通道</span></div>
      <a href="/" style="color:#93c5fd;font-size:13px;text-decoration:none">← 返回公开探针</a>
    </div>
    <div id="nodes-grid" class="grid"><div style="color:#94a3b8;font-size:13px">正在加载节点...</div></div>
  </div>
  <div id="knock-modal" class="modal-bg">
    <div class="modal">
      <div style="font-weight:700;font-size:15px;margin-bottom:12px">SSH 临时开关 · <span id="m-name"></span></div>
      <div class="field"><label>操作</label><select id="m-action"><option value="open">开启 SSH</option><option value="close">关闭 SSH</option></select></div>
      <div class="field"><label>放行范围</label><select id="m-scope"><option value="my_ip">仅当前来源 IP</option><option value="all">全部 IP</option></select></div>
      <div class="field"><label>有效期（秒）</label><input id="m-ttl" type="number" value="1800" min="60" max="86400" /></div>
      <div class="field"><label>6 位 TOTP 验证码</label><input id="m-totp" type="text" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" /></div>
      <div class="actions">
        <button class="btn btn-ghost" type="button" onclick="closeModal()">取消</button>
        <button class="btn" type="button" onclick="submitKnock()">确认提交</button>
      </div>
      <div id="m-msg" class="msg"></div>
    </div>
  </div>
  <script>
    const INITIAL_SSH = ${sshStatusesJson};
    let activeUuid = '';
    function openModal(uuid, name) {
      activeUuid = uuid;
      document.getElementById('m-name').textContent = name;
      document.getElementById('m-totp').value = '';
      document.getElementById('m-msg').textContent = '';
      document.getElementById('knock-modal').classList.add('open');
    }
    function closeModal() {
      document.getElementById('knock-modal').classList.remove('open');
    }
    async function submitKnock() {
      const msg = document.getElementById('m-msg');
      msg.textContent = '提交中...';
      try {
        const res = await fetch('/api/ssh/knock', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            node_uuid: activeUuid,
            action: document.getElementById('m-action').value,
            scope: document.getElementById('m-scope').value,
            ttl_sec: Number(document.getElementById('m-ttl').value) || 1800,
            totp_code: document.getElementById('m-totp').value.trim(),
          }),
        });
        const data = await res.json();
        msg.textContent = res.ok ? ('指令已入队 (' + (data.client_ip || '') + ')') : (data.error || data.code || '提交失败');
      } catch (e) {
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
