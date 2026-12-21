import type { PillVariant } from '../components/ui/Pill';

export type ViewKey =
  | 'dashboard'
  | 'servers'
  | 'inbounds'
  | 'outbounds'
  | 'routes'
  | 'users'
  | 'decoy'
  | 'stats'
  | 'monitor'
  | 'notify'
  | 'billing'
  | 'firewall'
  | 'ai'
  | 'settings_cf'
  | 'cf_edge';

export interface NavItemDef {
  key: ViewKey;
  path: string;
  label: string;
  pageTitle: string;
  badgeText: string;
  badgeVariant: PillVariant;
  sidebarBadge?: string;
  sidebarBadgeVariant?: PillVariant;
  ownerWorker: string;
  apiPrefix: string;
}

export interface NavGroupDef {
  title: string;
  items: NavItemDef[];
}

// Exact locked 4-group 15-menu sidebar architecture from UI prototype & spec
export const NAV_GROUPS: NavGroupDef[] = [
  {
    title: '总览',
    items: [
      {
        key: 'dashboard',
        path: '/dashboard',
        label: '仪表盘总览',
        pageTitle: '仪表盘总览',
        badgeText: '12 列紧凑网格 · 2/1/1 日历与图表',
        badgeVariant: 'success',
        ownerWorker: 'Worker D (web/) + Worker C (ops/billing)',
        apiPrefix: '/api/v1/servers · /api/v1/billing',
      },
      {
        key: 'servers',
        path: '/servers',
        label: '服务器管理',
        pageTitle: '服务器管理 · 探针 · 流量与账单',
        badgeText: '无分组 · 24h Token 轮换',
        badgeVariant: 'success',
        ownerWorker: 'Worker C (panel/internal/ops) + Worker D (web/)',
        apiPrefix: '/api/v1/servers',
      },
    ],
  },
  {
    title: '代理与节点',
    items: [
      {
        key: 'inbounds',
        path: '/inbounds',
        label: '入站管理',
        pageTitle: '入站 · 虚拟入站 · 防火墙联动',
        badgeText: '权密分离 · 协议精准裁剪',
        badgeVariant: 'primary',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/inbounds',
      },
      {
        key: 'outbounds',
        path: '/outbounds',
        label: '出站管理',
        pageTitle: '出站管理 & 延迟测速',
        badgeText: '单跳多节点 · 204 探测',
        badgeVariant: 'primary',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/outbounds',
      },
      {
        key: 'routes',
        path: '/routes',
        label: '路由与规则',
        pageTitle: '路由规则 · GeoData · 命中测试',
        badgeText: '3 Tab · 跨内核校验',
        badgeVariant: 'success',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/routes · /api/v1/geodata',
      },
      {
        key: 'users',
        path: '/users',
        label: '用户管理',
        pageTitle: '用户管理 · 直接配额 · 在线 IP',
        badgeText: '无套餐 · 权密分离',
        badgeVariant: 'primary',
        ownerWorker: 'Worker B (panel/internal/nodemgt + sub) + Worker D (web/)',
        apiPrefix: '/api/v1/users',
      },
      {
        key: 'decoy',
        path: '/decoy',
        label: '伪装站与证书',
        pageTitle: '伪装站与证书管理（内置伪装 · Root/ACME/本地）',
        badgeText: '127.0.0.1:8443 / 8080',
        badgeVariant: 'success',
        ownerWorker: 'Worker A (agent/) + Worker B (nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/decoys · /api/v1/certs',
      },
      {
        key: 'stats',
        path: '/stats',
        label: '流量统计',
        pageTitle: '流量统计 · 节点用量 · 主域名热力图',
        badgeText: '3 级滚动聚合 · 保留 7 天',
        badgeVariant: 'primary',
        sidebarBadge: '统计',
        sidebarBadgeVariant: 'success',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/stats',
      },
    ],
  },
  {
    title: '运维与系统',
    items: [
      {
        key: 'monitor',
        path: '/monitor',
        label: '网络监控',
        pageTitle: '网络监控 · 延迟 · 回程线路配置',
        badgeText: 'zstaticcdn 深度集成',
        badgeVariant: 'primary',
        ownerWorker: 'Worker C (panel/internal/ops) + Worker D (web/)',
        apiPrefix: '/api/v1/monitor',
      },
      {
        key: 'notify',
        path: '/notify',
        label: '通知管理',
        pageTitle: '通知管理 · Telegram Bot 推送',
        badgeText: 'TG 单通道 · 4 类核心事件',
        badgeVariant: 'primary',
        sidebarBadge: 'TG',
        sidebarBadgeVariant: 'primary',
        ownerWorker: 'Worker C (panel/internal/notify) + Worker D (web/)',
        apiPrefix: '/api/v1/notify',
      },
      {
        key: 'billing',
        path: '/billing',
        label: '成本中心',
        pageTitle: '成本中心 · 费用预览与续费账单',
        badgeText: '微元实付账本 · 月末截断',
        badgeVariant: 'warning',
        ownerWorker: 'Worker C (panel/internal/billing) + Worker D (web/)',
        apiPrefix: '/api/v1/billing',
      },
      {
        key: 'firewall',
        path: '/firewall',
        label: '防火墙管理',
        pageTitle: '防火墙管理 · 入站同步 · SSH 规则',
        badgeText: 'nftables 非 root · 6s 防失联',
        badgeVariant: 'success',
        ownerWorker: 'Worker A (agent/) + Worker C (ops) + Worker D (web/)',
        apiPrefix: '/api/v1/firewall · /api/v1/protection',
      },
      {
        key: 'ai',
        path: '/ai',
        label: 'AI 控制层',
        pageTitle: 'AI 原生控制层 (MCP / CLI)',
        badgeText: 'dry_run 预演 + 分级 Token',
        badgeVariant: 'primary',
        ownerWorker: 'Phase 3 (panel/internal/ai + cmd/lite-ctl) + Worker D (web/)',
        apiPrefix: '/api/v1/tokens · /api/v1/audit-logs · /api/v1/ai',
      },
      {
        key: 'settings_cf',
        path: '/settings-cf',
        label: 'CF 凭证与订阅设置',
        pageTitle: '系统设置 · Cloudflare 凭证集成',
        badgeText: 'DNS Token 池 + KV / SSH 2FA 隔离',
        badgeVariant: 'success',
        ownerWorker: 'Worker B (panel/internal/cf) + Worker D (web/)',
        apiPrefix: '/api/v1/cf',
      },
    ],
  },
  {
    title: '边缘公开端',
    items: [
      {
        key: 'cf_edge',
        path: '/cf-edge',
        label: 'CF 探针墙 (预览)',
        pageTitle: 'Cloudflare Pages 公开探针墙 & 2FA 敲门',
        badgeText: '边缘脱敏托管',
        badgeVariant: 'warning',
        sidebarBadge: 'Edge',
        sidebarBadgeVariant: 'warning',
        ownerWorker: 'Worker D (cf-pages/ + web/)',
        apiPrefix: 'CF Pages / · /<probe_admin_uuid> · /<sub_path>/<token>',
      },
    ],
  },
];

export const ALL_NAV_ITEMS: NavItemDef[] = NAV_GROUPS.flatMap((g) => g.items);

export function findNavItemByPath(pathname: string): NavItemDef {
  const matched = ALL_NAV_ITEMS.find((item) => pathname.startsWith(item.path));
  return matched ?? ALL_NAV_ITEMS[0]!;
}
