import type { PillVariant } from '../components/ui/Pill';

export type ViewKey =
  | 'dashboard'
  | 'servers'
  | 'topology'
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

// Exact locked 4-group 15-menu sidebar architecture from UI prototype
export const NAV_GROUPS: NavGroupDef[] = [
  {
    title: '总览',
    items: [
      {
        key: 'dashboard',
        path: '/dashboard',
        label: '仪表盘总览',
        pageTitle: '仪表盘总览',
        badgeText: '全部节点在线',
        badgeVariant: 'success',
        ownerWorker: 'Worker D (web/) + Worker C (ops/billing)',
        apiPrefix: '/api/v1/servers · /api/v1/billing',
      },
      {
        key: 'servers',
        path: '/servers',
        label: '服务器管理',
        pageTitle: '服务器管理',
        badgeText: '探针 · 带宽 · 账单',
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
        key: 'topology',
        path: '/topology',
        label: '网络拓扑画布',
        pageTitle: '网络拓扑画布',
        badgeText: '无限画布 · 防火墙与路由联动',
        badgeVariant: 'primary',
        sidebarBadge: 'Canvas',
        sidebarBadgeVariant: 'primary',
        ownerWorker: 'panel/internal/nodemgt + web/src/pages/TopologyPage',
        apiPrefix: '/api/v1/topology · /api/v1/route-groups',
      },
      {
        key: 'inbounds',
        path: '/inbounds',
        label: '入站管理',
        pageTitle: '入站管理',
        badgeText: '双内核 · 虚拟入站',
        badgeVariant: 'primary',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/inbounds',
      },
      {
        key: 'outbounds',
        path: '/outbounds',
        label: '出站管理',
        pageTitle: '出站管理',
        badgeText: '多节点 · 延迟测速',
        badgeVariant: 'primary',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/outbounds',
      },
      {
        key: 'routes',
        path: '/routes',
        label: '路由与规则',
        pageTitle: '路由与规则',
        badgeText: 'GeoData · 命中测试',
        badgeVariant: 'success',
        ownerWorker: 'Worker B (panel/internal/nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/routes · /api/v1/geodata',
      },
      {
        key: 'users',
        path: '/users',
        label: '用户管理',
        pageTitle: '用户管理',
        badgeText: '配额 · 在线 IP',
        badgeVariant: 'primary',
        ownerWorker: 'Worker B (panel/internal/nodemgt + sub) + Worker D (web/)',
        apiPrefix: '/api/v1/users',
      },
      {
        key: 'decoy',
        path: '/decoy',
        label: '伪装站与证书',
        pageTitle: '伪装站与证书',
        badgeText: '内置伪装 · 根证书分发',
        badgeVariant: 'success',
        ownerWorker: 'Worker A (agent/) + Worker B (nodemgt) + Worker D (web/)',
        apiPrefix: '/api/v1/decoys · /api/v1/certs',
      },
      {
        key: 'stats',
        path: '/stats',
        label: '流量统计',
        pageTitle: '流量统计',
        badgeText: '保留 7 天 · 滚动聚合',
        badgeVariant: 'primary',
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
        pageTitle: '网络监控',
        badgeText: '时延 · 回程监测',
        badgeVariant: 'primary',
        ownerWorker: 'Worker C (panel/internal/ops) + Worker D (web/)',
        apiPrefix: '/api/v1/monitor',
      },
      {
        key: 'notify',
        path: '/notify',
        label: '通知管理',
        pageTitle: '通知管理',
        badgeText: 'Telegram 推送',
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
        pageTitle: '成本中心',
        badgeText: '费用预览 · 续费计算',
        badgeVariant: 'warning',
        ownerWorker: 'Worker C (panel/internal/billing) + Worker D (web/)',
        apiPrefix: '/api/v1/billing',
      },
      {
        key: 'firewall',
        path: '/firewall',
        label: '防火墙管理',
        pageTitle: '防火墙管理',
        badgeText: 'nftables · SSH 防护',
        badgeVariant: 'success',
        ownerWorker: 'Worker A (agent/) + Worker C (ops) + Worker D (web/)',
        apiPrefix: '/api/v1/firewall · /api/v1/protection',
      },
      {
        key: 'ai',
        path: '/ai',
        label: 'AI 控制层',
        pageTitle: 'AI 控制层',
        badgeText: 'MCP · 分级 Token',
        badgeVariant: 'primary',
        ownerWorker: 'Phase 3 (panel/internal/ai + cmd/lite-ctl) + Worker D (web/)',
        apiPrefix: '/api/v1/tokens · /api/v1/audit-logs · /api/v1/ai',
      },
      {
        key: 'settings_cf',
        path: '/settings-cf',
        label: '系统与安全设置',
        pageTitle: '系统与安全设置',
        badgeText: 'CF · 探针 · 订阅 · 安全',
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
        pageTitle: 'CF 探针墙 (预览)',
        badgeText: '边缘公开视图',
        badgeVariant: 'warning',
        sidebarBadge: 'Edge',
        sidebarBadgeVariant: 'warning',
        ownerWorker: 'Worker D (cf-worker/ + web/)',
        apiPrefix: 'CF Worker / · /<probe_admin_uuid> · /<sub_path>/<token>',
      },
    ],
  },
];

export const ALL_NAV_ITEMS: NavItemDef[] = NAV_GROUPS.flatMap((g) => g.items);

export function findNavItemByPath(pathname: string): NavItemDef {
  const matched = ALL_NAV_ITEMS.find((item) => pathname.startsWith(item.path));
  return matched ?? ALL_NAV_ITEMS[0]!;
}
