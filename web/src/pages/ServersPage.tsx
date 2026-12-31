import {
  ArrowUpCircle,
  Check,
  Copy,
  Globe,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { DatePicker } from '@/components/ui/date-picker';
import { Input, Label } from '@/components/ui/input';
import { AppSelect, type SelectOption } from '@/components/ui/select';
import { SegmentedTabs, UnderlineTabs } from '@/components/ui/tabs';
import { ApiClientError } from '../api/client';
import {
  useBatchUpgradeServersMutation,
  useCalibrateTrafficMutation,
  useDeleteServerMutation,
  useDetectServerRegionsMutation,
  useFxRates,
  useResetTrafficCalibrationMutation,
  useRotateAgentTokenMutation,
  useServerInstallCommand,
  useServers,
  useTriggerServerUpgradeMutation,
  useUpsertServerMutation,
} from '../api/endpoints';
import type { ServerItem, ServerUpgradeMode } from '../api/types';
import { EmptyState, FeedbackBanner, KpiCard, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { NumberInput } from '../components/ui/NumberInput';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import {
  addMonthsClamped,
  billingCycleDaysToMonths,
  convertMicros,
  formatMicros,
  formatYmd,
  MICROS_PER_UNIT,
  parseYmd,
} from '../lib/billing';
import { copyText, formatBytes, formatDateShort, formatSpeed } from '../lib/format';

type EditTab = 'basic' | 'traffic' | 'billing' | 'upgrade';

interface ServerDraft {
  uuid?: string;
  name: string;
  region: string;
  tags: string;
  ssh_port: number;
  dial_stack: ServerItem['dial_stack'];
  public_remark: string;
  private_remark: string;
  hidden: boolean;
  bandwidth_text: string;
  traffic_limit_gb: string;
  traffic_limit_type: ServerItem['traffic_limit_type'];
  traffic_reset_day: number;
  traffic_reset_tz: string;
  billing_price: string;
  billing_currency: string;
  billing_cycle_days: number;
  billing_expired_at: string;
  auto_renewal: boolean;
  upgrade_mode: ServerUpgradeMode;
  upgrade_auto_stage: boolean;
  upgrade_idle_seconds: number;
  upgrade_window_start: string;
  upgrade_window_end: string;
  upgrade_timezone: string;
}

const UPGRADE_MODE_OPTIONS: readonly SelectOption[] = [
  { value: 'manual', label: '点击手动升级（默认 · 最稳妥）' },
  { value: 'idle', label: '无活跃连接自动升级（空闲触发）' },
  { value: 'window', label: '维护窗口自动升级（定时）' },
  { value: 'window_idle', label: '维护窗口 + 无活跃连接自动升级' },
  { value: 'immediate', label: '主控更新后自动滚动升级（逐台）' },
];

function formatVersionLabel(ver?: string): string {
  const clean = (ver || '').trim();
  if (!clean) return '';
  return clean.startsWith('v') || clean.startsWith('V') ? clean : `v${clean}`;
}

function getUpgradeBadge(s: ServerItem): {
  label: string;
  variant: 'primary' | 'success' | 'warning' | 'error' | 'muted';
  title?: string;
} | null {
  if (!s.online) return null;
  const st = (s.upgrade_status || 'idle').toLowerCase();
  if (st === 'staging') {
    return { label: '预下载中...', variant: 'primary', title: '正在静默下载并校验新版 Agent，不影响当前连接' };
  }
  if (st === 'applying' || st === 'verifying') {
    return { label: '升级验证中...', variant: 'primary', title: '正在切换新版并执行 30s 健康自检，异常将自动回滚' };
  }
  if (st === 'rolled_back') {
    return { label: '已自动回滚', variant: 'error', title: s.upgrade_error || '新版启动异常，已自动回退到上一稳定版本' };
  }
  if (st === 'failed') {
    return { label: '升级失败', variant: 'error', title: s.upgrade_error || '升级校验或下载失败，当前业务未受影响' };
  }
  if (st === 'waiting_idle') {
    const conns = s.active_proxy_conns ?? 0;
    return {
      label: conns > 0 ? `待空闲 (${conns} 连接)` : `待空闲 (${s.idle_seconds ?? 0}s)`,
      variant: 'warning',
      title: `已预下载 ${formatVersionLabel(s.upgrade_staged_version)}，等待全部代理与中转连接归零并满足空闲阈值后自动切换`,
    };
  }
  if (st === 'staged' && s.upgrade_staged_version) {
    return {
      label: `已就绪 ${formatVersionLabel(s.upgrade_staged_version)}`,
      variant: 'success',
      title: '新版已完成 SHA256 与离线预检，可随时点击「升级」在 1~3 秒内完成切换',
    };
  }
  if (s.upgrade_available) {
    if (!s.capabilities?.self_upgrade) {
      return {
        label: '旧目录需迁移',
        variant: 'muted',
        title: '当前节点仍运行在只读 /usr/local/bin，请先执行一次 install-agent.sh --upgrade 启用非 root 面板自升级',
      };
    }
    return {
      label: `可升级 ${formatVersionLabel(s.panel_version)}`,
      variant: 'primary',
      title: `当前 ${formatVersionLabel(s.agent_version)}，主控目标版本 ${formatVersionLabel(s.panel_version)}`,
    };
  }
  return null;
}

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

const DIAL_STACK_OPTIONS: readonly SelectOption[] = [
  { value: 'ipv4', label: '仅 IPv4（默认）' },
  { value: 'prefer_ipv4', label: '优先 IPv4（失败回退 IPv6）' },
  { value: 'prefer_ipv6', label: '优先 IPv6（失败回退 IPv4）' },
  { value: 'dual', label: '双栈默认（跟随系统）' },
  { value: 'ipv6', label: '仅 IPv6' },
];

const TRAFFIC_LIMIT_TYPE_OPTIONS: readonly SelectOption[] = [
  { value: 'sum', label: '双向合计 (上行 + 下行)' },
  { value: 'max', label: '单向取大 (Max)' },
  { value: 'up', label: '仅计上行 (Up)' },
  { value: 'down', label: '仅计下行 (Down)' },
  { value: 'min', label: '单向取小 (Min)' },
];

const REGION_COUNTRY_OPTIONS: readonly SelectOption[] = [
  { value: '', label: '自动识别（按公网 IP / GeoData）' },
  { value: 'HK', label: '🇭🇰 中国香港 (HK)' },
  { value: 'TW', label: '🇹🇼 中国台湾 (TW)' },
  { value: 'JP', label: '🇯🇵 日本 (JP)' },
  { value: 'SG', label: '🇸🇬 新加坡 (SG)' },
  { value: 'KR', label: '🇰🇷 韩国 (KR)' },
  { value: 'US', label: '🇺🇸 美国 (US)' },
  { value: 'CA', label: '🇨🇦 加拿大 (CA)' },
  { value: 'GB', label: '🇬🇧 英国 (GB)' },
  { value: 'DE', label: '🇩🇪 德国 (DE)' },
  { value: 'NL', label: '🇳🇱 荷兰 (NL)' },
  { value: 'FR', label: '🇫🇷 法国 (FR)' },
  { value: 'LU', label: '🇱🇺 卢森堡 (LU)' },
  { value: 'CH', label: '🇨🇭 瑞士 (CH)' },
  { value: 'SE', label: '🇸🇪 瑞典 (SE)' },
  { value: 'FI', label: '🇫🇮 芬兰 (FI)' },
  { value: 'IT', label: '🇮🇹 意大利 (IT)' },
  { value: 'ES', label: '🇪🇸 西班牙 (ES)' },
  { value: 'PL', label: '🇵🇱 波兰 (PL)' },
  { value: 'IE', label: '🇮🇪 爱尔兰 (IE)' },
  { value: 'AU', label: '🇦🇺 澳大利亚 (AU)' },
  { value: 'MY', label: '🇲🇾 马来西亚 (MY)' },
  { value: 'TH', label: '🇹🇭 泰国 (TH)' },
  { value: 'VN', label: '🇻🇳 越南 (VN)' },
  { value: 'PH', label: '🇵🇭 菲律宾 (PH)' },
  { value: 'IN', label: '🇮🇳 印度 (IN)' },
  { value: 'RU', label: '🇷🇺 俄罗斯 (RU)' },
  { value: 'TR', label: '🇹🇷 土耳其 (TR)' },
  { value: 'AE', label: '🇦🇪 阿联酋 (AE)' },
  { value: 'BR', label: '🇧🇷 巴西 (BR)' },
  { value: 'AR', label: '🇦🇷 阿根廷 (AR)' },
  { value: 'CN', label: '🇨🇳 中国大陆 (CN)' },
];

const TRAFFIC_RESET_TZ_OPTIONS: readonly SelectOption[] = [
  { value: 'Asia/Shanghai', label: 'Asia/Shanghai · 北京 / 上海 (UTC+8)' },
  { value: 'Asia/Hong_Kong', label: 'Asia/Hong_Kong · 香港 (UTC+8)' },
  { value: 'Asia/Taipei', label: 'Asia/Taipei · 台北 (UTC+8)' },
  { value: 'Asia/Singapore', label: 'Asia/Singapore · 新加坡 (UTC+8)' },
  { value: 'Asia/Tokyo', label: 'Asia/Tokyo · 东京 (UTC+9)' },
  { value: 'Asia/Seoul', label: 'Asia/Seoul · 首尔 (UTC+9)' },
  { value: 'UTC', label: 'UTC · 协调世界时 (UTC+0)' },
  { value: 'Europe/London', label: 'Europe/London · 伦敦 (UTC+0/+1)' },
  { value: 'Europe/Berlin', label: 'Europe/Berlin · 柏林 / 法兰克福 (UTC+1/+2)' },
  { value: 'Europe/Amsterdam', label: 'Europe/Amsterdam · 阿姆斯特丹 (UTC+1/+2)' },
  { value: 'Europe/Paris', label: 'Europe/Paris · 巴黎 (UTC+1/+2)' },
  { value: 'Europe/Moscow', label: 'Europe/Moscow · 莫斯科 (UTC+3)' },
  { value: 'America/Los_Angeles', label: 'America/Los_Angeles · 美西 / 洛杉矶 (UTC-8/-7)' },
  { value: 'America/Denver', label: 'America/Denver · 美中西部 / 丹佛 (UTC-7/-6)' },
  { value: 'America/Chicago', label: 'America/Chicago · 美中 / 芝加哥 (UTC-6/-5)' },
  { value: 'America/New_York', label: 'America/New_York · 美东 / 纽约 (UTC-5/-4)' },
  { value: 'America/Toronto', label: 'America/Toronto · 多伦多 (UTC-5/-4)' },
  { value: 'Australia/Sydney', label: 'Australia/Sydney · 悉尼 (UTC+10/+11)' },
];

const BILLING_CYCLE_OPTIONS: readonly SelectOption[] = [
  { value: '30', label: '月付 (Monthly · 30 天)' },
  { value: '90', label: '季付 (Quarterly · 90 天)' },
  { value: '180', label: '半年付 (Semi-Annual · 180 天)' },
  { value: '365', label: '年付 (Annual · 365 天)' },
  { value: '730', label: '两年付 (730 天)' },
  { value: '1095', label: '三年付 (1095 天)' },
  { value: '0', label: '一次性 / 永久' },
];

const BILLING_CURRENCY_OPTIONS: readonly SelectOption[] = [
  { value: 'USD', label: 'USD ($)' },
  { value: 'CNY', label: 'CNY (¥)' },
  { value: 'EUR', label: 'EUR (€)' },
  { value: 'GBP', label: 'GBP (£)' },
  { value: 'HKD', label: 'HKD' },
  { value: 'CAD', label: 'CAD' },
];

const TRAFFIC_TYPE_LABEL: Record<ServerItem['traffic_limit_type'], string> = {
  sum: '双向',
  max: '取大',
  min: '取小',
  up: '仅上行',
  down: '仅下行',
};

function formatBillingCycleLabel(days: number): string {
  if (days <= 0) return '一次性';
  if (days >= 27 && days <= 32) return '月付';
  if (days >= 87 && days <= 95) return '季付';
  if (days >= 175 && days <= 185) return '半年付';
  if (days >= 360 && days <= 370) return '年付';
  if (days >= 720 && days <= 750) return '两年付';
  if (days >= 1080 && days <= 1150) return '三年付';
  return `${days}天`;
}

function regionBadgeText(region?: string): string {
  const raw = (region || '').trim();
  if (!raw) return '';
  if (/^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(raw)) {
    return raw;
  }
  const code = raw.slice(0, 2).toUpperCase();
  if (/^[A-Z]{2}$/.test(code)) {
    const flag = String.fromCodePoint(
      0x1f1e6 + (code.charCodeAt(0) - 65),
      0x1f1e6 + (code.charCodeAt(1) - 65),
    );
    return `${flag} ${code}`;
  }
  return raw;
}

function resourceBarColor(pct: number): string {
  if (pct >= 85) return 'var(--error)';
  if (pct >= 65) return 'var(--warning)';
  return 'var(--primary)';
}

function formatBytesToGiBInput(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0';
  const gib = bytes / 1024 ** 3;
  if (gib >= 0.01) {
    return gib.toFixed(2).replace(/\.?0+$/, '');
  }
  return gib.toFixed(4).replace(/\.?0+$/, '') || '0';
}

const EMPTY_DRAFT: ServerDraft = {
  name: '',
  region: '',
  tags: '',
  ssh_port: 22,
  dial_stack: 'ipv4',
  public_remark: '',
  private_remark: '',
  hidden: false,
  bandwidth_text: '1 Gbps',
  traffic_limit_gb: '1024',
  traffic_limit_type: 'sum',
  traffic_reset_day: 1,
  traffic_reset_tz: 'Asia/Shanghai',
  billing_price: '0',
  billing_currency: 'USD',
  billing_cycle_days: 30,
  billing_expired_at: '',
  auto_renewal: false,
  upgrade_mode: 'manual',
  upgrade_auto_stage: true,
  upgrade_idle_seconds: 180,
  upgrade_window_start: '03:00',
  upgrade_window_end: '05:00',
  upgrade_timezone: 'Asia/Shanghai',
};

function toDraft(s: ServerItem): ServerDraft {
  return {
    uuid: s.uuid,
    name: s.name ?? '',
    region: (s.region_override || '').trim().toUpperCase(),
    tags: s.tags ?? '',
    ssh_port: s.ssh_port || 22,
    dial_stack: s.dial_stack || 'ipv4',
    public_remark: s.public_remark ?? '',
    private_remark: s.private_remark ?? '',
    hidden: s.hidden,
    bandwidth_text: s.bandwidth_text ?? '',
    traffic_limit_gb:
      s.traffic_limit_bytes > 0 ? String(Math.round(s.traffic_limit_bytes / 1024 ** 3)) : '0',
    traffic_limit_type: s.traffic_limit_type,
    traffic_reset_day: s.traffic_reset_day,
    traffic_reset_tz: s.traffic_reset_tz || 'Asia/Shanghai',
    billing_price: (s.billing_price_micros / MICROS_PER_UNIT).toFixed(2),
    billing_currency: s.billing_currency || 'USD',
    billing_cycle_days: s.billing_cycle_days ?? 30,
    billing_expired_at: s.billing_expired_at ? s.billing_expired_at.slice(0, 10) : '',
    auto_renewal: s.auto_renewal,
    upgrade_mode: s.upgrade_mode || 'manual',
    upgrade_auto_stage: s.upgrade_auto_stage ?? true,
    upgrade_idle_seconds: s.upgrade_idle_seconds ?? 180,
    upgrade_window_start: s.upgrade_window_start || '03:00',
    upgrade_window_end: s.upgrade_window_end || '05:00',
    upgrade_timezone: s.upgrade_timezone || 'Asia/Shanghai',
  };
}

export function ServersPage() {
  const serversQuery = useServers();
  const fxQuery = useFxRates();
  const upsertMutation = useUpsertServerMutation();
  const deleteMutation = useDeleteServerMutation();
  const calibrateMutation = useCalibrateTrafficMutation();
  const resetCalibMutation = useResetTrafficCalibrationMutation();
  const rotateMutation = useRotateAgentTokenMutation();
  const detectRegionsMutation = useDetectServerRegionsMutation();
  const upgradeMutation = useTriggerServerUpgradeMutation();
  const batchUpgradeMutation = useBatchUpgradeServersMutation();
  const [upgradingUuid, setUpgradingUuid] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [editTab, setEditTab] = useState<EditTab>('basic');
  const [draft, setDraft] = useState<ServerDraft>(EMPTY_DRAFT);
  const [calibGb, setCalibGb] = useState('');
  const [calibInitialGb, setCalibInitialGb] = useState('');
  const [calibNote, setCalibNote] = useState('');
  const [installUuid, setInstallUuid] = useState<string | null>(null);
  const [installRawToken, setInstallRawToken] = useState<string | null>(null);
  const [installGraceUntil, setInstallGraceUntil] = useState<string | null>(null);
  const [installPlatform, setInstallPlatform] = useState<'linux' | 'docker'>('linux');
  const [installCopied, setInstallCopied] = useState(false);
  const [installCopyErr, setInstallCopyErr] = useState<string | null>(null);
  const [confirmForceRotate, setConfirmForceRotate] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const installQuery = useServerInstallCommand(installUuid, installRawToken);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const activeInstallServer = useMemo(
    () => servers.find((s) => s.uuid === installUuid) ?? null,
    [servers, installUuid],
  );
  const fxRates = useMemo(
    () => fxQuery.data?.rates ?? { USD: 1, CNY: 7.25, EUR: 0.92 },
    [fxQuery.data],
  );

  const billingCycleOptions = useMemo<SelectOption[]>(() => {
    const val = String(draft.billing_cycle_days);
    if (BILLING_CYCLE_OPTIONS.some((o) => o.value === val)) {
      return [...BILLING_CYCLE_OPTIONS];
    }
    return [...BILLING_CYCLE_OPTIONS, { value: val, label: `${draft.billing_cycle_days} 天` }];
  }, [draft.billing_cycle_days]);

  const trafficResetTzOptions = useMemo<SelectOption[]>(() => {
    if (TRAFFIC_RESET_TZ_OPTIONS.some((o) => o.value === draft.traffic_reset_tz)) {
      return [...TRAFFIC_RESET_TZ_OPTIONS];
    }
    return [
      ...TRAFFIC_RESET_TZ_OPTIONS,
      { value: draft.traffic_reset_tz, label: draft.traffic_reset_tz },
    ];
  }, [draft.traffic_reset_tz]);

  const billingCurrencyOptions = useMemo<SelectOption[]>(() => {
    const cur = draft.billing_currency.toUpperCase();
    if (BILLING_CURRENCY_OPTIONS.some((o) => o.value === cur)) {
      return [...BILLING_CURRENCY_OPTIONS];
    }
    return [...BILLING_CURRENCY_OPTIONS, { value: cur, label: cur }];
  }, [draft.billing_currency]);

  const editingServer = useMemo(
    () => (draft.uuid ? servers.find((s) => s.uuid === draft.uuid) ?? null : null),
    [servers, draft.uuid],
  );

  const regionCountryOptions = useMemo<SelectOption[]>(() => {
    const autoLabel = editingServer?.region
      ? `自动识别（当前：${editingServer.region}）`
      : '自动识别（按公网 IP / GeoData）';
    const base: SelectOption[] = [
      { value: '', label: autoLabel },
      ...REGION_COUNTRY_OPTIONS.slice(1),
    ];
    const cur = draft.region.trim().toUpperCase();
    if (cur && !base.some((o) => o.value === cur)) {
      base.push({ value: cur, label: `🌐 ${cur}` });
    }
    return base;
  }, [draft.region, editingServer?.region]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return servers;
    return servers.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.ipv4.toLowerCase().includes(q) ||
        s.ipv6.toLowerCase().includes(q) ||
        s.region.toLowerCase().includes(q) ||
        s.region_override.toLowerCase().includes(q) ||
        s.public_remark.toLowerCase().includes(q),
    );
  }, [servers, search]);

  const onlineCount = servers.filter((s) => s.online).length;
  const upgradableServers = useMemo(
    () => servers.filter((s) => s.online && s.upgrade_available && s.capabilities?.self_upgrade),
    [servers],
  );
  const totalMonthBytes = servers.reduce((acc, s) => acc + (s.month_used_bytes ?? 0), 0);
  const monthlyBillCnyMicros = useMemo(
    () =>
      servers.reduce((acc, s) => {
        if (!s.billing_cycle_days || s.billing_cycle_days <= 0) return acc;
        const months = Math.max(1, billingCycleDaysToMonths(s.billing_cycle_days));
        const perMonthMicros = Math.round(s.billing_price_micros / months);
        return acc + convertMicros(perMonthMicros, s.billing_currency || 'USD', 'CNY', fxRates);
      }, 0),
    [servers, fxRates],
  );

  const openNew = () => {
    setDraft(EMPTY_DRAFT);
    setEditTab('basic');
    setCalibGb('');
    setCalibInitialGb('');
    setCalibNote('');
    setEditOpen(true);
  };

  const openEdit = (srv: ServerItem) => {
    setDraft(toDraft(srv));
    setEditTab('basic');
    const initialGb = formatBytesToGiBInput(srv.month_used_bytes);
    setCalibGb(initialGb);
    setCalibInitialGb(initialGb);
    setCalibNote('');
    setEditOpen(true);
  };

  const extendDraftExpire = (monthsToAdd: number) => {
    const now = new Date();
    const base =
      (draft.billing_expired_at ? parseYmd(draft.billing_expired_at) : null) ?? {
        year: now.getFullYear(),
        month: now.getMonth() + 1,
        day: now.getDate(),
      };
    const next = addMonthsClamped(base, monthsToAdd);
    setDraft((prev) => ({ ...prev, billing_expired_at: formatYmd(next) }));
  };

  const handleSave = async () => {
    setErrorState(null);
    setNotice(null);
    const limitGb = Number(draft.traffic_limit_gb);
    const priceNum = Number(draft.billing_price);
    const trimmedCalib = calibGb.trim();
    const shouldCalibrate =
      Boolean(draft.uuid) && trimmedCalib !== '' && trimmedCalib !== calibInitialGb.trim();
    const targetCalibGb = shouldCalibrate ? Number(trimmedCalib) : NaN;
    if (shouldCalibrate && (!Number.isFinite(targetCalibGb) || targetCalibGb < 0)) {
      setErrorState(new Error('请输入有效的非负已用流量数值（GiB）'));
      return;
    }

    try {
      const saved = await upsertMutation.mutateAsync({
        uuid: draft.uuid,
        name: draft.name.trim(),
        region_override: draft.region.trim(),
        tags: draft.tags.trim(),
        ssh_port: Math.max(1, Math.min(65535, Math.floor(draft.ssh_port || 22))),
        dial_stack: draft.dial_stack,
        public_remark: draft.public_remark,
        private_remark: draft.private_remark,
        hidden: draft.hidden,
        bandwidth_text: draft.bandwidth_text.trim(),
        traffic_limit_bytes:
          Number.isFinite(limitGb) && limitGb > 0 ? Math.round(limitGb * 1024 ** 3) : 0,
        traffic_limit_type: draft.traffic_limit_type,
        traffic_reset_day: Math.max(0, Math.min(31, Math.floor(draft.traffic_reset_day))),
        traffic_reset_time: '00:00:00',
        traffic_reset_tz: draft.traffic_reset_tz.trim() || 'Asia/Shanghai',
        billing_price_micros:
          Number.isFinite(priceNum) && priceNum > 0 ? Math.round(priceNum * MICROS_PER_UNIT) : 0,
        billing_currency: draft.billing_currency.toUpperCase(),
        billing_cycle_days: Math.max(0, Math.floor(draft.billing_cycle_days)),
        billing_expired_at: draft.billing_expired_at
          ? `${draft.billing_expired_at}T00:00:00Z`
          : draft.uuid
            ? ''
            : null,
        auto_renewal: draft.auto_renewal,
        upgrade_mode: draft.upgrade_mode,
        upgrade_auto_stage: draft.upgrade_auto_stage,
        upgrade_idle_seconds: Math.max(30, Math.min(3600, Math.floor(draft.upgrade_idle_seconds || 180))),
        upgrade_window_start: draft.upgrade_window_start.trim() || '03:00',
        upgrade_window_end: draft.upgrade_window_end.trim() || '05:00',
        upgrade_timezone: draft.upgrade_timezone.trim() || 'Asia/Shanghai',
      });

      if (shouldCalibrate && draft.uuid) {
        await calibrateMutation.mutateAsync({
          uuid: draft.uuid,
          target_bytes: Math.round(targetCalibGb * 1024 ** 3),
          note: calibNote.trim() || '面板人工校准',
        });
      }

      setEditOpen(false);
      if (!draft.uuid && saved.uuid) {
        setInstallUuid(saved.uuid);
        setConfirmForceRotate(false);
        setInstallRawToken(saved.agent_token ?? null);
        setInstallGraceUntil(saved.previous_token_expires_at ?? null);
        setNotice(`服务器「${draft.name}」已创建，已携带一次性 Agent Token 打开部署命令`);
      } else if (shouldCalibrate) {
        setNotice(`服务器「${draft.name}」已更新，并已保存流量校准`);
      } else {
        setNotice(`服务器「${draft.name}」已更新`);
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleResetCalibration = async () => {
    if (!draft.uuid) return;
    setErrorState(null);
    setNotice(null);
    try {
      const res = await resetCalibMutation.mutateAsync(draft.uuid);
      const restoredGb = formatBytesToGiBInput(res.effective_bytes);
      setCalibGb(restoredGb);
      setCalibInitialGb(restoredGb);
      setCalibNote('');
      setNotice('已清除本周期人工校准差额，恢复原始计量数据');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleDelete = async (srv: ServerItem) => {
    if (
      !(await confirmAction({
        title: '删除服务器',
        description: `确认删除服务器「${srv.name}」？关联入站、监控与防护配置将级联清理。`,
        confirmText: '确认删除',
      }))
    ) {
      return;
    }
    setErrorState(null);
    try {
      await deleteMutation.mutateAsync(srv.uuid);
      setNotice(`服务器「${srv.name}」已删除`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTriggerUpgrade = async (
    srv: ServerItem,
    action: 'stage' | 'apply' | 'cancel',
    force = false,
  ) => {
    setErrorState(null);
    setNotice(null);
    if (action === 'apply') {
      const conns = srv.active_proxy_conns ?? 0;
      const targetTxt = formatVersionLabel(srv.panel_version || srv.upgrade_staged_version);
      const ok = await confirmAction({
        title: `升级节点 Agent · ${srv.name}`,
        description:
          conns > 0
            ? `当前节点有 ${conns} 条活跃代理/中转连接。确认立即切换至 ${targetTxt} 并重启 Agent（预计中断 1~3 秒，启动失败将自动回滚并推送 Telegram 通知）？`
            : `确认将节点「${srv.name}」切换至 ${targetTxt}（当前无活跃连接，预计耗时 1~3 秒，异常自动回滚）？`,
        confirmText: '确认立即升级',
      });
      if (!ok) return;
    }
    setUpgradingUuid(srv.uuid);
    try {
      const res = await upgradeMutation.mutateAsync({
        uuid: srv.uuid,
        action,
        force,
      });
      if (res.ack.ok) {
        setNotice(`节点「${srv.name}」：${res.ack.detail || '升级指令已受理'}`);
      } else {
        setErrorState(new Error(res.ack.detail || '节点拒绝升级指令'));
      }
    } catch (err) {
      setErrorState(err);
    } finally {
      setUpgradingUuid(null);
    }
  };

  const handleBatchStageAll = async () => {
    if (upgradableServers.length === 0) return;
    setErrorState(null);
    setNotice(null);
    try {
      const res = await batchUpgradeMutation.mutateAsync({
        uuids: upgradableServers.map((s) => s.uuid),
        action: 'stage',
      });
      const okCount = res.items.filter((i) => i.ok).length;
      setNotice(`批量静默预下载完成：${okCount}/${res.items.length} 台节点已校验就绪（零中断）`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRotateToken = async (force = false) => {
    if (!installUuid) return;
    setErrorState(null);
    try {
      const res = await rotateMutation.mutateAsync(
        force ? { uuid: installUuid, force: true } : installUuid,
      );
      setConfirmForceRotate(false);
      setInstallRawToken(res.agent_token ?? null);
      setInstallGraceUntil(res.previous_token_expires_at ?? null);
      setNotice(
        force || res.replaced_grace
          ? '已强制重签 Agent Token：上一轮 Token 已转为新的 24 小时宽限 Token，更早的旧 Token 已立即失效'
          : '已轮换 Agent Token：旧 Token 自动进入 24 小时宽限期，下方命令已自动填入新一次性明文 Token',
      );
    } catch (err) {
      if (!force && err instanceof ApiClientError && (err.status === 409 || err.code === 'CONFLICT')) {
        setConfirmForceRotate(true);
        return;
      }
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold">
            服务器管理 · 探针接入 · SSH 端口 · 带宽流量 · 账单到期
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            统一录入各 VPS 的 SSH 端口（联动防火墙 SSH 规则）、带宽、月流量配额与重置时刻、到期时间与账单周期（联动成本中心）
          </p>
        </div>
        <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-2 text-xs shrink-0">
          <div className="relative w-full sm:w-56">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索服务器名称 / IP..."
              className="pl-8 bg-card"
            />
          </div>
          <div className="grid grid-cols-2 sm:flex items-center gap-2">
            {upgradableServers.length > 0 && (
              <Button
                variant="outline"
                className="w-full sm:w-auto justify-center border-primary/40 text-primary hover:bg-primary/10"
                disabled={batchUpgradeMutation.isPending}
                onClick={() => void handleBatchStageAll()}
                title="后台静默预下载并校验新版 Agent（零业务中断）"
              >
                <ArrowUpCircle
                  className={`h-3.5 w-3.5 shrink-0 ${batchUpgradeMutation.isPending ? 'animate-pulse' : ''}`}
                />
                <span>
                  {batchUpgradeMutation.isPending
                    ? '预下载中...'
                    : `预下载新版 (${upgradableServers.length})`}
                </span>
              </Button>
            )}
            <Button
              variant="outline"
              className="w-full sm:w-auto justify-center"
              disabled={detectRegionsMutation.isPending || servers.length === 0}
              onClick={() => {
                setErrorState(null);
                detectRegionsMutation.mutate(undefined, {
                  onSuccess: (res) => {
                    const total = Object.keys(res.results ?? {}).length;
                    setNotice(`国家自动识别完成：匹配 ${total} 台服务器（更新 ${res.updated} 台）`);
                  },
                  onError: (err) => setErrorState(err),
                });
              }}
            >
              <Globe
                className={`h-3.5 w-3.5 shrink-0 ${detectRegionsMutation.isPending ? 'animate-spin' : ''}`}
              />
              <span>{detectRegionsMutation.isPending ? '识别中...' : '自动识别国家'}</span>
            </Button>
            <Button onClick={openNew} className="w-full sm:w-auto justify-center">
              <Plus className="h-3.5 w-3.5 shrink-0" />
              <span>添加服务器</span>
            </Button>
          </div>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || serversQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* Top 3 Compact KPIs */}
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 sm:gap-3 text-xs">
        <KpiCard
          label="服务器总数 / 在线"
          value={
            <span>
              {servers.length}{' '}
              <span className="text-xs font-normal text-[var(--success)]">/ {onlineCount} 在线</span>
            </span>
          }
        />
        <KpiCard label="本月全网总流量" value={formatBytes(totalMonthBytes)} />
        <div className="col-span-2 sm:col-span-1">
          <KpiCard
            label="月度账单折合"
            value={formatMicros(monthlyBillCnyMicros, 'CNY')}
            accent="primary"
          />
        </div>
      </div>

      {/* Strict 5-Column Server Table (Desktop) + Native Mobile Server Cards */}
      {serversQuery.isLoading ? (
        <LoadingBar text="正在加载服务器列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="暂无服务器"
          description="点击「添加服务器」生成非 root lite-agent 探针安装命令"
          action={
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              <span>添加服务器</span>
            </Button>
          }
        />
      ) : (
        <>
          <Card className="hidden md:block overflow-hidden">
            <Table className="min-w-[740px]">
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="px-4">服务器</TableHead>
                  <TableHead className="px-4">状态 / 负载</TableHead>
                  <TableHead className="px-4">带宽 / 月流量</TableHead>
                  <TableHead className="px-4">到期 / 账单</TableHead>
                  <TableHead className="px-4 text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((s) => {
                  const used = s.month_used_bytes ?? 0;
                  const effLimit = s.traffic_limit_bytes > 0 ? s.traffic_limit_bytes : 0;
                  const pct =
                    effLimit > 0 ? Math.min(100, Math.round((used / effLimit) * 100)) : 0;
                  const barColor = resourceBarColor(pct);
                  const resetTxt =
                    s.traffic_reset_day > 0 ? `每月 ${s.traffic_reset_day} 日重置` : '不重置';
                  const regionText = s.region_override || s.region;
                  const upgradeBadge = getUpgradeBadge(s);
                  const canQuickUpgrade = Boolean(
                    s.online && s.upgrade_available && s.capabilities?.self_upgrade,
                  );
                  const isWaitingIdle = s.upgrade_status === 'waiting_idle';
                  const isBusyUpgrade =
                    upgradingUuid === s.uuid ||
                    s.upgrade_status === 'staging' ||
                    s.upgrade_status === 'applying' ||
                    s.upgrade_status === 'verifying';

                  const ramDetail =
                    (s.mem_total_bytes ?? 0) > 0
                      ? `RAM ${formatBytes(s.mem_used_bytes ?? 0)}/${formatBytes(s.mem_total_bytes ?? 0)}`
                      : null;
                  const diskDetail =
                    (s.disk_total_bytes ?? 0) > 0
                      ? `盘 ${formatBytes(s.disk_used_bytes ?? 0)}/${formatBytes(s.disk_total_bytes ?? 0)}`
                      : null;
                  const loadDetail = [
                    ramDetail,
                    diskDetail,
                    `Load ${(s.load_1 ?? 0).toFixed(2)}`,
                    (s.avg_latency_ms ?? 0) > 0
                      ? `延迟 ${(s.avg_latency_ms ?? 0).toFixed(1)}ms`
                      : null,
                  ]
                    .filter(Boolean)
                    .join(' · ');

                  return (
                    <TableRow key={s.uuid}>
                      <TableCell className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-medium">
                            {regionText ? `${regionText} ` : ''}
                            {s.name}
                          </span>
                          {s.agent_version && (
                            <span className="text-[10px] font-mono text-muted-foreground">
                              {formatVersionLabel(s.agent_version)}
                            </span>
                          )}
                          {upgradeBadge && (
                            <span title={upgradeBadge.title} className="inline-flex">
                              <Pill
                                variant={upgradeBadge.variant}
                                className="text-[10px] px-1.5 py-0"
                              >
                                {upgradeBadge.label}
                              </Pill>
                            </span>
                          )}
                          {s.hidden && (
                            <Pill variant="warning" className="text-[10px] px-1.5 py-0">
                              隐藏
                            </Pill>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-muted-foreground mt-0.5">
                          {s.ipv4 || '待探针上报'}
                          {s.ipv6 ? ` · ${s.ipv6}` : ''}
                        </div>
                      </TableCell>

                      <TableCell className="py-3 px-4 whitespace-nowrap" title={loadDetail}>
                        <div className="flex items-center gap-1.5 tabular-nums">
                          <span
                            className={`w-2 h-2 rounded-full ${
                              s.online ? 'bg-[var(--success)]' : 'bg-muted-foreground/50'
                            }`}
                          />
                          <span
                            className={
                              s.online
                                ? 'text-[var(--success)] font-medium'
                                : 'text-muted-foreground'
                            }
                          >
                            {s.online ? '在线' : '待接入'}
                          </span>
                          {s.online && (
                            <span className="text-[11px] text-muted-foreground">
                              · Load {(s.load_1 ?? 0).toFixed(2)}
                              {(s.avg_latency_ms ?? 0) > 0
                                ? ` · ${(s.avg_latency_ms ?? 0).toFixed(1)}ms`
                                : ''}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-muted-foreground tabular-nums mt-0.5">
                          CPU {(s.cpu_pct ?? 0).toFixed(1)}% · 内存 {Math.round(s.mem_pct ?? 0)}%
                          {(s.disk_pct ?? 0) > 0 ? ` · 磁盘 ${Math.round(s.disk_pct ?? 0)}%` : ''}
                        </div>
                      </TableCell>

                      <TableCell className="py-3 px-4 min-w-[200px]">
                        <div className="flex items-center justify-between gap-2 tabular-nums">
                          <span>
                            {formatBytes(used)} / {effLimit > 0 ? formatBytes(effLimit) : '不限'}
                          </span>
                          <span className="text-[11px] font-mono text-muted-foreground">
                            {s.bandwidth_text || '--'}
                          </span>
                        </div>
                        <div className="h-1.5 rounded-full bg-muted overflow-hidden mt-1.5">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${effLimit > 0 ? pct : used > 0 ? 12 : 0}%`,
                              background: barColor,
                            }}
                          />
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground tabular-nums mt-1">
                          <span>
                            {resetTxt} · {TRAFFIC_TYPE_LABEL[s.traffic_limit_type] ?? '双向'}
                          </span>
                          {s.online && (
                            <span className="whitespace-nowrap">
                              ↑ {formatSpeed(s.net_up_bps ?? 0)} · ↓ {formatSpeed(s.net_down_bps ?? 0)}
                            </span>
                          )}
                        </div>
                      </TableCell>

                      <TableCell className="py-3 px-4 whitespace-nowrap">
                        <div className="tabular-nums font-medium flex items-center gap-1.5">
                          <span>{formatDateShort(s.billing_expired_at)}</span>
                          {s.auto_renewal && (
                            <Pill variant="success" className="text-[10px] px-1.5 py-0">
                              自动续
                            </Pill>
                          )}
                        </div>
                        <div className="text-[11px] text-muted-foreground tabular-nums mt-0.5">
                          {s.billing_price_micros > 0
                            ? `${formatMicros(s.billing_price_micros, s.billing_currency)} / ${formatBillingCycleLabel(s.billing_cycle_days)}`
                            : '未设置价格'}
                        </div>
                      </TableCell>

                      <TableCell className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {canQuickUpgrade && (
                            <Button
                              variant="outline"
                              size="xs"
                              disabled={isBusyUpgrade}
                              className="border-primary/40 text-primary hover:bg-primary/10"
                              title={`点击立即升级至 ${formatVersionLabel(s.panel_version)}`}
                              onClick={() => void handleTriggerUpgrade(s, 'apply', true)}
                            >
                              <ArrowUpCircle className="h-3 w-3" />
                              <span>{isBusyUpgrade ? '处理中' : '升级'}</span>
                            </Button>
                          )}
                          {isWaitingIdle && (
                            <Button
                              variant="ghost"
                              size="xs"
                              disabled={upgradingUuid === s.uuid}
                              title="取消待空闲自动升级"
                              onClick={() => void handleTriggerUpgrade(s, 'cancel')}
                            >
                              <XCircle className="h-3 w-3" />
                            </Button>
                          )}
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setInstallUuid(s.uuid);
                              setInstallRawToken(null);
                              setInstallGraceUntil(s.previous_token_expires_at ?? null);
                              setConfirmForceRotate(false);
                            }}
                          >
                            <Terminal className="h-3 w-3" />
                            <span>部署</span>
                          </Button>
                          <Button variant="outline" size="xs" onClick={() => openEdit(s)}>
                            <Pencil className="h-3 w-3" />
                            <span>编辑</span>
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() => void handleDelete(s)}
                            className="text-[var(--error)] hover:text-[var(--error)] hover:bg-destructive/10"
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>删除</span>
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </Card>

          <div className="md:hidden space-y-2.5">
            {filtered.map((s) => {
              const used = s.month_used_bytes ?? 0;
              const effLimit = s.traffic_limit_bytes > 0 ? s.traffic_limit_bytes : 0;
              const pct = effLimit > 0 ? Math.min(100, Math.round((used / effLimit) * 100)) : 0;
              const barColor = resourceBarColor(pct);
              const resetTxt =
                s.traffic_reset_day > 0 ? `每月 ${s.traffic_reset_day} 日重置` : '不重置';
              const regionDisplay = regionBadgeText(s.region_override || s.region);
              const upgradeBadge = getUpgradeBadge(s);
              const canQuickUpgrade = Boolean(
                s.online && s.upgrade_available && s.capabilities?.self_upgrade,
              );
              const isBusyUpgrade =
                upgradingUuid === s.uuid ||
                s.upgrade_status === 'staging' ||
                s.upgrade_status === 'applying' ||
                s.upgrade_status === 'verifying';
              const cpuPct = Math.min(100, Math.max(0, s.cpu_pct ?? 0));
              const memPct = Math.min(100, Math.max(0, Math.round(s.mem_pct ?? 0)));
              const diskPct = Math.min(100, Math.max(0, Math.round(s.disk_pct ?? 0)));

              return (
                <Card key={s.uuid} className="p-3.5 space-y-3">
                  {/* Card Header: Status Dot + Region + Name + IP + Expiry/Cost */}
                  <div className="flex items-start justify-between gap-2.5">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            s.online ? 'bg-[var(--success)]' : 'bg-muted-foreground/50'
                          }`}
                          title={s.online ? '在线' : '待接入'}
                        />
                        {regionDisplay && (
                          <span className="text-[11px] font-medium text-muted-foreground shrink-0">
                            {regionDisplay}
                          </span>
                        )}
                        <span className="font-semibold text-[13px] text-foreground truncate">
                          {s.name}
                        </span>
                        {s.agent_version && (
                          <span className="text-[10px] font-mono text-muted-foreground">
                            {formatVersionLabel(s.agent_version)}
                          </span>
                        )}
                        {upgradeBadge && (
                          <span title={upgradeBadge.title} className="inline-flex">
                            <Pill
                              variant={upgradeBadge.variant}
                              className="text-[10px] px-1.5 py-0"
                            >
                              {upgradeBadge.label}
                            </Pill>
                          </span>
                        )}
                        {s.hidden && (
                          <Pill variant="warning" className="text-[10px] px-1.5 py-0">
                            隐藏
                          </Pill>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-muted-foreground mt-0.5 break-all">
                        {s.ipv4 || '待探针上报'}
                        {s.ipv6 ? ` · ${s.ipv6}` : ''}
                      </div>
                    </div>
                    <div className="shrink-0 text-right space-y-0.5 tabular-nums">
                      <div className="flex items-center justify-end gap-1">
                        <Pill
                          variant={s.auto_renewal ? 'success' : 'muted'}
                          className="text-[10px] px-1.5 py-0"
                        >
                          {formatDateShort(s.billing_expired_at)}
                        </Pill>
                      </div>
                      <div className="text-[10px] text-muted-foreground">
                        {s.billing_price_micros > 0
                          ? `${formatMicros(s.billing_price_micros, s.billing_currency)}/${formatBillingCycleLabel(s.billing_cycle_days)}`
                          : '未设价格'}
                      </div>
                    </div>
                  </div>

                  {/* Resource Bars (3-col CPU / RAM / Disk) + Live Speed */}
                  <div className="p-2.5 rounded-lg bg-muted/40 border border-border/80 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-[11px] tabular-nums">
                      <span
                        className={
                          s.online
                            ? 'text-[var(--success)] font-medium'
                            : 'text-muted-foreground'
                        }
                      >
                        {s.online ? '在线' : '待接入'}
                        {s.online && (
                          <span className="text-muted-foreground font-normal">
                            {' · '}Load {(s.load_1 ?? 0).toFixed(2)}
                            {(s.avg_latency_ms ?? 0) > 0
                              ? ` · ${(s.avg_latency_ms ?? 0).toFixed(1)}ms`
                              : ''}
                          </span>
                        )}
                      </span>
                      {s.online && (
                        <span className="font-mono text-[10px] text-muted-foreground">
                          ↑ {formatSpeed(s.net_up_bps ?? 0)} · ↓ {formatSpeed(s.net_down_bps ?? 0)}
                        </span>
                      )}
                    </div>

                    <div className="grid grid-cols-3 gap-2 tabular-nums">
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="text-muted-foreground">CPU</span>
                          <span className="font-medium">{cpuPct.toFixed(0)}%</span>
                        </div>
                        <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full transition-all"
                            style={{
                              width: `${cpuPct}%`,
                              background: resourceBarColor(cpuPct),
                            }}
                          />
                        </div>
                      </div>
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="text-muted-foreground">内存</span>
                          <span className="font-medium">{memPct}%</span>
                        </div>
                        <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full transition-all"
                            style={{
                              width: `${memPct}%`,
                              background: resourceBarColor(memPct),
                            }}
                          />
                        </div>
                      </div>
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="text-muted-foreground">磁盘</span>
                          <span className="font-medium">{diskPct}%</span>
                        </div>
                        <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full transition-all"
                            style={{
                              width: `${diskPct}%`,
                              background: resourceBarColor(diskPct),
                            }}
                          />
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Traffic Quota Bar */}
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px] tabular-nums">
                      <span className="font-medium text-foreground">
                        {formatBytes(used)} / {effLimit > 0 ? formatBytes(effLimit) : '不限'}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Pill variant="muted" className="text-[10px] px-1.5 py-0">
                          {TRAFFIC_TYPE_LABEL[s.traffic_limit_type] ?? '双向'}
                        </Pill>
                        {s.bandwidth_text && (
                          <span className="font-mono text-[10px] text-muted-foreground">
                            {s.bandwidth_text}
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${effLimit > 0 ? pct : used > 0 ? 12 : 0}%`,
                          background: barColor,
                        }}
                      />
                    </div>
                    <div className="flex items-center justify-between text-[10px] text-muted-foreground tabular-nums">
                      <span>{resetTxt}</span>
                      <span>{effLimit > 0 ? `${pct}%` : '不限量'}</span>
                    </div>
                  </div>

                  {/* Thumb-Friendly Footer Action Bar */}
                  <div className="space-y-2 pt-2.5 border-t border-border/70">
                    {canQuickUpgrade && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={isBusyUpgrade}
                        className="h-8 w-full justify-center px-2 text-xs border-primary/40 text-primary hover:bg-primary/10"
                        onClick={() => void handleTriggerUpgrade(s, 'apply', true)}
                      >
                        <ArrowUpCircle className="h-3.5 w-3.5 shrink-0" />
                        <span>
                          {isBusyUpgrade
                            ? '正在升级...'
                            : `立即升级 Agent → ${formatVersionLabel(s.panel_version)}`}
                        </span>
                      </Button>
                    )}
                    <div className="grid grid-cols-3 gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 w-full justify-center px-2 text-xs"
                        onClick={() => {
                          setInstallUuid(s.uuid);
                          setInstallRawToken(null);
                          setInstallGraceUntil(s.previous_token_expires_at ?? null);
                          setConfirmForceRotate(false);
                        }}
                      >
                        <Terminal className="h-3.5 w-3.5 shrink-0" />
                        <span>部署命令</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 w-full justify-center px-2 text-xs"
                        onClick={() => openEdit(s)}
                      >
                        <Pencil className="h-3.5 w-3.5 shrink-0" />
                        <span>编辑</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 w-full justify-center px-2 text-xs border-destructive/30 text-[var(--error)] hover:text-[var(--error)] hover:bg-destructive/10"
                        onClick={() => void handleDelete(s)}
                      >
                        <Trash2 className="h-3.5 w-3.5 shrink-0" />
                        <span>删除</span>
                      </Button>
                    </div>
                  </div>
                </Card>
              );
            })}
          </div>
        </>
      )}

      {/* Fixed-Height 3-Tab Server Edit Modal (.modal-lg) */}
      <Modal
        open={editOpen}
        size="lg"
        title={draft.uuid ? `编辑服务器 · ${draft.name}` : '添加新服务器'}
        subtitle="SSH 端口自动同步至「防火墙管理 → SSH 开放规则」· 账单周期自动同步至「成本中心」"
        onClose={() => setEditOpen(false)}
        tabs={
          <UnderlineTabs
            value={editTab}
            onValueChange={setEditTab}
            tabs={[
              { key: 'basic', label: '基础与 SSH 端口' },
              { key: 'traffic', label: '带宽与流量重置' },
              { key: 'billing', label: '到期时间与账单周期' },
              { key: 'upgrade', label: 'Agent 升级策略' },
            ]}
          />
        }
        footer={
          <>
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              取消
            </Button>
            <Button
              disabled={upsertMutation.isPending || calibrateMutation.isPending || !draft.name.trim()}
              onClick={() => void handleSave()}
            >
              {upsertMutation.isPending || calibrateMutation.isPending ? '保存中...' : '保存服务器信息'}
            </Button>
          </>
        }
      >
        {editTab === 'basic' && (
          <div className="space-y-3.5">
            <div className="p-3.5 sm:p-4 rounded-xl border border-border bg-muted/35 space-y-3">
              <div className="font-semibold">服务器标识与 SSH 端口</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">服务器名称 *</Label>
                  <Input
                    type="text"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    placeholder="如：美国 -p"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">国家 / 地区</Label>
                  <AppSelect
                    value={draft.region}
                    onValueChange={(v) => setDraft({ ...draft, region: v })}
                    options={regionCountryOptions}
                    ariaLabel="国家或地区"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">SSH 端口（手动登记）</Label>
                  <NumberInput
                    min={1}
                    max={65535}
                    value={draft.ssh_port}
                    onChange={(v) => setDraft({ ...draft, ssh_port: v })}
                    className={`${NUMBER_INPUT_CLASS} font-mono tabular-nums`}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">出站 IP 栈策略</Label>
                  <AppSelect
                    value={draft.dial_stack}
                    onValueChange={(v) =>
                      setDraft({ ...draft, dial_stack: v as ServerItem['dial_stack'] })
                    }
                    options={DIAL_STACK_OPTIONS}
                    ariaLabel="出站 IP 栈策略"
                  />
                </div>
              </div>
              <div className="text-[11px] text-muted-foreground">
                保存后自动同步至「防火墙管理 → SSH 开放规则」；新添加并部署探针的服务器默认
                <strong>关闭</strong> SSH 白名单收紧，防失联。
              </div>
            </div>

            <div className="p-3.5 sm:p-4 rounded-xl border border-border bg-muted/35 space-y-3">
              <div className="font-semibold">标签与公开脱敏备注</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">标签（分号分隔）</Label>
                  <Input
                    type="text"
                    value={draft.tags}
                    onChange={(e) => setDraft({ ...draft, tags: e.target.value })}
                    placeholder="CN2;中转"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">公开备注（展示于 CF 探针墙）</Label>
                  <Input
                    type="text"
                    value={draft.public_remark}
                    onChange={(e) => setDraft({ ...draft, public_remark: e.target.value })}
                    placeholder="如：CN2 GIA 三网优化"
                  />
                </div>
                <div className="sm:col-span-2 space-y-1.5">
                  <Label className="text-muted-foreground">
                    私密备注（仅主控后台可见，绝不推送到 CF）
                  </Label>
                  <Input
                    type="text"
                    value={draft.private_remark}
                    onChange={(e) => setDraft({ ...draft, private_remark: e.target.value })}
                    placeholder="如：机房账号或工单备注"
                  />
                </div>
              </div>
              <div className="flex items-center justify-between gap-3 pt-2 border-t border-border">
                <div className="min-w-0">
                  <div className="font-medium">在公开探针墙隐藏该服务器</div>
                  <div className="text-[11px] text-muted-foreground">
                    开启后不写入 CF KV 公开探针快照，仅主控后台可见
                  </div>
                </div>
                <Switch
                  checked={draft.hidden}
                  onChange={(next) => setDraft({ ...draft, hidden: next })}
                  ariaLabel="公开探针墙隐藏"
                />
              </div>
            </div>
          </div>
        )}

        {editTab === 'traffic' && (
          <div className="space-y-3.5">
            <div className="p-4 rounded-xl border border-border bg-muted/35 space-y-3">
              <div className="font-semibold">标称带宽与月度流量配额</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">标称带宽</Label>
                  <Input
                    type="text"
                    value={draft.bandwidth_text}
                    onChange={(e) => setDraft({ ...draft, bandwidth_text: e.target.value })}
                    placeholder="如 1 Gbps 或 500 Mbps"
                    className="font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">月流量上限（GiB，0=不限）</Label>
                  <Input
                    type="number"
                    min={0}
                    value={draft.traffic_limit_gb}
                    onChange={(e) => setDraft({ ...draft, traffic_limit_gb: e.target.value })}
                    className="tabular-nums"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">流量计费口径</Label>
                  <AppSelect
                    value={draft.traffic_limit_type}
                    onValueChange={(v) =>
                      setDraft({
                        ...draft,
                        traffic_limit_type: v as ServerItem['traffic_limit_type'],
                      })
                    }
                    options={TRAFFIC_LIMIT_TYPE_OPTIONS}
                    ariaLabel="流量计费口径"
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="text-muted-foreground">快捷流量：</span>
                {(
                  [
                    ['0', '不限'],
                    ['500', '500 GiB'],
                    ['1024', '1 TiB'],
                    ['2048', '2 TiB'],
                    ['5120', '5 TiB'],
                  ] as const
                ).map(([val, lbl]) => (
                  <Button
                    key={val}
                    variant="outline"
                    size="xs"
                    onClick={() => setDraft({ ...draft, traffic_limit_gb: val })}
                  >
                    {lbl}
                  </Button>
                ))}
              </div>
            </div>

            <div className="p-4 rounded-xl border border-border bg-muted/35 space-y-3">
              <div className="font-semibold">流量重置日与非破坏性校准</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">每月重置日（1~31，0=不重置）</Label>
                  <NumberInput
                    min={0}
                    max={31}
                    value={draft.traffic_reset_day}
                    onChange={(v) => setDraft({ ...draft, traffic_reset_day: v })}
                    className={`${NUMBER_INPUT_CLASS} tabular-nums`}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">重置时区</Label>
                  <AppSelect
                    value={draft.traffic_reset_tz}
                    onValueChange={(v) => setDraft({ ...draft, traffic_reset_tz: v })}
                    options={trafficResetTzOptions}
                    ariaLabel="重置时区"
                  />
                </div>
              </div>

              {draft.uuid && (
                <div className="pt-2.5 border-t border-border space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-medium">流量校准（GiB · 按服务商后台填）</span>
                      <span className="text-[11px] text-muted-foreground tabular-nums">
                        当前已用 {formatBytes(editingServer?.month_used_bytes ?? 0)}
                      </span>
                    </div>
                    <Button
                      variant="link"
                      size="xs"
                      disabled={resetCalibMutation.isPending}
                      onClick={() => void handleResetCalibration()}
                      className="h-auto p-0 text-[11px]"
                    >
                      恢复原始计量
                    </Button>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    直接修改已用流量后，点击底部「保存服务器信息」一并写入非破坏性校准差额（正差额计入今日，负差额逐日倒扣并保证净值 ≥ 0），不篡改原始采集指标。
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <Label className="text-muted-foreground">当前周期已用流量（GiB）</Label>
                      <Input
                        type="number"
                        min={0}
                        step="0.01"
                        value={calibGb}
                        onChange={(e) => setCalibGb(e.target.value)}
                        placeholder="目标当前周期流量 (GiB)"
                        className="font-mono tabular-nums"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label className="text-muted-foreground">校准备注（选填）</Label>
                      <Input
                        type="text"
                        value={calibNote}
                        onChange={(e) => setCalibNote(e.target.value)}
                        placeholder="如对齐厂商面板，保存时生效"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {editTab === 'billing' && (
          <div className="space-y-3.5">
            <div className="p-4 rounded-xl border border-border bg-muted/35 space-y-3">
              <div className="font-semibold">账单周期与到期时间（自动同步成本中心）</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">到期时间（留空为永久）</Label>
                  <DatePicker
                    value={draft.billing_expired_at}
                    onChange={(v) => setDraft({ ...draft, billing_expired_at: v })}
                    placeholder="留空为永久"
                    clearable
                    ariaLabel="到期时间"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">账单周期</Label>
                  <AppSelect
                    value={String(draft.billing_cycle_days)}
                    onValueChange={(v) => setDraft({ ...draft, billing_cycle_days: Number(v) })}
                    options={billingCycleOptions}
                    ariaLabel="账单周期"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">周期续费金额</Label>
                  <Input
                    type="number"
                    min={0}
                    step="0.01"
                    value={draft.billing_price}
                    onChange={(e) => setDraft({ ...draft, billing_price: e.target.value })}
                    className="tabular-nums"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">结算币种</Label>
                  <AppSelect
                    value={draft.billing_currency.toUpperCase()}
                    onValueChange={(v) => setDraft({ ...draft, billing_currency: v })}
                    options={billingCurrencyOptions}
                    ariaLabel="结算币种"
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="text-muted-foreground">快捷顺延到期：</span>
                <Button variant="outline" size="xs" onClick={() => extendDraftExpire(1)}>
                  +1 个月
                </Button>
                <Button variant="outline" size="xs" onClick={() => extendDraftExpire(3)}>
                  +1 季度
                </Button>
                <Button variant="outline" size="xs" onClick={() => extendDraftExpire(12)}>
                  +1 年
                </Button>
              </div>
              <div className="flex items-center justify-between pt-2.5 border-t border-border">
                <div>
                  <div className="font-medium">自动续费标记（Auto Renewal）</div>
                  <div className="text-[11px] text-muted-foreground">
                    仅对当前在线且周期大于 0 的服务器在到期后自动推进并记入成本中心流水
                  </div>
                </div>
                <Switch
                  checked={draft.auto_renewal}
                  onChange={(next) => setDraft({ ...draft, auto_renewal: next })}
                  ariaLabel="在线自动续费"
                />
              </div>
            </div>
          </div>
        )}

        {editTab === 'upgrade' && (
          <div className="space-y-3.5">
            {editingServer && (
              <div className="p-3.5 sm:p-4 rounded-xl border border-border bg-muted/35 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold">当前节点版本与运行状态</div>
                  <div className="flex items-center gap-1.5">
                    {editingServer.agent_version && (
                      <Pill variant="muted" className="font-mono text-[10px]">
                        Agent {formatVersionLabel(editingServer.agent_version)}
                      </Pill>
                    )}
                    {editingServer.panel_version && (
                      <Pill variant="primary" className="font-mono text-[10px]">
                        主控 {formatVersionLabel(editingServer.panel_version)}
                      </Pill>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                  <span>
                    非 root 在线自升级：
                    <strong className="text-foreground ml-1">
                      {editingServer.capabilities?.self_upgrade ? '已就绪' : '未就绪（需执行一次 --upgrade 迁移）'}
                    </strong>
                  </span>
                  {editingServer.online && (
                    <span className="tabular-nums">
                      当前活跃连接：{editingServer.active_proxy_conns ?? 0} 条 · 连续空闲：
                      {editingServer.idle_seconds ?? 0}s
                    </span>
                  )}
                </div>
                {editingServer.upgrade_error && (
                  <div className="p-2 rounded-lg soft-warning-box text-[11px]">
                    最近异常：{editingServer.upgrade_error}
                  </div>
                )}
              </div>
            )}

            <div className="p-3.5 sm:p-4 rounded-xl border border-border bg-muted/35 space-y-3">
              <div className="font-semibold">节点升级触发策略（无需 root 提权）</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="sm:col-span-2 space-y-1.5">
                  <Label className="text-muted-foreground">版本切换方式</Label>
                  <AppSelect
                    value={draft.upgrade_mode}
                    onValueChange={(v) =>
                      setDraft({ ...draft, upgrade_mode: v as ServerUpgradeMode })
                    }
                    options={UPGRADE_MODE_OPTIONS}
                    ariaLabel="版本切换方式"
                  />
                </div>

                {(draft.upgrade_mode === 'idle' || draft.upgrade_mode === 'window_idle') && (
                  <div className="space-y-1.5">
                    <Label className="text-muted-foreground">
                      连续空闲判定时长（秒，30~3600）
                    </Label>
                    <NumberInput
                      min={30}
                      max={3600}
                      value={draft.upgrade_idle_seconds}
                      onChange={(v) => setDraft({ ...draft, upgrade_idle_seconds: v })}
                      className={`${NUMBER_INPUT_CLASS} tabular-nums`}
                    />
                  </div>
                )}

                {(draft.upgrade_mode === 'window' || draft.upgrade_mode === 'window_idle') && (
                  <>
                    <div className="space-y-1.5">
                      <Label className="text-muted-foreground">维护窗口开始（HH:MM）</Label>
                      <Input
                        type="text"
                        value={draft.upgrade_window_start}
                        onChange={(e) =>
                          setDraft({ ...draft, upgrade_window_start: e.target.value })
                        }
                        placeholder="03:00"
                        className="font-mono tabular-nums"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label className="text-muted-foreground">维护窗口结束（HH:MM）</Label>
                      <Input
                        type="text"
                        value={draft.upgrade_window_end}
                        onChange={(e) =>
                          setDraft({ ...draft, upgrade_window_end: e.target.value })
                        }
                        placeholder="05:00"
                        className="font-mono tabular-nums"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label className="text-muted-foreground">维护窗口时区</Label>
                      <AppSelect
                        value={draft.upgrade_timezone}
                        onValueChange={(v) => setDraft({ ...draft, upgrade_timezone: v })}
                        options={TRAFFIC_RESET_TZ_OPTIONS}
                        ariaLabel="维护窗口时区"
                      />
                    </div>
                  </>
                )}
              </div>

              <div className="flex items-center justify-between gap-3 pt-2.5 border-t border-border">
                <div className="min-w-0">
                  <div className="font-medium">后台静默预下载与离线校验（推荐开启）</div>
                  <div className="text-[11px] text-muted-foreground">
                    主控更新后自动将新版静默拉取到节点并完成 SHA256 与 --version 预检，零中断；点击或满足条件时 1~3 秒瞬切
                  </div>
                </div>
                <Switch
                  checked={draft.upgrade_auto_stage}
                  onChange={(next) => setDraft({ ...draft, upgrade_auto_stage: next })}
                  ariaLabel="后台静默预下载"
                />
              </div>
            </div>

            <div className="p-3 rounded-lg soft-success-box text-[11px] leading-relaxed">
              三重防变砖与 Telegram 通知：全程保持非 root 沙箱（NoNewPrivileges=true）；切换前执行离线预检、启动后 30 秒内未连回主控自动回滚旧版、连续崩溃由 systemd 非 root 守卫自动恢复，升级成功与自动回滚均实时推送 Telegram 通知。
            </div>
          </div>
        )}
      </Modal>

      {/* One-Click Agent Install & 24h Token Rotation Modal (.modal-md) */}
      <Modal
        open={Boolean(installUuid)}
        size="md"
        title="一键部署非 root Agent 探针"
        subtitle="专用 lite-agent 沙箱 · 仅 CAP_NET_ADMIN / CAP_NET_RAW / CAP_NET_BIND_SERVICE · 24h Token 宽限轮换"
        onClose={() => {
          setInstallUuid(null);
          setInstallRawToken(null);
          setInstallGraceUntil(null);
          setConfirmForceRotate(false);
        }}
        footer={
          <>
            <Button
              variant="outline"
              disabled={rotateMutation.isPending}
              onClick={() => void handleRotateToken(false)}
              className="border-[var(--warning)] text-[var(--warning)] hover:bg-[var(--warning)]/10 hover:text-[var(--warning)]"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${rotateMutation.isPending ? 'animate-spin' : ''}`}
              />
              <span>{rotateMutation.isPending ? '轮换中...' : '轮换 Token (24h 宽限)'}</span>
            </Button>
            <Button
              onClick={() => {
                setInstallUuid(null);
                setInstallRawToken(null);
                setInstallGraceUntil(null);
                setConfirmForceRotate(false);
              }}
            >
              完成
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SegmentedTabs
              value={installPlatform}
              onValueChange={setInstallPlatform}
              tabs={[
                { key: 'linux', label: 'Linux (systemd)' },
                { key: 'docker', label: 'Docker' },
              ]}
            />
            {(installGraceUntil ||
              installQuery.data?.previous_token_expires_at ||
              activeInstallServer?.previous_token_expires_at) && (
              <Pill variant="warning">
                旧 Token 宽限至{' '}
                {formatDateShort(
                  installGraceUntil ||
                    installQuery.data?.previous_token_expires_at ||
                    activeInstallServer?.previous_token_expires_at,
                )}
              </Pill>
            )}
          </div>

          <div className="p-3 sm:p-3.5 rounded-xl bg-muted/40 border border-border space-y-2 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
              <span className="font-mono break-all">
                当前 Token: {installQuery.data?.token_masked ?? '••••••••'}
              </span>
              <Button
                variant="ghost"
                size="xs"
                disabled={
                  !(installPlatform === 'linux'
                    ? installQuery.data?.linux_cmd
                    : installQuery.data?.docker_cmd)
                }
                onClick={() => {
                  const cmd =
                    installPlatform === 'linux'
                      ? installQuery.data?.linux_cmd
                      : installQuery.data?.docker_cmd;
                  if (cmd) {
                    void copyText(cmd).then((ok) => {
                      if (ok) {
                        setInstallCopyErr(null);
                        setInstallCopied(true);
                        setNotice('已复制安装命令 ✓');
                        window.setTimeout(() => setInstallCopied(false), 1600);
                      } else {
                        setInstallCopyErr('浏览器阻止了剪贴板写入，请直接选中下方命令手动复制');
                      }
                    });
                  }
                }}
              >
                {installCopied ? (
                  <>
                    <Check className="h-3 w-3 text-[var(--success)]" />
                    <span>已复制</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    <span>复制命令</span>
                  </>
                )}
              </Button>
            </div>
            {installCopyErr && (
              <div className="text-[11px] text-[var(--error)]">{installCopyErr}</div>
            )}
            <pre className="p-3 rounded-lg bg-card border border-border font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all text-[var(--code-foreground)]">
              {installQuery.isLoading
                ? '正在生成一键安装命令...'
                : installQuery.error
                  ? '获取安装命令失败，请检查面板连接后重试'
                  : installPlatform === 'linux'
                    ? installQuery.data?.linux_cmd || '暂无 Linux 安装命令'
                    : installQuery.data?.docker_cmd || '暂无 Docker 安装命令'}
            </pre>
            {installRawToken ? (
              <div
                role="note"
                className="p-2.5 rounded-lg soft-warning-box text-[11px] leading-relaxed"
              >
                请立即保存明文 Token（仅展示一次）：关闭弹窗后无法再次查看明文，若遗失可通过左下角「轮换 Token (24h 宽限)」重新签发。
              </div>
            ) : (
              <div className="text-[11px] text-[var(--warning)]">
                提示：旧节点明文 Token 仅在创建或轮换时展示一次；若需即贴即用的完整命令，请点击左下角「轮换 Token (24h 宽限)」。
              </div>
            )}
          </div>
          {confirmForceRotate && (
            <div
              role="alert"
              className="p-3 rounded-lg soft-warning-box text-[11px] space-y-2.5"
            >
              <p className="leading-relaxed">
                当前服务器仍处于 24 小时宽限期内。若上一轮新 Token 在探针连回前已丢失，可点击下方「确认强制重签」重新签发——<strong>更早的旧 Token 将立即失效</strong>，仅保留上一轮 Token 作为新宽限 Token。
              </p>
              <div className="flex flex-wrap items-center justify-end gap-2">
                <Button
                  variant="outline"
                  size="xs"
                  disabled={rotateMutation.isPending}
                  onClick={() => setConfirmForceRotate(false)}
                >
                  取消
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={rotateMutation.isPending}
                  onClick={() => void handleRotateToken(true)}
                  className="border-[var(--warning)] text-[var(--warning)] hover:bg-[var(--warning)]/10 hover:text-[var(--warning)]"
                >
                  {rotateMutation.isPending ? '强制重签中...' : '确认强制重签（作废更早旧 Token）'}
                </Button>
              </div>
            </div>
          )}
          <div className="p-3 rounded-lg soft-success-box text-[11px]">
            安全保证：新部署探针默认 <strong>ssh_whitelist_enabled = OFF</strong>，不会立即锁死 SSH；Agent 沙箱全程非 root 运行且绝不下发任何 Cloudflare API Token。
          </div>
        </div>
      </Modal>
    </section>
  );
}
