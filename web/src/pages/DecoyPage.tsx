import {
  ExternalLink,
  FolderArchive,
  Globe,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Upload,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useBindRootCertMutation,
  useCerts,
  useCfCredentials,
  useCreateCertMutation,
  useDecoySites,
  useDecoyTemplates,
  useDeleteCertMutation,
  useDeleteDecoyMutation,
  useDeleteDecoyTemplateMutation,
  useInbounds,
  useRenewCertMutation,
  useServers,
  useUploadDecoyTemplateMutation,
  useUpsertDecoyMutation,
} from '@/api/endpoints';
import type { CertItem, DecoySiteItem, DecoyTemplateItem, InboundItem } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  CardContent,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '@/components/ui/Feedback';
import { Input, Label } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { formatDateShort } from '@/lib/format';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs font-mono text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

type DecoyTab = 'sites' | 'templates' | 'certs';

const TEMPLATE_LABELS: Record<string, string> = {
  corporate: '企业官网',
  blog: '技术博客',
  saas: 'SaaS 官网',
  status: 'API 状态页',
};

function formatBytesShort(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function calcDaysLeft(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return null;
  return Math.max(0, Math.ceil((ts - Date.now()) / 86_400_000));
}

function normalizeRootDomain(raw?: string | null): string {
  return (raw ?? '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.+$/, '');
}

function splitDomainByRoot(
  domain: string,
  rootDomain: string,
): { prefix: string; matched: boolean } {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const cleanRoot = normalizeRootDomain(rootDomain);
  if (!cleanRoot) return { prefix: cleanDomain, matched: false };
  if (!cleanDomain) return { prefix: '', matched: true };
  if (cleanDomain === cleanRoot) return { prefix: '@', matched: true };
  if (cleanDomain.endsWith(`.${cleanRoot}`)) {
    return { prefix: cleanDomain.slice(0, -(cleanRoot.length + 1)), matched: true };
  }
  return { prefix: cleanDomain, matched: false };
}

function buildDecoyFullDomain(input: string, rootDomain: string): string {
  const trimmed = input.trim().toLowerCase().replace(/\.+$/, '');
  const cleanRoot = normalizeRootDomain(rootDomain);
  if (!cleanRoot) return trimmed;
  if (!trimmed) return '';
  if (trimmed === '@') return cleanRoot;
  if (trimmed === cleanRoot || trimmed.endsWith(`.${cleanRoot}`)) {
    return trimmed;
  }
  const cleanPrefix = trimmed.replace(/^\.+/, '');
  return cleanPrefix ? `${cleanPrefix}.${cleanRoot}` : '';
}

function buildCertFullDomain(
  input: string,
  rootDomain: string,
  mode: CertItem['mode'],
): string {
  const trimmed = input.trim().toLowerCase().replace(/\.+$/, '');
  const cleanRoot = normalizeRootDomain(rootDomain);
  if (mode === 'file' || !cleanRoot) return trimmed;
  if (mode === 'root') {
    if (!trimmed || trimmed === '*' || trimmed === '@') return `*.${cleanRoot}`;
    if (trimmed === cleanRoot || trimmed === `*.${cleanRoot}` || trimmed.endsWith(`.${cleanRoot}`)) {
      return trimmed;
    }
    const cleanPrefix = trimmed.replace(/^\.+/, '');
    return cleanPrefix ? `${cleanPrefix}.${cleanRoot}` : `*.${cleanRoot}`;
  }
  return buildDecoyFullDomain(input, cleanRoot);
}

interface DecoyDraft {
  id?: string;
  node_uuid: string;
  domain: string;
  cert_id: string;
  cf_credential_id: string;
  sync_dns: boolean;
  template: DecoySiteItem['template'];
  enable_http80: boolean;
  max_conns: number;
  enabled: boolean;
}

interface CertDraft {
  mode: CertItem['mode'];
  domain: string;
  node_uuid: string;
  root_cert_id: string;
  share_domain: string;
  cf_credential_id: string;
  cert_path: string;
  key_path: string;
}

export function DecoyPage() {
  const navigate = useNavigate();
  const [asyncPollActive, setAsyncPollActive] = useState(false);
  const certsQuery = useCerts(asyncPollActive ? 2500 : false);
  const hasPendingCert = useMemo(
    () => (certsQuery.data ?? []).some((c) => c.status === 'pending'),
    [certsQuery.data],
  );
  const decoysQuery = useDecoySites(asyncPollActive || hasPendingCert ? 2500 : false);
  const templatesQuery = useDecoyTemplates();
  const serversQuery = useServers();
  const cfCredsQuery = useCfCredentials();
  const inboundsQuery = useInbounds();

  useEffect(() => {
    if (!asyncPollActive) return;
    const timer = window.setTimeout(() => setAsyncPollActive(false), 15_000);
    return () => window.clearTimeout(timer);
  }, [asyncPollActive]);

  const upsertDecoyMutation = useUpsertDecoyMutation();
  const deleteDecoyMutation = useDeleteDecoyMutation();
  const uploadTemplateMutation = useUploadDecoyTemplateMutation();
  const deleteTemplateMutation = useDeleteDecoyTemplateMutation();
  const createCertMutation = useCreateCertMutation();
  const bindRootCertMutation = useBindRootCertMutation();
  const renewCertMutation = useRenewCertMutation();
  const deleteCertMutation = useDeleteCertMutation();

  const tplFileInputRef = useRef<HTMLInputElement | null>(null);
  const [tplUploadOpen, setTplUploadOpen] = useState(false);
  const [tplUploadFile, setTplUploadFile] = useState<File | null>(null);
  const [tplUploadName, setTplUploadName] = useState('');
  const [tplUploadSlug, setTplUploadSlug] = useState('');
  const [tplUploadDesc, setTplUploadDesc] = useState('');
  const [tplUploadSelectForDecoy, setTplUploadSelectForDecoy] = useState(false);
  const [tplSlugLocked, setTplSlugLocked] = useState(false);

  const [tab, setTab] = useState<DecoyTab>('sites');
  const [decoyOpen, setDecoyOpen] = useState(false);
  const [deleteDecoyTarget, setDeleteDecoyTarget] = useState<DecoySiteItem | null>(null);
  const [deleteDecoyDNS, setDeleteDecoyDNS] = useState(true);
  const [certOpen, setCertOpen] = useState(false);
  const [bindCertTarget, setBindCertTarget] = useState<CertItem | null>(null);
  const [bindNodeUuid, setBindNodeUuid] = useState('');
  const [bindShareDomain, setBindShareDomain] = useState('');
  const [certActionFeedback, setCertActionFeedback] = useState<string | null>(null);
  const [decoyDraft, setDecoyDraft] = useState<DecoyDraft>({
    node_uuid: '',
    domain: '',
    cert_id: '',
    cf_credential_id: '',
    sync_dns: false,
    template: 'corporate',
    enable_http80: false,
    max_conns: 128,
    enabled: true,
  });
  const [certDraft, setCertDraft] = useState<CertDraft>({
    mode: 'root',
    domain: '',
    node_uuid: '',
    root_cert_id: '',
    share_domain: '',
    cf_credential_id: '',
    cert_path: '',
    key_path: '',
  });
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const decoys = useMemo(() => decoysQuery.data ?? [], [decoysQuery.data]);
  const templates = useMemo(() => templatesQuery.data ?? [], [templatesQuery.data]);
  const certs = useMemo(() => certsQuery.data ?? [], [certsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const cfCreds = useMemo(() => cfCredsQuery.data ?? [], [cfCredsQuery.data]);
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);

  const templateLabelMap = useMemo(() => {
    const m = new Map<string, string>(Object.entries(TEMPLATE_LABELS));
    for (const t of templates) {
      m.set(t.id, t.builtin ? t.name : `${t.name} (自定义)`);
    }
    return m;
  }, [templates]);

  const templateSelectOptions = useMemo(() => {
    if (templates.length === 0) {
      return [
        { value: 'corporate', label: '企业官网 (Corporate)' },
        { value: 'blog', label: '技术博客 (Blog)' },
        { value: 'saas', label: 'SaaS 官网 (SaaS)' },
        { value: 'status', label: 'API 状态页 (Status)' },
      ];
    }
    return templates.map((t) => ({
      value: t.id,
      label: t.builtin ? t.name : `[自定义] ${t.name} (${t.file_count} 文件)`,
    }));
  }, [templates]);

  const openUploadTemplateModal = (opts?: {
    existing?: DecoyTemplateItem;
    selectForDecoy?: boolean;
  }) => {
    setTplUploadFile(null);
    setTplUploadName(opts?.existing?.name ?? '');
    setTplUploadSlug(opts?.existing?.slug ?? '');
    setTplUploadDesc(opts?.existing?.description ?? '');
    setTplSlugLocked(Boolean(opts?.existing));
    setTplUploadSelectForDecoy(Boolean(opts?.selectForDecoy));
    setTplUploadOpen(true);
  };

  const handleUploadTemplateSubmit = async () => {
    if (!tplUploadFile) return;
    setErrorState(null);
    setNotice(null);
    try {
      const created = await uploadTemplateMutation.mutateAsync({
        file: tplUploadFile,
        name: tplUploadName,
        slug: tplUploadSlug,
        description: tplUploadDesc,
      });
      setTplUploadOpen(false);
      if (tplUploadSelectForDecoy) {
        setDecoyDraft((prev) => ({ ...prev, template: created.id }));
      }
      setNotice(
        `自定义模板「${created.name}」已上传（${created.file_count} 个文件，${formatBytesShort(created.size_bytes)}）${created.usage_count > 0 ? '，并已触发关联节点同步更新' : ''}`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleDeleteTemplate = async (tpl: DecoyTemplateItem) => {
    const ok = await confirmAction({
      title: '删除自定义伪装站模板',
      description: `确认删除模板「${tpl.name}」（${tpl.id}）？删除后不可恢复。`,
      confirmText: '确认删除',
      destructive: true,
    });
    if (!ok) return;
    setErrorState(null);
    setNotice(null);
    try {
      await deleteTemplateMutation.mutateAsync(tpl.slug);
      setNotice(`已删除自定义模板「${tpl.name}」`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const certMap = useMemo(() => new Map(certs.map((c) => [c.id, c])), [certs]);
  const cfCredMap = useMemo(() => new Map(cfCreds.map((c) => [c.id, c])), [cfCreds]);
  const rootCerts = useMemo(() => certs.filter((c) => c.mode === 'root' && !c.node_uuid), [certs]);
  const nodeCerts = useMemo(
    () => certs.filter((c) => Boolean(c.node_uuid) || c.mode !== 'root'),
    [certs],
  );

  const selectedDecoyCfCred = useMemo(
    () => (decoyDraft.cf_credential_id ? cfCredMap.get(decoyDraft.cf_credential_id) : undefined),
    [cfCredMap, decoyDraft.cf_credential_id],
  );
  const activeDecoyRootDomain = useMemo(
    () => normalizeRootDomain(selectedDecoyCfCred?.root_domain),
    [selectedDecoyCfCred],
  );
  const resolvedDecoyDomain = useMemo(
    () => buildDecoyFullDomain(decoyDraft.domain, activeDecoyRootDomain),
    [decoyDraft.domain, activeDecoyRootDomain],
  );

  const selectedCertCfCred = useMemo(
    () => (certDraft.cf_credential_id ? cfCredMap.get(certDraft.cf_credential_id) : undefined),
    [cfCredMap, certDraft.cf_credential_id],
  );
  const activeCertRootDomain = useMemo(
    () =>
      certDraft.mode === 'file' ? '' : normalizeRootDomain(selectedCertCfCred?.root_domain),
    [certDraft.mode, selectedCertCfCred],
  );
  const resolvedCertDomain = useMemo(
    () => buildCertFullDomain(certDraft.domain, activeCertRootDomain, certDraft.mode),
    [certDraft.domain, activeCertRootDomain, certDraft.mode],
  );

  const bindRootDomain = useMemo(
    () => normalizeRootDomain(bindCertTarget?.domain),
    [bindCertTarget?.domain],
  );
  const resolvedBindShareDomain = useMemo(
    () => buildDecoyFullDomain(bindShareDomain, bindRootDomain),
    [bindShareDomain, bindRootDomain],
  );

  const autoMatchCfCred = (domain: string): string => {
    const clean = domain.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    let bestId = '';
    let bestLen = -1;
    for (const c of cfCreds) {
      const root = c.root_domain.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
      if (!root) continue;
      if ((clean === root || clean.endsWith(`.${root}`)) && root.length > bestLen) {
        bestId = c.id;
        bestLen = root.length;
      }
    }
    return bestId;
  };

  const openNewDecoy = () => {
    const defaultCfId = cfCreds[0]?.id ?? '';
    setDecoyDraft({
      node_uuid: servers[0]?.uuid ?? '',
      domain: '',
      cert_id: '',
      cf_credential_id: defaultCfId,
      sync_dns: Boolean(defaultCfId),
      template: 'corporate',
      enable_http80: false,
      max_conns: 128,
      enabled: true,
    });
    setDecoyOpen(true);
  };

  const openDeleteDecoy = (d: DecoySiteItem) => {
    setDeleteDecoyTarget(d);
    setDeleteDecoyDNS(Boolean(d.cf_credential_id));
  };

  const handleConfirmDeleteDecoy = async () => {
    if (!deleteDecoyTarget) return;
    const target = deleteDecoyTarget;
    const withDNS = Boolean(target.cf_credential_id && deleteDecoyDNS);
    setErrorState(null);
    setNotice(null);
    try {
      await deleteDecoyMutation.mutateAsync({ id: target.id, delete_dns: withDNS });
      setDeleteDecoyTarget(null);
      setNotice(
        withDNS
          ? `伪装站「${target.domain}」已删除，后台正在异步清理 Cloudflare DNS 解析并同步节点`
          : `伪装站「${target.domain}」已删除，后台正在同步节点`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const openEditDecoy = (d: DecoySiteItem) => {
    const credId = d.cf_credential_id ?? '';
    const rootDomain = normalizeRootDomain(credId ? cfCredMap.get(credId)?.root_domain : '');
    const split = rootDomain ? splitDomainByRoot(d.domain, rootDomain) : null;
    setDecoyDraft({
      id: d.id,
      node_uuid: d.node_uuid,
      domain: split?.matched ? split.prefix : d.domain,
      cert_id: d.cert_id ?? '',
      cf_credential_id: credId,
      sync_dns: false,
      template: d.template,
      enable_http80: d.enable_http80,
      max_conns: d.max_conns,
      enabled: d.enabled,
    });
    setDecoyOpen(true);
  };

  const handleDecoyCfCredChange = (nextCredId: string) => {
    setDecoyDraft((prev) => {
      const prevRoot = normalizeRootDomain(
        prev.cf_credential_id ? cfCredMap.get(prev.cf_credential_id)?.root_domain : '',
      );
      const nextRoot = normalizeRootDomain(
        nextCredId ? cfCredMap.get(nextCredId)?.root_domain : '',
      );
      let nextDomain = prev.domain;
      if (prevRoot && !nextRoot) {
        nextDomain = buildDecoyFullDomain(prev.domain, prevRoot);
      } else if (!prevRoot && nextRoot) {
        const split = splitDomainByRoot(prev.domain, nextRoot);
        nextDomain = split.matched ? split.prefix : prev.domain;
      } else if (prevRoot && nextRoot && prevRoot !== nextRoot) {
        const prevSplit = splitDomainByRoot(prev.domain, prevRoot);
        nextDomain = prevSplit.prefix;
      }
      return {
        ...prev,
        cf_credential_id: nextCredId,
        domain: nextDomain,
        sync_dns: !prev.id && Boolean(nextCredId) ? true : Boolean(nextCredId && prev.sync_dns),
      };
    });
  };

  const handleToggleDecoyEnabled = (d: DecoySiteItem, nextEnabled: boolean) => {
    setErrorState(null);
    setNotice(null);
    upsertDecoyMutation.mutate(
      {
        id: d.id,
        node_uuid: d.node_uuid,
        domain: d.domain,
        cert_id: d.cert_id ?? null,
        clear_cert: false,
        auto_cert: false,
        cf_credential_id: d.cf_credential_id ?? null,
        disable_cf_auto: !d.cf_credential_id,
        sync_dns: false,
        template: d.template,
        enable_http80: d.enable_http80,
        max_conns: Math.max(16, d.max_conns),
        enabled: nextEnabled,
      },
      {
        onSuccess: () =>
          setNotice(`伪装站「${d.domain}」已${nextEnabled ? '启用' : '停用'}，后台正在同步节点`),
        onError: (err) => setErrorState(err),
      },
    );
  };

  const handleSaveDecoy = async () => {
    setErrorState(null);
    setNotice(null);
    const domain = resolvedDecoyDomain;
    if (!domain) return;
    const hasCf = Boolean(decoyDraft.cf_credential_id);
    const hasExplicitCert = Boolean(decoyDraft.cert_id);
    const willAutoCert = !hasExplicitCert && hasCf;
    try {
      await upsertDecoyMutation.mutateAsync({
        id: decoyDraft.id,
        node_uuid: decoyDraft.node_uuid,
        domain,
        cert_id: decoyDraft.cert_id || null,
        clear_cert: Boolean(decoyDraft.id && !hasExplicitCert && !hasCf),
        auto_cert: willAutoCert,
        cf_credential_id: decoyDraft.cf_credential_id || null,
        disable_cf_auto: !hasCf,
        sync_dns: Boolean(decoyDraft.sync_dns && hasCf),
        template: decoyDraft.template,
        enable_http80: decoyDraft.enable_http80,
        max_conns: Math.max(16, decoyDraft.max_conns),
        enabled: decoyDraft.enabled,
      });
      setDecoyOpen(false);
      if (willAutoCert) {
        setAsyncPollActive(true);
        setNotice(
          `伪装站「${domain}」已保存，后台正在异步${decoyDraft.sync_dns ? '同步 CF DNS 并' : ''}签发单节点 ACME 证书（私钥不离节点）`,
        );
      } else {
        setNotice(`伪装站「${domain}」已保存，后台正在异步下发至 Agent 内置双回环 Web Server`);
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const openNewCert = () => {
    const defaultCfId = cfCreds[0]?.id ?? '';
    setCertDraft({
      mode: 'root',
      domain: '',
      node_uuid: servers[0]?.uuid ?? '',
      root_cert_id: '',
      share_domain: '',
      cf_credential_id: defaultCfId,
      cert_path: '',
      key_path: '',
    });
    setCertOpen(true);
  };

  const openBindRootCert = (c: CertItem) => {
    const firstSrv = servers[0];
    setBindCertTarget(c);
    setBindNodeUuid(firstSrv?.uuid ?? '');
    setBindShareDomain(firstSrv?.name || 'node1');
  };

  const handleCertCfCredChange = (nextCredId: string) => {
    setCertDraft((prev) => {
      const prevRoot = normalizeRootDomain(
        prev.cf_credential_id ? cfCredMap.get(prev.cf_credential_id)?.root_domain : '',
      );
      const nextRoot = normalizeRootDomain(
        nextCredId ? cfCredMap.get(nextCredId)?.root_domain : '',
      );
      let nextDomain = prev.domain;
      if (prevRoot && !nextRoot) {
        nextDomain = buildCertFullDomain(prev.domain, prevRoot, prev.mode);
      } else if (!prevRoot && nextRoot) {
        const cleanVal = prev.domain.trim().toLowerCase().replace(/\.+$/, '');
        if (cleanVal === `*.${nextRoot}`) {
          nextDomain = '*';
        } else {
          const split = splitDomainByRoot(prev.domain, nextRoot);
          nextDomain = split.matched ? split.prefix : prev.domain;
        }
      } else if (prevRoot && nextRoot && prevRoot !== nextRoot) {
        const cleanVal = prev.domain.trim().toLowerCase().replace(/\.+$/, '');
        if (cleanVal === `*.${prevRoot}`) {
          nextDomain = '*';
        } else {
          const split = splitDomainByRoot(prev.domain, prevRoot);
          nextDomain = split.prefix;
        }
      }
      return {
        ...prev,
        cf_credential_id: nextCredId,
        domain: nextDomain,
      };
    });
  };

  const handleCertModeChange = (nextMode: CertItem['mode']) => {
    setCertDraft((prev) => {
      const curRoot =
        prev.mode === 'file'
          ? ''
          : normalizeRootDomain(
              prev.cf_credential_id ? cfCredMap.get(prev.cf_credential_id)?.root_domain : '',
            );
      if (nextMode === 'file') {
        return {
          ...prev,
          mode: nextMode,
          domain: curRoot ? buildCertFullDomain(prev.domain, curRoot, prev.mode) : prev.domain,
        };
      }
      const nextCfId = prev.cf_credential_id || cfCreds[0]?.id || '';
      const nextRoot = normalizeRootDomain(
        nextCfId ? cfCredMap.get(nextCfId)?.root_domain : '',
      );
      let nextDomain = prev.domain;
      if (prev.mode === 'file' && nextRoot) {
        const split = splitDomainByRoot(prev.domain, nextRoot);
        nextDomain = split.matched ? split.prefix : prev.domain;
      } else if (nextMode === 'acme' && nextDomain.trim() === '*') {
        nextDomain = '';
      }
      return {
        ...prev,
        mode: nextMode,
        cf_credential_id: nextCfId,
        domain: nextDomain,
      };
    });
  };

  const handleCreateCert = async () => {
    setErrorState(null);
    setNotice(null);
    const domain = resolvedCertDomain;
    if (!domain) return;
    try {
      await createCertMutation.mutateAsync({
        mode: certDraft.mode,
        domain,
        node_uuid: certDraft.mode === 'root' ? null : certDraft.node_uuid || null,
        root_cert_id: certDraft.root_cert_id || null,
        share_domain: certDraft.share_domain.trim(),
        cf_credential_id: certDraft.mode === 'file' ? null : certDraft.cf_credential_id || null,
        cert_path: certDraft.cert_path.trim(),
        key_path: certDraft.key_path.trim(),
      });
      setCertOpen(false);
      if (certDraft.mode !== 'file') {
        setAsyncPollActive(true);
        setNotice(
          `证书「${domain || certDraft.share_domain}」已提交后台异步签发，状态将自动刷新`,
        );
      } else {
        setNotice(`证书「${domain || certDraft.share_domain}」已保存绑定`);
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleBindRootCert = async () => {
    if (!bindCertTarget || !bindNodeUuid || !resolvedBindShareDomain) return;
    setErrorState(null);
    setNotice(null);
    try {
      await bindRootCertMutation.mutateAsync({
        root_cert_id: bindCertTarget.id,
        node_uuid: bindNodeUuid,
        share_domain: resolvedBindShareDomain,
      });
      setBindCertTarget(null);
      setNotice(
        `已将通配符证书「${bindCertTarget.domain}」绑定至节点并下发子域 ${resolvedBindShareDomain}`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleInspectRenewAll = async () => {
    setErrorState(null);
    if (rootCerts.length === 0) {
      setCertActionFeedback('当前暂无 Root 通配符证书可巡检');
      return;
    }
    try {
      await Promise.all(rootCerts.map((c) => renewCertMutation.mutateAsync(c.id)));
      setAsyncPollActive(true);
      setCertActionFeedback(
        `✓ 已提交 ${rootCerts.length} 张 Root 证书后台异步续期并扇出同步，状态将自动刷新`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const findDecoyCert = (d: DecoySiteItem): { bound?: CertItem; matched?: CertItem } => {
    const bound = d.cert_id ? certMap.get(d.cert_id) : undefined;
    if (bound) return { bound, matched: bound };
    const cleanDomain = d.domain.trim().toLowerCase();
    const directNode = nodeCerts.find(
      (nc) =>
        nc.node_uuid === d.node_uuid &&
        (nc.share_domain.toLowerCase() === cleanDomain || nc.domain.toLowerCase() === cleanDomain),
    );
    if (directNode) return { matched: directNode };
    const matchedRoot = rootCerts.find((rc) => {
      const suffix = rc.domain.replace(/^\*\./, '').toLowerCase();
      return cleanDomain === suffix || cleanDomain.endsWith(`.${suffix}`);
    });
    return { matched: matchedRoot };
  };

  const findDecoyFallbackInbounds = (d: DecoySiteItem): InboundItem[] =>
    inbounds.filter((inb) => {
      if (inb.node_uuid !== d.node_uuid) return false;
      const s = inb.settings ?? {};
      if (inb.security === 'reality') {
        const dest = (s.reality_dest ?? '').toLowerCase();
        return dest.includes('127.0.0.1:8443') || dest.endsWith(':8443');
      }
      const fb = `${s.fallback ?? ''} ${s.masquerade ?? ''}`.toLowerCase();
      if (
        fb.includes('127.0.0.1:8080') ||
        fb.includes('127.0.0.1:8443') ||
        fb.includes('localhost:8080') ||
        fb.includes('localhost:8443')
      ) {
        return true;
      }
      if (s.fallback_enabled) {
        const dest = (s.fallback_dest ?? '127.0.0.1:8080').toLowerCase();
        return (
          dest.includes('127.0.0.1:8080') ||
          dest.includes('127.0.0.1:8443') ||
          dest.includes('localhost:8080') ||
          dest.includes('localhost:8443')
        );
      }
      return false;
    });

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'sites', label: `伪装站列表 (${decoys.length})` },
          { key: 'templates', label: `模板库 (${templates.length || 4})` },
          { key: 'certs', label: `证书与根证书 (${certs.length})` },
        ]}
        active={tab}
        onChange={setTab}
        right={
          <>
            <Button variant="outline" onClick={() => navigate('/settings-cf')}>
              <KeyRound className="h-3.5 w-3.5" />
              <span>管理 CF 凭证池</span>
            </Button>
            {tab === 'sites' ? (
              <Button onClick={openNewDecoy}>
                <Plus className="h-3.5 w-3.5" />
                <span>新建节点伪装站</span>
              </Button>
            ) : tab === 'templates' ? (
              <Button onClick={() => openUploadTemplateModal()}>
                <Upload className="h-3.5 w-3.5" />
                <span>上传模板 ZIP</span>
              </Button>
            ) : (
              <Button onClick={openNewCert}>
                <Plus className="h-3.5 w-3.5" />
                <span>签发 / 绑定证书</span>
              </Button>
            )}
          </>
        }
      />

      <FeedbackBanner
        error={errorState || decoysQuery.error || certsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Decoy Sites */}
      {tab === 'sites' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 sm:gap-4 text-xs">
            <Card>
              <CardContent className="p-3.5 sm:p-4">
                <div className="flex items-center gap-1.5 font-semibold text-foreground">
                  <Shield className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span>防慢连接快断基线</span>
                </div>
                <div className="mt-1.5 text-muted-foreground leading-relaxed">
                  强制关闭 Keep-Alive (<code className="font-mono">Connection: close</code>) · TLS/Header 3s · 读写/空闲 5s · 仅放行 GET/HEAD · 128 并发上限
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-3.5 sm:p-4">
                <div className="flex items-center gap-1.5 font-semibold text-foreground">
                  <Lock className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span>证书自动内存热切换</span>
                </div>
                <div className="mt-1.5 text-muted-foreground leading-relaxed">
                  直读 <code className="font-mono break-all">/opt/lite-plus-agent/certs/</code>，Root 通配符续期推送后零重启无缝切换，全程非 root
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-3.5 sm:p-4">
                <div className="flex items-center gap-1.5 font-semibold text-foreground">
                  <Globe className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span>CF DNS 凭证集中复用</span>
                </div>
                <div className="mt-1.5 text-muted-foreground leading-relaxed">
                  主控端自动按根域名匹配 CF Token 改 <code className="font-mono">A/AAAA</code> 并签发通配符证书，绝不下发到 VPS
                </div>
              </CardContent>
            </Card>
          </div>

          {decoysQuery.isLoading ? (
            <LoadingBar text="正在加载伪装站..." />
          ) : decoys.length === 0 ? (
            <EmptyState
              title="暂无节点伪装站"
              description="伪装站仅在本机回环监听（127.0.0.1:8443 / :8080，公网不可直连），在入站配置 REALITY/TLS 回落后即可通过入站公网端口访问"
            />
          ) : (
            <>
              {/* Desktop Table */}
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[760px]">
                  <TableHeader>
                    <TableRow>
                      <TableHead className="px-4">所属节点</TableHead>
                      <TableHead className="px-4">绑定域名 &amp; CF DNS</TableHead>
                      <TableHead className="px-4">对外访问（经入站回落）</TableHead>
                      <TableHead className="px-4">关联证书 &amp; 模板</TableHead>
                      <TableHead className="px-4">防慢连接 / :80 跳转</TableHead>
                      <TableHead className="px-4">运行状态</TableHead>
                      <TableHead className="px-4 text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {decoys.map((d) => {
                      const { bound: boundCert, matched: matchedCert } = findDecoyCert(d);
                      const fallbackInbounds = findDecoyFallbackInbounds(d);
                      const certLabel =
                        boundCert?.share_domain ||
                        boundCert?.domain ||
                        matchedCert?.domain ||
                        '节点 ACME';
                      const certStatus = boundCert?.status ?? matchedCert?.status;
                      const certError = boundCert?.last_error || matchedCert?.last_error || '';
                      const tplLabel = templateLabelMap.get(d.template) ?? d.template;

                      return (
                        <TableRow key={d.id}>
                          <TableCell className="px-4 font-medium whitespace-nowrap">
                            {d.node_name || serverNameMap.get(d.node_uuid) || d.node_uuid}
                          </TableCell>
                          <TableCell className="px-4 font-mono whitespace-nowrap">
                            {d.domain}
                            {d.cf_credential_id && (
                              <Pill variant="success" className="ml-1.5 font-sans">
                                A/AAAA
                              </Pill>
                            )}
                          </TableCell>
                          <TableCell className="px-4 whitespace-nowrap">
                            {fallbackInbounds.length > 0 ? (
                              <div className="inline-flex flex-wrap items-center gap-1.5">
                                {fallbackInbounds.slice(0, 2).map((inb) => {
                                  const port = inb.public_port || inb.port;
                                  const url = `https://${d.domain}${port === 443 ? '' : `:${port}`}`;
                                  return (
                                    <a
                                      key={inb.id}
                                      href={url}
                                      target="_blank"
                                      rel="noreferrer"
                                      title={`经入站「${inb.name}」(:${port}) 内部回落至本机 127.0.0.1:${inb.security === 'reality' ? '8443' : '8080'}（公网不可直连回环端口）`}
                                      className="inline-flex items-center gap-1 font-mono text-primary hover:underline"
                                    >
                                      <span>{url}</span>
                                      <ExternalLink className="h-3 w-3 shrink-0" />
                                    </a>
                                  );
                                })}
                                {fallbackInbounds.length > 2 && (
                                  <Pill variant="muted">+{fallbackInbounds.length - 2}</Pill>
                                )}
                              </div>
                            ) : (
                              <span
                                title="伪装站仅在节点本机监听 127.0.0.1:8443 (HTTPS) / 127.0.0.1:8080 (HTTP)，公网无法直接访问；请在「入站管理」开启回落后通过入站端口访问"
                                className="inline-flex items-center gap-1.5 text-muted-foreground"
                              >
                                <span>待入站引用</span>
                                <Pill variant="muted">仅本机回环 · 不可直连</Pill>
                              </span>
                            )}
                          </TableCell>
                          <TableCell className="px-4 whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <span className="font-mono text-[11px]">{certLabel}</span>
                              {boundCert && boundCert.status === 'issued' ? (
                                <Pill variant="success">已绑定</Pill>
                              ) : certStatus === 'pending' ? (
                                <Pill variant="warning" className="inline-flex items-center gap-1">
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                  签发中
                                </Pill>
                              ) : certStatus === 'failed' ? (
                                <span title={certError || '证书签发失败'}>
                                  <Pill variant="error">签发失败</Pill>
                                </span>
                              ) : d.cf_credential_id ? (
                                <Pill variant="muted">待签发</Pill>
                              ) : null}
                              <span className="text-muted-foreground">· {tplLabel}</span>
                            </div>
                          </TableCell>
                          <TableCell className="px-4 whitespace-nowrap">
                            <Pill variant="primary">
                              禁KA · 3s/5s · {d.enable_http80 ? ':80跳转' : `${d.max_conns}并发`}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-4 whitespace-nowrap">
                            <Pill variant={d.enabled ? 'success' : 'muted'}>
                              {d.enabled ? '运行中' : '已停用'}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1">
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={() => openEditDecoy(d)}
                                title="编辑伪装站"
                                aria-label={`编辑伪装站 ${d.domain}`}
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                onClick={() => openDeleteDecoy(d)}
                                title="删除伪装站"
                                aria-label={`删除伪装站 ${d.domain}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              {/* Mobile Card List */}
              <div className="md:hidden space-y-2.5">
                {decoys.map((d) => {
                  const { bound: boundCert, matched: matchedCert } = findDecoyCert(d);
                  const fallbackInbounds = findDecoyFallbackInbounds(d);
                  const certLabel =
                    boundCert?.share_domain ||
                    boundCert?.domain ||
                    matchedCert?.domain ||
                    '节点 ACME';
                  const certStatus = boundCert?.status ?? matchedCert?.status;
                  const certError = boundCert?.last_error || matchedCert?.last_error || '';
                  const tplLabel = templateLabelMap.get(d.template) ?? d.template;
                  const nodeLabel = d.node_name || serverNameMap.get(d.node_uuid) || d.node_uuid;

                  return (
                    <Card key={d.id} className="p-3.5 space-y-2.5">
                      <div className="flex items-start justify-between gap-2.5">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-semibold text-sm text-foreground break-all">
                              {d.domain}
                            </span>
                            {d.cf_credential_id && (
                              <Pill variant="success" className="font-sans">
                                A/AAAA
                              </Pill>
                            )}
                          </div>
                          <div className="text-[11px] text-muted-foreground truncate">
                            节点：{nodeLabel}
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <Pill variant={d.enabled ? 'success' : 'muted'}>
                            {d.enabled ? '运行中' : '已停用'}
                          </Pill>
                          <Switch
                            checked={d.enabled}
                            disabled={upsertDecoyMutation.isPending}
                            onChange={(next) => handleToggleDecoyEnabled(d, next)}
                            ariaLabel={`切换伪装站 ${d.domain} 启用状态`}
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-1 gap-1.5 rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">证书状态</span>
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="font-mono text-foreground truncate">{certLabel}</span>
                            {boundCert && boundCert.status === 'issued' ? (
                              <Pill variant="success">已绑定</Pill>
                            ) : certStatus === 'pending' ? (
                              <Pill variant="warning" className="inline-flex items-center gap-1">
                                <Loader2 className="h-3 w-3 animate-spin" />
                                签发中
                              </Pill>
                            ) : certStatus === 'failed' ? (
                              <span title={certError || '证书签发失败'}>
                                <Pill variant="error">签发失败</Pill>
                              </span>
                            ) : d.cf_credential_id ? (
                              <Pill variant="muted">待签发</Pill>
                            ) : null}
                          </div>
                        </div>
                        {certStatus === 'failed' && certError && (
                          <div className="text-[11px] text-destructive break-all">{certError}</div>
                        )}
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">模板 / 超时基线</span>
                          <span className="text-foreground text-right">
                            {tplLabel} · 禁KA 3s/5s
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">对外访问</span>
                          {fallbackInbounds.length > 0 ? (
                            <div className="flex flex-wrap items-center justify-end gap-1.5 min-w-0">
                              {fallbackInbounds.slice(0, 2).map((inb) => {
                                const port = inb.public_port || inb.port;
                                const url = `https://${d.domain}${port === 443 ? '' : `:${port}`}`;
                                return (
                                  <a
                                    key={inb.id}
                                    href={url}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="inline-flex items-center gap-1 font-mono text-primary hover:underline truncate"
                                  >
                                    <span className="truncate">{url}</span>
                                    <ExternalLink className="h-3 w-3 shrink-0" />
                                  </a>
                                );
                              })}
                            </div>
                          ) : (
                            <span className="text-muted-foreground text-right">
                              待入站引用（公网不可直连）
                            </span>
                          )}
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">内部回落</span>
                          <span className="font-mono text-muted-foreground">
                            仅本机 :8443 / :8080
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border/60">
                        <Pill variant="primary">
                          {d.enable_http80 ? ':80跳转' : `${d.max_conns}并发`}
                        </Pill>
                        <div className="flex items-center gap-1.5">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => openEditDecoy(d)}
                            aria-label={`编辑伪装站 ${d.domain}`}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                            <span>编辑</span>
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                            onClick={() => openDeleteDecoy(d)}
                            aria-label={`删除伪装站 ${d.domain}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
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
        </div>
      )}

      {/* TAB 2: Decoy Template Library (Built-in + User Uploaded ZIPs) */}
      {tab === 'templates' && (
        <div className="space-y-4">
          <Card className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 font-semibold text-foreground">
                <FolderArchive className="h-4 w-4 text-primary shrink-0" />
                <span>自定义伪装站静态模板库</span>
              </div>
              <p className="text-muted-foreground leading-relaxed">
                支持上传任意静态网站构建产物 <code className="font-mono">.zip</code>（需包含入口文件{' '}
                <code className="font-mono">index.html</code>，上限 25 MB，自动剥离外层目录与系统隐藏文件）。切换模板后由节点 Agent 按 SHA256 鉴权拉取并本地缓存托管，无需 Caddy 或 root 权限。
              </p>
            </div>
            <Button className="shrink-0" onClick={() => openUploadTemplateModal()}>
              <Upload className="h-3.5 w-3.5" />
              <span>上传模板 ZIP</span>
            </Button>
          </Card>

          {templatesQuery.isLoading ? (
            <LoadingBar text="正在加载模板库..." />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
              {templates.map((tpl) => (
                <Card key={tpl.id} className="p-4 flex flex-col justify-between gap-3">
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-semibold text-sm text-foreground truncate">
                            {tpl.name}
                          </span>
                          <Pill variant={tpl.builtin ? 'muted' : 'primary'}>
                            {tpl.builtin ? '内置' : '自定义 ZIP'}
                          </Pill>
                        </div>
                        <div className="font-mono text-[11px] text-muted-foreground truncate">
                          {tpl.id}
                        </div>
                      </div>
                      <Pill variant={tpl.usage_count > 0 ? 'success' : 'muted'} className="shrink-0">
                        {tpl.usage_count > 0 ? `${tpl.usage_count} 站点使用` : '未使用'}
                      </Pill>
                    </div>

                    {tpl.description && (
                      <p className="text-muted-foreground leading-relaxed line-clamp-2">
                        {tpl.description}
                      </p>
                    )}

                    {!tpl.builtin && (
                      <div className="rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 space-y-1 text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground">文件 / 压缩包大小</span>
                          <span className="font-mono text-foreground">
                            {tpl.file_count} 文件 · {formatBytesShort(tpl.size_bytes)}
                          </span>
                        </div>
                        {tpl.sha256 && (
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-muted-foreground">SHA256</span>
                            <span className="font-mono text-foreground">
                              {tpl.sha256.slice(0, 12)}
                            </span>
                          </div>
                        )}
                        {tpl.updated_at && (
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-muted-foreground">更新时间</span>
                            <span className="tabular-nums text-foreground">
                              {formatDateShort(tpl.updated_at)}
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-border/60">
                    {tpl.builtin ? (
                      <span className="text-[11px] text-muted-foreground">
                        Agent 内嵌零依赖静态页
                      </span>
                    ) : (
                      <>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => openUploadTemplateModal({ existing: tpl })}
                        >
                          <Upload className="h-3.5 w-3.5" />
                          <span>更新 ZIP</span>
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={tpl.usage_count > 0 || deleteTemplateMutation.isPending}
                          title={
                            tpl.usage_count > 0
                              ? '正被伪装站使用，请先切换模板后再删除'
                              : '删除自定义模板'
                          }
                          className="text-destructive hover:text-destructive hover:bg-destructive/10"
                          onClick={() => void handleDeleteTemplate(tpl)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>{tpl.usage_count > 0 ? '使用中' : '删除'}</span>
                        </Button>
                      </>
                    )}
                  </div>
                </Card>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Certs & Root Wildcard Certs */}
      {tab === 'certs' && (
        <div className="space-y-4">
          {/* Root Wildcard Certs Card */}
          <Card className="overflow-hidden">
            <div className="px-3.5 sm:px-4 py-3 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="min-w-0">
                <div className="font-semibold text-foreground">
                  面板 Root 通配符证书（主力推荐 · CF DNS-01 自动签发与扇出续期）
                </div>
                <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
                  私钥 AES-256-GCM 存主控库，下发至节点{' '}
                  <code className="font-mono break-all">/opt/lite-plus-agent/certs/</code>
                  ；到期前 30 天每 15 分钟自动续期并重推
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {certActionFeedback && (
                  <span className="text-[11px] text-[var(--success)] font-medium">
                    {certActionFeedback}
                  </span>
                )}
                <Button
                  variant="outline"
                  size="sm"
                  disabled={renewCertMutation.isPending}
                  onClick={() => void handleInspectRenewAll()}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${renewCertMutation.isPending ? 'animate-spin' : ''}`}
                  />
                  <span>立即巡检续期</span>
                </Button>
              </div>
            </div>
            {rootCerts.length === 0 ? (
              <div className="p-6 text-center text-muted-foreground">暂无 Root 通配符证书</div>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table className="min-w-[700px]">
                    <TableHeader>
                      <TableRow>
                        <TableHead className="px-4">通配符域名 (SAN)</TableHead>
                        <TableHead className="px-3">签发方式 &amp; CF 凭证</TableHead>
                        <TableHead className="px-3">签发者 / 指纹</TableHead>
                        <TableHead className="px-3">到期剩余</TableHead>
                        <TableHead className="px-3">已分发节点</TableHead>
                        <TableHead className="px-4 text-right">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {rootCerts.map((c) => {
                        const daysLeft = calcDaysLeft(c.expires_at);
                        const cfName =
                          (c.cf_credential_id && cfCredMap.get(c.cf_credential_id)?.name) ||
                          cfCreds.find((cr) =>
                            c.domain.toLowerCase().endsWith(cr.root_domain.toLowerCase()),
                          )?.name ||
                          '默认 CF 凭证';
                        const distributedNodes = nodeCerts.filter(
                          (nc) => nc.root_cert_id === c.id,
                        ).length;

                        return (
                          <TableRow key={c.id}>
                            <TableCell className="px-4 font-mono font-semibold whitespace-nowrap">
                              {c.domain}
                              <Pill variant="success" className="ml-1.5 font-sans text-[10px]">
                                自动续期
                              </Pill>
                            </TableCell>
                            <TableCell className="px-3 whitespace-nowrap">
                              CF DNS-01 · <span className="text-muted-foreground">{cfName}</span>
                            </TableCell>
                            <TableCell className="px-3 whitespace-nowrap">
                              {c.issuer || 'Let’s Encrypt'}
                              <span className="font-mono text-[10px] text-muted-foreground ml-1.5">
                                {c.fingerprint_sha256 ? c.fingerprint_sha256.slice(0, 12) : '--'}
                              </span>
                            </TableCell>
                            <TableCell className="px-3 tabular-nums whitespace-nowrap">
                              {c.status === 'pending' ? (
                                <Pill variant="warning" className="inline-flex items-center gap-1">
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                  签发中
                                </Pill>
                              ) : c.status === 'failed' ? (
                                <span title={c.last_error || '签发失败'}>
                                  <Pill variant="error">签发失败</Pill>
                                </span>
                              ) : daysLeft !== null ? (
                                <Pill
                                  variant={
                                    daysLeft <= 14 ? 'error' : daysLeft <= 30 ? 'warning' : 'success'
                                  }
                                >
                                  剩 {daysLeft} 天
                                </Pill>
                              ) : (
                                <Pill variant="success">已签发</Pill>
                              )}
                            </TableCell>
                            <TableCell className="px-3 tabular-nums whitespace-nowrap">
                              {distributedNodes} 台节点
                            </TableCell>
                            <TableCell className="px-4 text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  disabled={c.status !== 'issued'}
                                  onClick={() => openBindRootCert(c)}
                                >
                                  <Link2 className="h-3 w-3" />
                                  <span>绑定节点</span>
                                </Button>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  disabled={renewCertMutation.isPending || c.status === 'pending'}
                                  onClick={() =>
                                    renewCertMutation.mutate(c.id, {
                                      onSuccess: () => {
                                        setAsyncPollActive(true);
                                        setCertActionFeedback(
                                          `✓ 已提交 ${c.domain} 后台异步续期并扇出同步`,
                                        );
                                      },
                                      onError: (err) => setErrorState(err),
                                    })
                                  }
                                >
                                  <RefreshCw className="h-3 w-3" />
                                  <span>续期并扇出</span>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                  onClick={() =>
                                    deleteCertMutation.mutate(c.id, {
                                      onSuccess: () => setNotice(`证书「${c.domain}」已删除`),
                                      onError: (err) => setErrorState(err),
                                    })
                                  }
                                  title="删除证书"
                                  aria-label={`删除证书 ${c.domain}`}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>

                <div className="md:hidden space-y-2.5 p-3 bg-muted/20">
                  {rootCerts.map((c) => {
                    const daysLeft = calcDaysLeft(c.expires_at);
                    const cfName =
                      (c.cf_credential_id && cfCredMap.get(c.cf_credential_id)?.name) ||
                      cfCreds.find((cr) =>
                        c.domain.toLowerCase().endsWith(cr.root_domain.toLowerCase()),
                      )?.name ||
                      '默认 CF 凭证';
                    const distributedNodes = nodeCerts.filter(
                      (nc) => nc.root_cert_id === c.id,
                    ).length;

                    return (
                      <div
                        key={c.id}
                        className="rounded-xl border border-border bg-card p-3.5 shadow-sm space-y-2.5"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 space-y-1">
                            <div className="font-mono font-semibold text-sm text-foreground break-all">
                              {c.domain}
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Pill variant="primary">[root]</Pill>
                              <Pill variant="success">自动续期</Pill>
                            </div>
                          </div>
                          <div className="shrink-0 tabular-nums">
                            {c.status === 'pending' ? (
                              <Pill variant="warning" className="inline-flex items-center gap-1">
                                <Loader2 className="h-3 w-3 animate-spin" />
                                签发中
                              </Pill>
                            ) : c.status === 'failed' ? (
                              <span title={c.last_error || '签发失败'}>
                                <Pill variant="error">签发失败</Pill>
                              </span>
                            ) : daysLeft !== null ? (
                              <Pill
                                variant={
                                  daysLeft <= 14 ? 'error' : daysLeft <= 30 ? 'warning' : 'success'
                                }
                              >
                                剩 {daysLeft} 天
                              </Pill>
                            ) : (
                              <Pill variant="success">已签发</Pill>
                            )}
                          </div>
                        </div>
                        {c.status === 'failed' && c.last_error && (
                          <div className="text-[11px] text-destructive break-all">
                            {c.last_error}
                          </div>
                        )}

                        <div className="grid grid-cols-1 gap-1.5 rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 text-[11px]">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-muted-foreground shrink-0">签发方式</span>
                            <span className="text-foreground truncate">
                              CF DNS-01 · {cfName}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-muted-foreground shrink-0">签发者 / 指纹</span>
                            <span className="text-foreground truncate">
                              {c.issuer || 'Let’s Encrypt'}{' '}
                              <span className="font-mono text-[10px] text-muted-foreground">
                                {c.fingerprint_sha256 ? c.fingerprint_sha256.slice(0, 12) : '--'}
                              </span>
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-muted-foreground shrink-0">已分发 / 引用</span>
                            <span className="tabular-nums font-medium text-foreground">
                              {distributedNodes} 台节点
                            </span>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center justify-end gap-1.5 pt-2 border-t border-border/60">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={c.status !== 'issued'}
                            onClick={() => openBindRootCert(c)}
                          >
                            <Link2 className="h-3.5 w-3.5" />
                            <span>绑定节点</span>
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={renewCertMutation.isPending || c.status === 'pending'}
                            onClick={() =>
                              renewCertMutation.mutate(c.id, {
                                onSuccess: () => {
                                  setAsyncPollActive(true);
                                  setCertActionFeedback(
                                    `✓ 已提交 ${c.domain} 后台异步续期并扇出同步`,
                                  );
                                },
                                onError: (err) => setErrorState(err),
                              })
                            }
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                            <span>续期并扇出</span>
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                            onClick={() =>
                              deleteCertMutation.mutate(c.id, {
                                onSuccess: () => setNotice(`证书「${c.domain}」已删除`),
                                onError: (err) => setErrorState(err),
                              })
                            }
                            title="删除证书"
                            aria-label={`删除证书 ${c.domain}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </Card>

          {/* Node Certs Card */}
          <Card className="overflow-hidden">
            <div className="px-3.5 sm:px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold text-foreground">
                  节点级证书绑定（供入站 TLS 与伪装站引用 · 引用中禁止删除）
                </div>
                <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
                  支持 <code className="font-mono">root</code>（单级子域下发）、
                  <code className="font-mono">file</code>（本地文件每分钟指纹热载）与可选{' '}
                  <code className="font-mono">acme</code>（私钥永不离节点）
                </div>
              </div>
            </div>
            {nodeCerts.length === 0 ? (
              <div className="p-6 text-center text-muted-foreground">暂无节点级证书绑定</div>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table className="min-w-[820px]">
                    <TableHeader>
                      <TableRow>
                        <TableHead className="px-4">所属节点</TableHead>
                        <TableHead className="px-3">绑定域名</TableHead>
                        <TableHead className="px-3">本地路径</TableHead>
                        <TableHead className="px-3">模式</TableHead>
                        <TableHead className="px-3">到期时间</TableHead>
                        <TableHead className="px-3">引用关系</TableHead>
                        <TableHead className="px-4 text-right">保护状态</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {nodeCerts.map((c) => {
                        const daysLeft = calcDaysLeft(c.expires_at);
                        const refInbounds = inbounds.filter((i) => i.cert_id === c.id);
                        const refDecoys = decoys.filter((d) => d.cert_id === c.id);
                        const refNames = [
                          ...refInbounds.map((i) => `入站:${i.name}`),
                          ...refDecoys.map((d) => `伪装:${d.domain}`),
                        ];
                        const locked = refNames.length > 0;
                        const boundDomain = c.share_domain || c.domain || '—';
                        const localPath = c.mode === 'file' ? c.cert_path || '—' : '—';

                        return (
                          <TableRow key={c.id}>
                            <TableCell className="px-4 font-medium whitespace-nowrap">
                              {c.node_name || (c.node_uuid ? serverNameMap.get(c.node_uuid) : '--')}
                            </TableCell>
                            <TableCell className="px-3 font-mono whitespace-nowrap">
                              {boundDomain}
                            </TableCell>
                            <TableCell
                              className={`px-3 font-mono whitespace-nowrap max-w-[240px] truncate ${
                                localPath === '—' ? 'text-muted-foreground' : ''
                              }`}
                              title={
                                c.mode === 'file' && c.cert_path
                                  ? c.key_path
                                    ? `${c.cert_path} / ${c.key_path}`
                                    : c.cert_path
                                  : undefined
                              }
                            >
                              {localPath}
                            </TableCell>
                            <TableCell className="px-3 whitespace-nowrap">
                              <Pill variant={c.mode === 'root' ? 'primary' : 'muted'}>
                                {c.mode === 'root'
                                  ? 'root 统签下发'
                                  : c.mode === 'file'
                                    ? 'file 本地热载'
                                    : 'acme 单节点'}
                              </Pill>
                            </TableCell>
                            <TableCell className="px-3 tabular-nums whitespace-nowrap">
                              {c.status === 'pending' ? (
                                <Pill variant="warning" className="inline-flex items-center gap-1">
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                  签发中
                                </Pill>
                              ) : c.status === 'failed' ? (
                                <span title={c.last_error || '签发失败'}>
                                  <Pill variant="error">签发失败</Pill>
                                </span>
                              ) : (
                                <>
                                  {formatDateShort(c.expires_at)}
                                  {daysLeft !== null ? ` (${daysLeft}天)` : ''}
                                </>
                              )}
                            </TableCell>
                            <TableCell className="px-3 whitespace-nowrap text-muted-foreground">
                              {locked ? refNames.join(' · ') : '未绑定入站'}
                            </TableCell>
                            <TableCell className="px-4 text-right whitespace-nowrap">
                              {locked ? (
                                <Pill variant="warning">入站引用 · 禁删</Pill>
                              ) : (
                                <div className="inline-flex items-center justify-end gap-1.5">
                                  <Pill variant="muted">可解绑删除</Pill>
                                  <Button
                                    variant="ghost"
                                    size="icon"
                                    className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                    onClick={() =>
                                      deleteCertMutation.mutate(c.id, {
                                        onSuccess: () => setNotice('节点证书已解绑删除'),
                                        onError: (err) => setErrorState(err),
                                      })
                                    }
                                    title="解绑并删除节点证书"
                                    aria-label={`解绑并删除 ${c.share_domain || c.domain}`}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </Button>
                                </div>
                              )}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>

                <div className="md:hidden space-y-2.5 p-3 bg-muted/20">
                  {nodeCerts.map((c) => {
                    const daysLeft = calcDaysLeft(c.expires_at);
                    const refInbounds = inbounds.filter((i) => i.cert_id === c.id);
                    const refDecoys = decoys.filter((d) => d.cert_id === c.id);
                    const refNames = [
                      ...refInbounds.map((i) => `入站:${i.name}`),
                      ...refDecoys.map((d) => `伪装:${d.domain}`),
                    ];
                    const locked = refNames.length > 0;
                    const nodeLabel =
                      c.node_name || (c.node_uuid ? serverNameMap.get(c.node_uuid) : '--');
                    const boundDomain = c.share_domain || c.domain || '—';
                    const localPath = c.mode === 'file' ? c.cert_path || '—' : '—';

                    return (
                      <div
                        key={c.id}
                        className="rounded-xl border border-border bg-card p-3.5 shadow-sm space-y-2.5"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="font-mono font-semibold text-xs text-foreground break-all">
                              {boundDomain}
                            </div>
                            <div className="text-[11px] text-muted-foreground truncate">
                              节点：{nodeLabel}
                            </div>
                          </div>
                          <Pill variant={c.mode === 'root' ? 'primary' : 'muted'} className="shrink-0">
                            [{c.mode}]
                          </Pill>
                        </div>

                        <div className="grid grid-cols-1 gap-1.5 rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 text-[11px]">
                          <div className="flex items-start justify-between gap-2">
                            <span className="text-muted-foreground shrink-0">本地路径</span>
                            <span className="font-mono text-foreground text-right break-all">
                              {localPath}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-muted-foreground shrink-0">到期 / 状态</span>
                            <span className="tabular-nums text-foreground">
                              {c.status === 'pending' ? (
                                <Pill variant="warning" className="inline-flex items-center gap-1">
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                  签发中
                                </Pill>
                              ) : c.status === 'failed' ? (
                                <span title={c.last_error || '签发失败'}>
                                  <Pill variant="error">签发失败</Pill>
                                </span>
                              ) : (
                                <>
                                  {formatDateShort(c.expires_at)}
                                  {daysLeft !== null ? ` (剩 ${daysLeft} 天)` : ''}
                                </>
                              )}
                            </span>
                          </div>
                          {c.status === 'failed' && c.last_error && (
                            <div className="text-[11px] text-destructive break-all">
                              {c.last_error}
                            </div>
                          )}
                          <div className="flex items-start justify-between gap-2">
                            <span className="text-muted-foreground shrink-0">
                              引用计数 ({refNames.length})
                            </span>
                            <span className="text-foreground text-right break-all">
                              {locked ? refNames.join(' · ') : '未绑定入站'}
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center justify-between gap-2 pt-2 border-t border-border/60">
                          {locked ? (
                            <Pill variant="warning">入站引用 · 禁删</Pill>
                          ) : (
                            <>
                              <Pill variant="muted">可解绑删除</Pill>
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                onClick={() =>
                                  deleteCertMutation.mutate(c.id, {
                                    onSuccess: () => setNotice('节点证书已解绑删除'),
                                    onError: (err) => setErrorState(err),
                                  })
                                }
                                aria-label={`解绑并删除 ${c.share_domain || c.domain}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                <span>解绑删除</span>
                              </Button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </Card>
        </div>
      )}

      {/* Decoy Site Modal (.modal-md) */}
      <Modal
        open={decoyOpen}
        size="md"
        title={
          decoyDraft.id
            ? `编辑伪装站 · ${resolvedDecoyDomain || decoyDraft.domain}`
            : '新建节点伪装站'
        }
        subtitle="保存后秒级返回；匹配到 CF 凭证时将在后台异步同步 DNS 并默认签发单节点 ACME 证书（私钥不离节点）"
        onClose={() => setDecoyOpen(false)}
        footer={
          <>
            <Button variant="outline" onClick={() => setDecoyOpen(false)}>
              取消
            </Button>
            <Button
              disabled={
                upsertDecoyMutation.isPending || !resolvedDecoyDomain || !decoyDraft.node_uuid
              }
              onClick={() => void handleSaveDecoy()}
            >
              保存伪装站
            </Button>
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <div className="space-y-1.5">
            <Label>所属节点 *</Label>
            <AppSelect
              value={decoyDraft.node_uuid}
              onValueChange={(next) => setDecoyDraft({ ...decoyDraft, node_uuid: next })}
              placeholder="请选择节点"
              options={[
                { value: '', label: '请选择节点' },
                ...servers.map((s) => ({ value: s.uuid, label: s.name })),
              ]}
            />
          </div>
          <div className="space-y-1.5">
            <Label>CF DNS 凭证（决定后缀域名）</Label>
            <AppSelect
              value={decoyDraft.cf_credential_id}
              onValueChange={handleDecoyCfCredChange}
              options={[
                { value: '', label: '不使用 CF 自动化（手动输入完整域名）' },
                ...cfCreds.map((c) => ({
                  value: c.id,
                  label: `${c.name} (${c.root_domain})`,
                })),
              ]}
            />
          </div>
          <div className="space-y-1.5 sm:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <Label>伪装域名 *</Label>
              {activeDecoyRootDomain && resolvedDecoyDomain && (
                <span className="text-[11px] font-mono text-muted-foreground truncate">
                  {resolvedDecoyDomain}
                </span>
              )}
            </div>
            {activeDecoyRootDomain ? (
              <div className="flex items-stretch w-full">
                <Input
                  type="text"
                  value={decoyDraft.domain}
                  onChange={(e) => {
                    const raw = e.target.value;
                    const lower = raw.trim().toLowerCase().replace(/\.+$/, '');
                    let nextVal = raw;
                    if (lower === activeDecoyRootDomain) {
                      nextVal = '@';
                    } else if (lower.endsWith(`.${activeDecoyRootDomain}`)) {
                      nextVal = lower.slice(0, -(activeDecoyRootDomain.length + 1));
                    }
                    setDecoyDraft((prev) => ({
                      ...prev,
                      domain: nextVal,
                    }));
                  }}
                  placeholder={`输入前缀，如 ${serverNameMap.get(decoyDraft.node_uuid) || 'node1'}（填 @ 用根域）`}
                  className="font-mono rounded-r-none border-r-0 flex-1 min-w-0"
                />
                <span className="inline-flex h-8 shrink-0 items-center rounded-r-md border border-input bg-muted/60 px-2.5 text-xs font-mono text-muted-foreground select-none">
                  .{activeDecoyRootDomain}
                </span>
              </div>
            ) : (
              <Input
                type="text"
                value={decoyDraft.domain}
                onChange={(e) => {
                  const domain = e.target.value;
                  const matched = autoMatchCfCred(domain);
                  if (matched) {
                    const root = normalizeRootDomain(cfCredMap.get(matched)?.root_domain);
                    const split = splitDomainByRoot(domain, root);
                    setDecoyDraft((prev) => ({
                      ...prev,
                      domain: split.matched ? split.prefix : domain,
                      cf_credential_id: matched,
                      sync_dns: !prev.id ? true : prev.sync_dns,
                    }));
                    return;
                  }
                  setDecoyDraft((prev) => ({
                    ...prev,
                    domain,
                  }));
                }}
                placeholder="sub.example.com"
                className="font-mono"
              />
            )}
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <Label>静态站点模板</Label>
              <button
                type="button"
                onClick={() => openUploadTemplateModal({ selectForDecoy: true })}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
              >
                <Upload className="h-3 w-3" />
                <span>上传 ZIP 模板</span>
              </button>
            </div>
            <AppSelect
              value={decoyDraft.template}
              onValueChange={(next) =>
                setDecoyDraft({
                  ...decoyDraft,
                  template: next,
                })
              }
              options={templateSelectOptions}
            />
          </div>
          <div className="space-y-1.5">
            <Label>独立并发连接上限</Label>
            <NumberInput
              min={16}
              value={decoyDraft.max_conns}
              onChange={(v) => setDecoyDraft({ ...decoyDraft, max_conns: v })}
              className={NUMBER_INPUT_CLASS}
            />
          </div>
          <div className="space-y-1.5 sm:col-span-2">
            <Label>关联证书 (cert_id)</Label>
            <AppSelect
              value={decoyDraft.cert_id}
              onValueChange={(next) => setDecoyDraft({ ...decoyDraft, cert_id: next })}
              options={[
                { value: '', label: '自动签发单节点 ACME 证书（默认 · 私钥不离节点）' },
                ...certs.map((c) => ({
                  value: c.id,
                  label: `[${c.mode}] ${c.share_domain || c.domain}${
                    c.node_uuid ? ` (${serverNameMap.get(c.node_uuid) || c.node_uuid.slice(0, 8)})` : ''
                  }`,
                })),
              ]}
            />
          </div>
          <div className="flex items-center justify-between gap-3 p-3 rounded-lg bg-muted/50 border border-border">
            <div className="min-w-0">
              <div className="font-medium text-foreground">启用伪装站</div>
              <div className="text-[11px] text-muted-foreground">
                关闭后停止该节点内置双回环伪装服务
              </div>
            </div>
            <Switch
              checked={decoyDraft.enabled}
              onChange={(next) => setDecoyDraft({ ...decoyDraft, enabled: next })}
              ariaLabel="启用伪装站"
            />
          </div>
          <div className="flex items-center justify-between gap-3 p-3 rounded-lg bg-muted/50 border border-border">
            <div className="min-w-0">
              <div className="font-medium text-foreground">开启公网 :80 → 301 HTTPS</div>
              <div className="text-[11px] text-muted-foreground">基于 CAP_NET_BIND_SERVICE</div>
            </div>
            <Switch
              checked={decoyDraft.enable_http80}
              onChange={(next) => setDecoyDraft({ ...decoyDraft, enable_http80: next })}
              ariaLabel="开启公网 80 跳转"
            />
          </div>
          <label className="sm:col-span-2 flex items-center justify-between gap-3 p-3 rounded-lg bg-muted/50 border border-border cursor-pointer">
            <div className="min-w-0">
              <div className="font-medium text-foreground">同步 CF A/AAAA 解析记录 (sync_dns)</div>
              <div className="text-[11px] text-muted-foreground">
                由主控面板调用 Cloudflare DNS API 自动写入该节点的 A/AAAA 解析（Agent 永不接触 CF Token）
              </div>
            </div>
            <Checkbox
              disabled={!decoyDraft.cf_credential_id}
              checked={Boolean(decoyDraft.sync_dns && decoyDraft.cf_credential_id)}
              onCheckedChange={(next) => setDecoyDraft({ ...decoyDraft, sync_dns: next === true })}
            />
          </label>
        </div>
      </Modal>

      {/* Delete Decoy Site Modal (.modal-sm) */}
      <Modal
        open={Boolean(deleteDecoyTarget)}
        size="sm"
        title="删除伪装站"
        subtitle={deleteDecoyTarget ? `确认删除伪装站「${deleteDecoyTarget.domain}」？` : undefined}
        onClose={() => setDeleteDecoyTarget(null)}
        footer={
          <>
            <Button variant="outline" onClick={() => setDeleteDecoyTarget(null)}>
              取消
            </Button>
            <Button
              variant="destructive"
              disabled={deleteDecoyMutation.isPending}
              onClick={() => void handleConfirmDeleteDecoy()}
            >
              {deleteDecoyMutation.isPending ? '删除中...' : '确认删除'}
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <div className="text-muted-foreground leading-relaxed">
            删除后将自动下发最新配置至节点，停止该域名的内置双回环伪装服务。
          </div>
          {deleteDecoyTarget?.cf_credential_id && (
            <label className="flex items-start justify-between gap-3 p-3 rounded-lg bg-muted/50 border border-border cursor-pointer">
              <div className="min-w-0">
                <div className="font-medium text-foreground">
                  同步删除 Cloudflare DNS 解析 (A/AAAA)
                </div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  后台异步删除 <span className="font-mono">{deleteDecoyTarget.domain}</span> 的 A/AAAA 记录；若面板或其他服务仍在使用此域名，请取消勾选
                </div>
              </div>
              <Checkbox
                checked={deleteDecoyDNS}
                onCheckedChange={(next) => setDeleteDecoyDNS(next === true)}
              />
            </label>
          )}
        </div>
      </Modal>

      {/* Bind Root Wildcard Cert to Node Modal (.modal-sm) */}
      <Modal
        open={Boolean(bindCertTarget)}
        size="sm"
        title={`绑定通配符证书到节点 · ${bindCertTarget?.domain ?? ''}`}
        subtitle="将主控 Root 通配符证书分发至指定 VPS 并生成对应单级子域节点证书"
        onClose={() => setBindCertTarget(null)}
        footer={
          <>
            <Button variant="outline" onClick={() => setBindCertTarget(null)}>
              取消
            </Button>
            <Button
              disabled={
                bindRootCertMutation.isPending || !bindNodeUuid || !resolvedBindShareDomain
              }
              onClick={() => void handleBindRootCert()}
            >
              {bindRootCertMutation.isPending ? '下发中...' : '确认绑定并下发'}
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          <div className="space-y-1.5">
            <Label>目标节点 *</Label>
            <AppSelect
              value={bindNodeUuid}
              onValueChange={(next) => {
                setBindNodeUuid(next);
                const srvName = serverNameMap.get(next);
                if (srvName && (!bindShareDomain.trim() || servers.some((s) => s.name === bindShareDomain.trim()))) {
                  setBindShareDomain(srvName);
                }
              }}
              placeholder="请选择节点"
              options={[
                { value: '', label: '请选择节点' },
                ...servers.map((s) => ({ value: s.uuid, label: s.name })),
              ]}
            />
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <Label>分配单级子域名 (share_domain) *</Label>
              {bindRootDomain && resolvedBindShareDomain && (
                <span className="text-[11px] font-mono text-muted-foreground truncate">
                  {resolvedBindShareDomain}
                </span>
              )}
            </div>
            {bindRootDomain ? (
              <div className="flex items-stretch w-full">
                <Input
                  type="text"
                  value={bindShareDomain}
                  onChange={(e) => {
                    const raw = e.target.value;
                    const lower = raw.trim().toLowerCase().replace(/\.+$/, '');
                    if (lower === bindRootDomain) {
                      setBindShareDomain('@');
                    } else if (lower.endsWith(`.${bindRootDomain}`)) {
                      setBindShareDomain(lower.slice(0, -(bindRootDomain.length + 1)));
                    } else {
                      setBindShareDomain(raw);
                    }
                  }}
                  placeholder={`输入前缀，如 ${serverNameMap.get(bindNodeUuid) || 'node1'}（填 @ 用根域）`}
                  className="font-mono rounded-r-none border-r-0 flex-1 min-w-0"
                />
                <span className="inline-flex h-8 shrink-0 items-center rounded-r-md border border-input bg-muted/60 px-2.5 text-xs font-mono text-muted-foreground select-none">
                  .{bindRootDomain}
                </span>
              </div>
            ) : (
              <Input
                type="text"
                value={bindShareDomain}
                onChange={(e) => setBindShareDomain(e.target.value)}
                placeholder="us1.example.com"
                className="font-mono"
              />
            )}
          </div>
        </div>
      </Modal>

      {/* Cert Create Modal (.modal-md) */}
      <Modal
        open={certOpen}
        size="md"
        title="签发 / 绑定证书"
        subtitle="优先推荐 Root 通配符统签下发；File 模式支持节点本地证书每分钟指纹热载"
        onClose={() => setCertOpen(false)}
        footer={
          <>
            <Button variant="outline" onClick={() => setCertOpen(false)}>
              取消
            </Button>
            <Button
              disabled={
                createCertMutation.isPending ||
                !resolvedCertDomain ||
                (certDraft.mode !== 'root' && !certDraft.node_uuid)
              }
              onClick={() => void handleCreateCert()}
            >
              提交
            </Button>
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <div className="space-y-1.5 sm:col-span-2">
            <Label>证书模式</Label>
            <AppSelect
              value={certDraft.mode}
              onValueChange={(next) => handleCertModeChange(next as CertItem['mode'])}
              options={[
                { value: 'root', label: 'root（面板通配符证书 CF DNS-01 统签）' },
                { value: 'file', label: 'file（节点本地文件路径）' },
                { value: 'acme', label: 'acme（单节点 CSR 签发，私钥不离节点）' },
              ]}
            />
          </div>
          {certDraft.mode !== 'file' && (
            <div className={`space-y-1.5 ${certDraft.mode === 'root' ? 'sm:col-span-2' : ''}`}>
              <Label>CF DNS 凭证（决定后缀域名）</Label>
              <AppSelect
                value={certDraft.cf_credential_id}
                onValueChange={handleCertCfCredChange}
                options={[
                  { value: '', label: '自动匹配（手动输入完整域名）' },
                  ...cfCreds.map((c) => ({
                    value: c.id,
                    label: `${c.name} (${c.root_domain})`,
                  })),
                ]}
              />
            </div>
          )}
          {certDraft.mode !== 'root' && (
            <div className="space-y-1.5">
              <Label>绑定节点 *</Label>
              <AppSelect
                value={certDraft.node_uuid}
                onValueChange={(next) => setCertDraft({ ...certDraft, node_uuid: next })}
                placeholder="请选择节点"
                options={[
                  { value: '', label: '请选择节点' },
                  ...servers.map((s) => ({ value: s.uuid, label: s.name })),
                ]}
              />
            </div>
          )}
          <div className={`space-y-1.5 ${certDraft.mode === 'file' ? '' : 'sm:col-span-2'}`}>
            <div className="flex items-center justify-between gap-2">
              <Label>域名 *</Label>
              {activeCertRootDomain && resolvedCertDomain && (
                <span className="text-[11px] font-mono text-muted-foreground truncate">
                  {resolvedCertDomain}
                </span>
              )}
            </div>
            {activeCertRootDomain ? (
              <div className="flex items-stretch w-full">
                <Input
                  type="text"
                  value={certDraft.domain}
                  onChange={(e) => {
                    const raw = e.target.value;
                    const lower = raw.trim().toLowerCase().replace(/\.+$/, '');
                    let nextVal = raw;
                    if (lower === `*.${activeCertRootDomain}`) {
                      nextVal = '*';
                    } else if (lower === activeCertRootDomain) {
                      nextVal = '@';
                    } else if (lower.endsWith(`.${activeCertRootDomain}`)) {
                      nextVal = lower.slice(0, -(activeCertRootDomain.length + 1));
                    }
                    setCertDraft((prev) => ({ ...prev, domain: nextVal }));
                  }}
                  placeholder={
                    certDraft.mode === 'root'
                      ? `留空或填 * 签发 *.${activeCertRootDomain}，或填子域前缀`
                      : `输入前缀，如 ${serverNameMap.get(certDraft.node_uuid) || 'node1'}（填 @ 用根域）`
                  }
                  className="font-mono rounded-r-none border-r-0 flex-1 min-w-0"
                />
                <span className="inline-flex h-8 shrink-0 items-center rounded-r-md border border-input bg-muted/60 px-2.5 text-xs font-mono text-muted-foreground select-none">
                  .{activeCertRootDomain}
                </span>
              </div>
            ) : (
              <Input
                type="text"
                value={certDraft.domain}
                onChange={(e) => {
                  const domain = e.target.value;
                  if (certDraft.mode !== 'file') {
                    const matched = autoMatchCfCred(domain);
                    if (matched) {
                      const root = normalizeRootDomain(cfCredMap.get(matched)?.root_domain);
                      const lower = domain.trim().toLowerCase().replace(/\.+$/, '');
                      const nextPrefix =
                        lower === `*.${root}`
                          ? '*'
                          : splitDomainByRoot(domain, root).prefix;
                      setCertDraft((prev) => ({
                        ...prev,
                        domain: nextPrefix,
                        cf_credential_id: matched,
                      }));
                      return;
                    }
                  }
                  setCertDraft((prev) => ({ ...prev, domain }));
                }}
                placeholder={certDraft.mode === 'root' ? '*.example.com' : 'node.example.com'}
                className="font-mono"
              />
            )}
          </div>
          {certDraft.mode === 'file' && (
            <>
              <div className="space-y-1.5">
                <Label>证书文件路径 (cert_path)</Label>
                <Input
                  type="text"
                  value={certDraft.cert_path}
                  onChange={(e) => setCertDraft({ ...certDraft, cert_path: e.target.value })}
                  placeholder="/opt/lite-plus-agent/certs/fullchain.pem"
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label>私钥文件路径 (key_path)</Label>
                <Input
                  type="text"
                  value={certDraft.key_path}
                  onChange={(e) => setCertDraft({ ...certDraft, key_path: e.target.value })}
                  placeholder="/opt/lite-plus-agent/certs/privkey.pem"
                  className="font-mono"
                />
              </div>
            </>
          )}
        </div>
      </Modal>
      {/* Upload Custom Decoy Template ZIP Modal */}
      <Modal
        open={tplUploadOpen}
        size="md"
        title={tplSlugLocked ? `更新自定义模板 · ${tplUploadSlug}` : '上传伪装站模板压缩包 (.zip)'}
        subtitle="上传静态网站构建产物压缩包（需含 index.html，最大 25MB），保存后可在新建/编辑伪装站时直接选用"
        onClose={() => setTplUploadOpen(false)}
        footer={
          <>
            <Button variant="outline" onClick={() => setTplUploadOpen(false)}>
              取消
            </Button>
            <Button
              disabled={!tplUploadFile || uploadTemplateMutation.isPending}
              onClick={() => void handleUploadTemplateSubmit()}
            >
              {uploadTemplateMutation.isPending ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>上传解析中...</span>
                </>
              ) : (
                <>
                  <Upload className="h-3.5 w-3.5" />
                  <span>确认上传</span>
                </>
              )}
            </Button>
          </>
        }
      >
        <input
          ref={tplFileInputRef}
          type="file"
          accept=".zip,application/zip"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            setTplUploadFile(f);
            const base = f.name.replace(/\.zip$/i, '');
            if (!tplUploadName.trim()) {
              setTplUploadName(base);
            }
            if (!tplSlugLocked && !tplUploadSlug.trim()) {
              const autoSlug = base
                .toLowerCase()
                .replace(/[^a-z0-9_-]+/g, '-')
                .replace(/^-+|-+$/g, '')
                .slice(0, 40);
              if (autoSlug) setTplUploadSlug(autoSlug);
            }
            e.target.value = '';
          }}
        />
        <div className="space-y-3.5">
          <div className="space-y-1.5">
            <Label>选择模板压缩包 (.zip) *</Label>
            <button
              type="button"
              onClick={() => tplFileInputRef.current?.click()}
              className="w-full rounded-xl border border-dashed border-border hover:border-primary/60 bg-muted/30 hover:bg-muted/50 px-4 py-5 text-center transition-colors"
            >
              <FolderArchive className="h-6 w-6 mx-auto text-primary mb-1.5" />
              {tplUploadFile ? (
                <div className="space-y-0.5">
                  <div className="font-mono text-xs font-semibold text-foreground break-all">
                    {tplUploadFile.name}
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    {formatBytesShort(tplUploadFile.size)} · 点击重新选择
                  </div>
                </div>
              ) : (
                <div className="space-y-0.5">
                  <div className="text-xs font-medium text-foreground">
                    点击选择本地 .zip 静态网站模板包
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    自动识别并剥离单层外包目录，剔除 __MACOSX / .DS_Store，上限 25MB
                  </div>
                </div>
              )}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label>模板显示名称</Label>
              <Input
                value={tplUploadName}
                onChange={(e) => setTplUploadName(e.target.value)}
                placeholder="例如：极简摄影作品集"
              />
            </div>
            <div className="space-y-1.5">
              <Label>模板英文标识 (slug，选填)</Label>
              <Input
                value={tplUploadSlug}
                disabled={tplSlugLocked}
                onChange={(e) => setTplUploadSlug(e.target.value)}
                placeholder="留空自动生成，如 portfolio"
                className="font-mono"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label>备注说明（选填）</Label>
            <Input
              value={tplUploadDesc}
              onChange={(e) => setTplUploadDesc(e.target.value)}
              placeholder="例如：HTML5 UP 静态个人主页模板"
            />
          </div>
        </div>
      </Modal>
    </section>
  );
}
