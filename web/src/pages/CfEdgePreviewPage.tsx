import { Cloud, KeyRound, Shield } from 'lucide-react';
import { useState } from 'react';
import { CfsmThemeManager } from '@/components/probe/CfsmThemeManager';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { AppSelect } from '@/components/ui/select';
import {
  useCfEdgeConfig,
  useServers,
  useSshTempActionMutation,
} from '../api/endpoints';
import type { ServerItem } from '../api/types';
import { FeedbackBanner, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';

export function CfEdgePreviewPage() {
  const serversQuery = useServers();
  const edgeQuery = useCfEdgeConfig();
  const sshTempMutation = useSshTempActionMutation();

  const [pageTab, setPageTab] = useState<'themes' | 'ssh'>('themes');
  const [knockServer, setKnockServer] = useState<ServerItem | null>(null);
  const [knockScope, setKnockScope] = useState<'my_ip' | 'all'>('my_ip');
  const [knockTtlSec, setKnockTtlSec] = useState(1800);
  const [knockFeedback, setKnockFeedback] = useState<string | null>(null);
  const [knockError, setKnockError] = useState<unknown>(null);

  const handleAdminPreviewSsh = async (action: 'open' | 'close') => {
    if (!knockServer) return;
    setKnockError(null);
    setKnockFeedback(null);
    try {
      await sshTempMutation.mutateAsync({
        node_uuid: knockServer.uuid,
        action,
        scope: knockScope,
        ttl_sec: knockTtlSec,
      });
      setKnockFeedback(
        action === 'open'
          ? `已对 ${knockServer.name} 开启临时 SSH（范围：${knockScope === 'all' ? '全部 IP' : '当前来源 IP'}，时长：${knockTtlSec} 秒）`
          : `已关闭 ${knockServer.name} 的临时 SSH 放行`,
      );
      setKnockServer(null);
    } catch (e) {
      setKnockError(e);
    }
  };

  const visibleServers = (serversQuery.data ?? []).filter((s) => !s.hidden);

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <PageTabs
          active={pageTab}
          onChange={(v) => setPageTab(v as 'themes' | 'ssh')}
          tabs={[
            { key: 'themes', label: 'CFSM 探针与主题库' },
            { key: 'ssh', label: '边缘 SSH 应急通道' },
          ]}
        />
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Cloud className="h-3.5 w-3.5 text-primary" />
          <span>Cloudflare Worker 公开探针与管理面隔离运行</span>
        </div>
      </div>

      {pageTab === 'themes' ? (
        <CfsmThemeManager />
      ) : (
        <div className="space-y-4">
          <FeedbackBanner error={knockError} success={knockFeedback} />

          <Card className="p-4 space-y-2">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Shield className="h-4 w-4 text-primary" />
              <span>隔离式边缘 SSH 2FA 应急通道（/{edgeQuery.data?.probe_admin_uuid || '<probe_admin_uuid>'}）</span>
            </div>
            <p className="text-xs text-muted-foreground">
              公开探针首页（<code className="font-mono">/</code>）严格只读，绝不渲染任何 SSH 入口；仅当通过独立的高熵 UUID 路径访问并校验 TOTP 时才可向{' '}
              <code className="font-mono">SSH_SECRET_KV</code> 入队临时放行指令。下方可直接通过控制面会话下发临时 SSH 开关测试。
            </p>
          </Card>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {visibleServers.map((s) => (
              <Card key={s.uuid} className="p-4 flex flex-col justify-between gap-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-semibold text-sm truncate">{s.name}</div>
                    <div className="text-[11px] text-muted-foreground font-mono mt-0.5">
                      {s.region_override || s.region || '--'} · SSH :{s.ssh_port || 22}
                    </div>
                  </div>
                  <Pill variant={s.online ? 'success' : 'error'}>
                    {s.online ? '在线' : '离线'}
                  </Pill>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  className="w-full"
                  onClick={() => {
                    setKnockError(null);
                    setKnockFeedback(null);
                    setKnockServer(s);
                  }}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>临时开启 / 关闭 SSH</span>
                </Button>
              </Card>
            ))}
          </div>

          <Modal
            open={Boolean(knockServer)}
            onClose={() => setKnockServer(null)}
            title={`临时 SSH 控制 · ${knockServer?.name ?? ''}`}
            footer={
              <>
                <Button variant="outline" size="sm" onClick={() => setKnockServer(null)}>
                  取消
                </Button>
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={sshTempMutation.isPending}
                  onClick={() => void handleAdminPreviewSsh('close')}
                >
                  关闭临时放行
                </Button>
                <Button
                  size="sm"
                  disabled={sshTempMutation.isPending}
                  onClick={() => void handleAdminPreviewSsh('open')}
                >
                  开启临时 SSH
                </Button>
              </>
            }
          >
            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label className="text-xs">放行来源范围</Label>
                <AppSelect
                  value={knockScope}
                  onValueChange={(v) => setKnockScope(v as 'my_ip' | 'all')}
                  options={[
                    { value: 'my_ip', label: '仅放行当前管理来源 IP' },
                    { value: 'all', label: '放行全部公网 IP' },
                  ]}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs">有效时长（秒）</Label>
                <Input
                  type="number"
                  min={60}
                  max={86400}
                  value={knockTtlSec}
                  onChange={(e) => setKnockTtlSec(Number(e.target.value) || 1800)}
                />
              </div>
            </div>
          </Modal>
        </div>
      )}
    </div>
  );
}
