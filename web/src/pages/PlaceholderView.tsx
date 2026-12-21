import { useState } from 'react';
import { Modal, type ModalSize } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import type { NavItemDef } from '../layouts/nav';

interface PlaceholderViewProps {
  item: NavItemDef;
}

export function PlaceholderView({ item }: PlaceholderViewProps) {
  const [modalSize, setModalSize] = useState<ModalSize | null>(null);
  const [sampleSwitch, setSampleSwitch] = useState(true);

  return (
    <section className="space-y-5 text-xs">
      <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold">{item.pageTitle}</h2>
              <Pill variant={item.badgeVariant}>{item.badgeText}</Pill>
            </div>
            <p className="text-[var(--muted-foreground)]">
              Milestone 1 契约底座已锁死，等待 Phase 2 并行 Worker 填充业务视图与接口。
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[var(--muted-foreground)]">开关基元</span>
            <Switch
              checked={sampleSwitch}
              onChange={setSampleSwitch}
              ariaLabel="示例开关"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] space-y-1">
            <div className="text-[11px] text-[var(--muted-foreground)]">路由路径</div>
            <div className="font-mono text-[var(--code-foreground)]">{item.path}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] space-y-1">
            <div className="text-[11px] text-[var(--muted-foreground)]">锁定后端 API 前缀</div>
            <div className="font-mono text-[var(--code-foreground)]">{item.apiPrefix}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] space-y-1">
            <div className="text-[11px] text-[var(--muted-foreground)]">Phase 2 归属 Worker</div>
            <div className="font-medium">{item.ownerWorker}</div>
          </div>
        </div>

        <div className="pt-2 flex flex-wrap items-center gap-2">
          <span className="text-[var(--muted-foreground)]">固定高度 3 档弹框基元验证：</span>
          <button
            type="button"
            onClick={() => setModalSize('lg')}
            className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] transition"
          >
            预览 .modal-lg
          </button>
          <button
            type="button"
            onClick={() => setModalSize('md')}
            className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] transition"
          >
            预览 .modal-md
          </button>
          <button
            type="button"
            onClick={() => setModalSize('sm')}
            className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] transition"
          >
            预览 .modal-sm
          </button>
        </div>
      </div>

      <Modal
        open={modalSize !== null}
        size={modalSize ?? 'md'}
        title={`固定高度弹框规范 · .modal-${modalSize ?? 'md'}`}
        subtitle="头部、Tab 与底部固定 shrink-0，仅中间内容区滚动，切换标签绝不跳动"
        onClose={() => setModalSize(null)}
        footer={
          <button
            type="button"
            onClick={() => setModalSize(null)}
            className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
          >
            关闭
          </button>
        }
      >
        <div className="p-3.5 rounded-lg soft-primary-box space-y-1.5">
          <div className="font-semibold">当前档位：.modal-{modalSize ?? 'md'}</div>
          <p className="text-[var(--muted-foreground)]">
            规范锁定：.modal-lg = min(690px, 88vh)、.modal-md = min(560px, 84vh)、.modal-sm = min(500px, 82vh)。
          </p>
        </div>
      </Modal>
    </section>
  );
}
