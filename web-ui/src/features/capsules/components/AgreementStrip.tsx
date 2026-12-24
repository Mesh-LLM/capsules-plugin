// The service evidence agreement on an exchange row (docs/AGREEMENTS.md).
// Chips are HoverChips (spans), never buttons: the row's button count is
// pinned.
import { agreementLine } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, tipped, type PaneViews } from '@/features/capsules/components/ViewerTree'
import { StatusBadge, type StatusBadgeTone } from '@/components/ui/StatusBadge'
import type { AgreementCoverage } from '@/features/capsules/api/sidecarTypes'
import { agreementView } from '@/features/capsules/lib/agreement-view'
import { AGREEMENT_SIDE_TOOLTIP, AGREEMENT_SPEND_TOOLTIP } from '@/features/capsules/lib/tooltip-copy'

const AGREEMENT_VIEWS: PaneViews = {
  agreement: styled('flex flex-wrap items-center gap-2 text-xs'),
  badge: tipped(({ attrs, children }) => (
    <span>
      <StatusBadge size="caption" tone={attrs['data-tone'] as StatusBadgeTone}>
        {children}
      </StatusBadge>
    </span>
  )),
  'agreement-side': tipped(styled('text-fg-dim')),
  'agreement-count': styled('tabular-nums text-fg-dim'),
  'over-cap': styled('rounded-[var(--radius)] border border-destructive px-1.5 py-0.5 font-semibold text-destructive'),
  'agreement-spend': styled('tabular-nums text-fg-dim'),
  'agreement-spend-source': tipped(styled('text-fg-faint'))
}

export function AgreementStrip({
  agreement,
  paid,
  servedForPay = false
}: {
  agreement: AgreementCoverage | undefined
  paid: boolean
  /** This node served the exchange for pay: the payer's cap isn't shown. */
  servedForPay?: boolean
}) {
  const view = agreementView(agreement, paid, servedForPay)
  if (!view) return null
  const tip = (key: string, text: string) => ({ key, text })
  return (
    <ViewerTree
      node={agreementLine({
        label: 'service evidence agreement',
        coverageKey: view.coverageKey,
        coverage:
          view.label !== null
            ? { text: view.label, tone: view.tone, tip: tip(`agreement_coverage:${view.coverageKey}`, view.tooltip) }
            : null,
        finding: view.finding
          ? { text: view.finding.label, tip: tip(`agreement_finding:${view.finding.key}`, view.finding.tooltip) }
          : null,
        side: view.side ? { text: view.side, tip: tip('agreement:side', AGREEMENT_SIDE_TOOLTIP) } : null,
        count: view.count,
        overCap: view.overCap,
        spend: view.spend
          ? {
              text: view.spend,
              source: 'spend cap: agent-origin assertion',
              tip: tip('agreement:spend_cap', AGREEMENT_SPEND_TOOLTIP)
            }
          : null
      })}
      views={AGREEMENT_VIEWS}
    />
  )
}
