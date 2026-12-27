// Payments on an exchange row. The face shows the `paid` chip, the payer-book
// state and the one fact about the other book; the checks expansion lists each
// recorded step with who stated it and the amount as recorded. Chips are
// HoverChips (spans), never buttons: the row's button count is pinned.
import { paymentLine, paymentRecords, providerPaymentLine } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, tipped, type PaneViews } from '@/features/capsules/components/ViewerTree'
import { StatusBadge, type StatusBadgeTone } from '@/components/ui/StatusBadge'
import type { PayerBook } from '@/features/capsules/api/sidecarTypes'
import {
  providerSettlementView,
  settlementEntryViews,
  settlementRowView
} from '@/features/capsules/lib/settlement-view'
import { shortId } from '@/features/capsules/lib/short-id'
import {
  SETTLEMENT_PAID_TOOLTIP,
  SETTLEMENT_TERMS_TOOLTIP,
  SETTLEMENT_PROVIDER_BOOK_TOOLTIP,
  SETTLEMENT_PROVIDER_PAID_TOOLTIP
} from '@/features/capsules/lib/tooltip-copy'

const tip = (key: string, text: string) => ({ key, text })

const badge = tipped(({ attrs, children }) => (
  <span>
    <StatusBadge size="caption" tone={attrs['data-tone'] as StatusBadgeTone}>
      {children}
    </StatusBadge>
  </span>
))

const VIEWS: PaneViews = {
  payment: styled('flex flex-wrap items-center gap-2 text-xs'),
  badge,
  'payment-faint': (part) =>
    part.attrs['data-tip'] ? tipped(styled('text-fg-faint'))(part) : styled('text-fg-faint')(part),
  'payment-amount': styled('tabular-nums text-fg-dim'),
  'payment-note': styled('text-fg-dim'),
  'payment-records': styled('flex flex-col gap-1 rounded border border-border-soft px-3 py-2'),
  'payment-records-heading': styled('type-caption text-fg-faint'),
  'payment-records-list': styled('flex flex-col gap-1'),
  'payment-record': styled('flex flex-wrap items-center gap-x-2 gap-y-1 text-xs'),
  'payment-phase': styled('text-foreground'),
  'payment-source': tipped(styled('rounded border border-border-soft px-1 text-[11px] text-fg-dim')),
  'payment-hash': styled('font-mono text-fg-faint')
}

export function SettlementStrip({ settlement }: { settlement: PayerBook | null | undefined }) {
  const view = settlementRowView(settlement)
  if (!view) return null
  return (
    <ViewerTree
      node={paymentLine({
        label: 'payment',
        stateKey: view.stateKey,
        chip: {
          text: view.chipLabel,
          tone: view.chip === 'paid' ? 'accent' : 'muted',
          tip: tip(`settlement:${view.chip}`, view.chip === 'paid' ? SETTLEMENT_PAID_TOOLTIP : SETTLEMENT_TERMS_TOOLTIP)
        },
        state: { text: view.label, tone: view.tone, tip: tip(`settlement_state:${view.stateKey}`, view.tooltip) },
        providerBook: {
          text: view.providerBook,
          tip: tip('settlement:provider_book', SETTLEMENT_PROVIDER_BOOK_TOOLTIP)
        },
        // #410: what the wallet paid for this exchange first, then the metered
        // bill, each named and never summed; then what the signed records say
        // about the part the bill didn't use.
        walletPaid: view.walletPaid,
        finalAmount: view.finalAmount,
        depositKept: view.unbilled,
        termsNote: view.termsNote
      })}
      views={VIEWS}
    />
  )
}

/** This node's own book as the provider of a paid exchange it served: who
 *  paid, the state its wallet reported, and the delivered watermark. */
export function ProviderSettlementStrip({
  settlement,
  requester
}: {
  settlement: PayerBook | null | undefined
  requester: string | null | undefined
}) {
  const view = providerSettlementView(settlement, requester)
  if (!view) return null
  return (
    <ViewerTree
      node={providerPaymentLine({
        label: 'payment as provider',
        stateKey: view.stateKey,
        served: {
          text: 'served for pay',
          tone: 'accent',
          tip: tip('settlement:served_for_pay', SETTLEMENT_PROVIDER_PAID_TOOLTIP)
        },
        state: {
          text: view.label,
          tone: view.tone,
          tip: tip(`provider_settlement_state:${view.stateKey}`, view.tooltip)
        },
        whoPaid: view.whoPaid,
        delivered: view.delivered,
        termsNote: view.termsNote
      })}
      views={VIEWS}
    />
  )
}

export function SettlementEntries({
  settlement,
  perspective = 'payer'
}: {
  settlement: PayerBook | null | undefined
  perspective?: 'payer' | 'provider'
}) {
  if (!settlement || settlement.entries.length === 0) return null
  return (
    <ViewerTree
      node={paymentRecords({
        label: 'payment records',
        heading:
          perspective === 'provider'
            ? 'Payment records as the provider, as this node sealed them'
            : 'Payment records, as this node sealed them',
        records: settlementEntryViews(settlement.entries, perspective, settlement.billed_usage).map((entry) => ({
          phase: entry.phase,
          source: {
            text: entry.sourceLabel,
            tip: tip(`settlement_source:${entry.sourceKey ?? 'unrecognised'}`, entry.sourceTooltip)
          },
          amount: entry.amount,
          payment: entry.paymentHash
            ? { text: ['payment ', shortId(entry.paymentHash)], hash: entry.paymentHash }
            : null,
          walletNote: entry.walletNote,
          referenceNote: entry.referenceNote
        }))
      })}
      views={VIEWS}
    />
  )
}
