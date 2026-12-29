// What the Requests tab opens with (#389): what this node's wallet paid and
// received today and this week, and a notice for every agreement whose spend
// passed its own cap. Nothing is drawn for a node with no payment.
import { moneyTotals } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, type PaneViews } from '@/features/capsules/components/ViewerTree'
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import type { PayerBook, UnmatchedPayment } from '@/features/capsules/api/sidecarTypes'
import { amountText, overCapNotices, periodTotals } from '@/features/capsules/lib/amounts'
import { formatExchangeTimestamp } from '@/features/capsules/lib/local-time'
import { unlistedReceivedText, unmatchedPaymentText } from '@/features/capsules/lib/settlement-view'

const MONEY_VIEWS: PaneViews = {
  money: styled('flex flex-col gap-1'),
  'money-totals': styled('flex flex-wrap gap-x-4 gap-y-1 text-sm text-foreground'),
  'money-total': styled('tabular-nums'),
  'money-label': styled('text-fg-dim'),
  'money-amount': styled('font-semibold'),
  'money-also': styled('font-normal text-fg-faint'),
  'money-unlisted': styled('text-xs text-fg-dim'),
  'money-notice': styled(
    'rounded-[var(--radius)] border border-destructive px-2 py-1 text-xs font-semibold text-destructive'
  )
}

export function MoneySummary({
  rows,
  unlisted,
  unmatched = [],
  now = new Date()
}: {
  rows: readonly ExchangeLedgerRow[]
  /** The money received that no row lists (`settlement_provider_unlisted`). */
  unlisted?: readonly PayerBook[]
  /** Payments made that no request is known for (`settlement_unmatched`). */
  unmatched?: readonly UnmatchedPayment[]
  now?: Date
}) {
  const totals = periodTotals(rows, now, undefined, unlisted, unmatched)
  const lines: [string, number][] = [
    ['Paid today', totals.spentToday],
    ['Paid this week', totals.spentWeek],
    ['Received today', totals.earnedToday],
    ['Received this week', totals.earnedWeek]
  ]
  const shown = lines.filter(([, msat]) => msat > 0)
  const notices = overCapNotices(rows)
  return (
    <>
      <ViewerTree
        node={moneyTotals({
          totals: shown.map(([label, msat]) => {
            const [recorded, ...rest] = amountText(msat).split(' · ')
            return { label, amount: recorded, also: rest.length > 0 ? [' · ', rest.join(' · ')] : null }
          }),
          unlisted: totals.unlistedWeek > 0 ? ['Includes ', unlistedReceivedText(totals.unlistedWeek)] : null,
          notices
        })}
        views={MONEY_VIEWS}
      />
      {unmatched.map((payment) => (
        <p className="text-xs text-foreground" data-money-unmatched="true" key={payment.payment_hash}>
          {unmatchedPaymentText(
            payment,
            typeof payment.settled_at_ms === 'number'
              ? formatExchangeTimestamp(new Date(payment.settled_at_ms).toISOString())
              : null
          )}
        </p>
      ))}
      {shown.length > 0 && (
        <p className="text-xs text-fg-dim" data-money-scope>
          Counts only payments the host reported, not a wallet balance.
        </p>
      )}
    </>
  )
}
