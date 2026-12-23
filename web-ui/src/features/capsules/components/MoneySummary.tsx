// What the Requests tab opens with (#389): what this node's wallet paid and
// received today and this week, and a notice for every agreement whose spend
// passed its own cap. Nothing is drawn for a node with no payment.
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import type { PayerBook } from '@/features/capsules/api/sidecarTypes'
import { MoneyText } from '@/features/capsules/components/MoneyText'
import { amountText, overCapNotices, periodTotals } from '@/features/capsules/lib/amounts'
import { unlistedReceivedText } from '@/features/capsules/lib/settlement-view'

export function MoneySummary({
  rows,
  unlisted,
  now = new Date()
}: {
  rows: readonly ExchangeLedgerRow[]
  /** The money received that no row lists (`settlement_provider_unlisted`). */
  unlisted?: readonly PayerBook[]
  now?: Date
}) {
  const totals = periodTotals(rows, now, undefined, unlisted)
  const lines: [string, number][] = [
    ['Paid today', totals.spentToday],
    ['Paid this week', totals.spentWeek],
    ['Received today', totals.earnedToday],
    ['Received this week', totals.earnedWeek]
  ]
  const shown = lines.filter(([, msat]) => msat > 0)
  const notices = overCapNotices(rows)
  if (shown.length === 0 && notices.length === 0) return null
  return (
    <div className="flex flex-col gap-1" data-testid="money-summary">
      {shown.length > 0 ? (
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-foreground">
          {shown.map(([label, msat]) => (
            <span className="tabular-nums" data-money-total={label} key={label}>
              <span className="text-fg-dim">{label}: </span>
              <span className="font-semibold">
                <MoneyText text={amountText(msat)} />
              </span>
            </span>
          ))}
        </p>
      ) : null}
      {totals.unlistedWeek > 0 ? (
        <p className="text-xs text-fg-dim" data-money-unlisted="true">
          Includes {unlistedReceivedText(totals.unlistedWeek)}
        </p>
      ) : null}
      {notices.map((notice) => (
        <p
          className="rounded-[var(--radius)] border border-destructive px-2 py-1 text-xs font-semibold text-destructive"
          data-over-cap-notice="true"
          key={notice}
          role="alert"
        >
          {notice}
        </p>
      ))}
    </div>
  )
}
