// What a paid row leads with (#389): the amount, in the recorded unit (msat)
// with sats beside it (#424),
// as the row's own wallet reported it, and the page's spent and earned totals
// for today and this week. Pure, so the rules are tested without the page.
import type { PaneCRow, PayerBook, UnmatchedPayment } from '@/features/capsules/api/sidecarTypes'
import { localDayKey } from '@/features/capsules/lib/local-time'
import { overCapText, spendPassedCap } from '@/features/capsules/lib/agreement-view'
import {
  bookKey,
  walletPaidMsat,
  walletPaymentsTimed,
  walletReceivedMsat
} from '@/features/capsules/lib/settlement-view'

type Books = { settlement?: PayerBook | null; provider_settlement?: PayerBook | null }

export function satsText(msat: number): string {
  return `${(msat / 1000).toLocaleString('en-US', { maximumFractionDigits: 3 })} ${msat === 1000 ? 'sat' : 'sats'}`
}

/** "3,100 msat · 3.1 sats". */
export function amountText(msat: number): string {
  return `${msat.toLocaleString('en-US')} msat · ${satsText(msat)}`
}

export type HeadlineAmount = { kind: 'paid' | 'received'; msat: number; text: string }

/** The amount a paid row leads with: what this node's wallet paid, or, on a
 *  served row, what it credited. `null` when no wallet reported a payment. */
export function headlineAmount(row: Books): HeadlineAmount | null {
  const paid = row.settlement ? walletPaidMsat(row.settlement) : 0
  if (paid > 0) return { kind: 'paid', msat: paid, text: amountText(paid) }
  const received = row.provider_settlement ? walletReceivedMsat(row.provider_settlement) : 0
  return received > 0 ? { kind: 'received', msat: received, text: amountText(received) } : null
}

/** What a payer's row leads with: the metered bill when a wallet paid and the
 *  bill recorded differs from that payment (the payment may be a deposit, and
 *  the row's small text still says what the wallet paid, #679), else
 *  `headlineAmount`. The wallet payment itself is never replaced: the chat line
 *  reads `headlineAmount`, and the period totals read the wallet entries. */
export function rowHeadline(row: Books): { kind: 'paid' | 'received' | 'billed'; text: string } | null {
  const headline = headlineAmount(row)
  const bill = row.settlement?.final_accounted_msat
  if (headline?.kind === 'paid' && typeof bill === 'number' && bill !== headline.msat) {
    return { kind: 'billed', text: amountText(bill) }
  }
  return headline
}

export type PeriodTotals = {
  spentToday: number
  spentWeek: number
  earnedToday: number
  earnedWeek: number
  /** The part of `earnedWeek` no request lists. */
  unlistedWeek: number
}

/** The Monday of the local week a local day key falls in. */
function weekStartKey(dayKey: string): string {
  const day = new Date(`${dayKey}T00:00:00Z`)
  const sinceMonday = (day.getUTCDay() + 6) % 7
  day.setUTCDate(day.getUTCDate() - sinceMonday)
  return day.toISOString().slice(0, 10)
}

/** Spent (this node's wallet paid) and earned (it credited) for today and the
 *  local week starting Monday, over the rows given, each request once, plus
 *  `unlisted`: the provider books no row carries. A payment is dated by its
 *  own record, never its row's, so it stays on its day when the request
 *  appears; one with no time is in no period. `now` and `timeZone` are for
 *  tests. */
export function periodTotals(
  rows: readonly { raw: PaneCRow }[],
  now: Date,
  timeZone?: string,
  unlisted: readonly PayerBook[] = [],
  unmatched: readonly UnmatchedPayment[] = []
): PeriodTotals {
  const today = localDayKey(now, timeZone)
  const weekStart = weekStartKey(today)
  const totals: PeriodTotals = { spentToday: 0, spentWeek: 0, earnedToday: 0, earnedWeek: 0, unlistedWeek: 0 }
  const counted = new Set<string>()
  const dayOf = (at: string | null) => {
    const time = new Date(at ?? '')
    const key = Number.isNaN(time.getTime()) ? null : localDayKey(time, timeZone)
    return key === null || key > today || key < weekStart ? null : key
  }
  const add = (side: 'paid' | 'received', msat: number, key: string) => {
    if (side === 'paid') {
      totals.spentWeek += msat
      if (key === today) totals.spentToday += msat
    } else {
      totals.earnedWeek += msat
      if (key === today) totals.earnedToday += msat
    }
  }
  const paidHashes = new Set<string>()
  for (const row of rows) {
    const sides: ['settlement' | 'provider_settlement', 'paid' | 'received'][] = [
      ['settlement', 'paid'],
      ['provider_settlement', 'received']
    ]
    for (const [field, side] of sides) {
      const book = row.raw[field]
      if (!book) continue
      // Counted once however many rows carry its book.
      for (const payment of walletPaymentsTimed(book, side)) {
        const once = `${side}:${bookKey(book, row.raw)}:${payment.key}`
        if (counted.has(once)) continue
        const key = dayOf(payment.at)
        if (key === null) continue
        counted.add(once)
        if (side === 'paid' && payment.hash) paidHashes.add(payment.hash)
        add(side, payment.msat, key)
      }
    }
  }
  // No row carries these (their ids are joined nowhere), so nothing to dedupe.
  for (const book of unlisted) {
    for (const payment of walletPaymentsTimed(book, 'received')) {
      const key = dayOf(payment.at)
      if (key === null) continue
      add('received', payment.msat, key)
      totals.unlistedWeek += payment.msat
    }
  }
  // Paid for no known request; one a row already shows is not counted again,
  // and one with no time falls in no period.
  for (const payment of unmatched) {
    if (paidHashes.has(payment.payment_hash) || typeof payment.settled_at_ms !== 'number') continue
    const key = dayOf(new Date(payment.settled_at_ms).toISOString())
    if (key !== null) add('paid', payment.amount_msat, key)
  }
  return totals
}

/** One line per agreement whose cumulative spend passed its own cap: the
 *  highest figure any of its rows reports against that agreement's cap, never
 *  the page's total against one cap. A provider's row is not a spend. */
export function overCapNotices(rows: readonly { raw: PaneCRow }[]): string[] {
  const byAgreement = new Map<string, { observed: number; lower: boolean; cap: number; digest?: string }>()
  for (const { raw } of rows) {
    const agreement = raw.agreement
    if (!agreement || !agreement.spend || !spendPassedCap(agreement)) continue
    const key = agreement.acceptance_digest ?? `cap:${agreement.spend.spend_cap_msat}`
    const seen = byAgreement.get(key)
    if (!seen || agreement.spend.observed_msat > seen.observed) {
      byAgreement.set(key, {
        observed: agreement.spend.observed_msat,
        lower: agreement.spend.lower_bound,
        cap: agreement.spend.spend_cap_msat,
        digest: agreement.acceptance_digest
      })
    }
  }
  return [...byAgreement.values()].map((v) =>
    overCapText({ observed_msat: v.observed, lower_bound: v.lower, spend_cap_msat: v.cap }, v.digest)
  )
}
