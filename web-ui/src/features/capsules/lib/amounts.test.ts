// The amount a paid row leads with, the day and week totals, and the cap
// warning (#389).
import { describe, expect, it } from 'vitest'
import type { PaneCRow, PayerBook } from '@/features/capsules/api/sidecarTypes'
import { agreementView } from '@/features/capsules/lib/agreement-view'
import { amountText, headlineAmount, rowHeadline, overCapNotices, periodTotals } from '@/features/capsules/lib/amounts'

const wallet = (amount: number, extra: object = {}, ids: string[] = []) =>
  ({
    state: 'settled',
    terms_digests: [],
    exchange_ids: ids,
    entries: [
      { source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: amount, segment: 0, ...extra }
    ]
  }) as unknown as PayerBook

// Each wallet entry without a time of its own is sealed at the row's time.
const row = (key: string, fields: object, timestamp: string | null = '2026-12-10T15:00:00Z') => {
  const sealed = Object.fromEntries(
    Object.entries(fields).map(([name, value]) => [
      name,
      name.endsWith('settlement')
        ? {
            ...(value as PayerBook),
            entries: (value as PayerBook).entries.map((entry) => ({ ...entry, timestamp: entry.timestamp ?? timestamp }))
          }
        : value
    ])
  )
  return { timestamp, raw: { exchange_key: key, ...sealed } as unknown as PaneCRow }
}

describe('the amount a paid row leads with', () => {
  it('is sats with msat beside it, from the wallet that paid or credited', () => {
    expect(amountText(3100)).toBe('3.1 sats · 3,100 msat')
    expect(amountText(1000)).toBe('1 sat · 1,000 msat')
    expect(headlineAmount({ settlement: wallet(3100) })).toMatchObject({ kind: 'paid', text: '3.1 sats · 3,100 msat' })
    expect(headlineAmount({ provider_settlement: wallet(1000, { credited_msat: 990, fee_msat: 10 }) })).toMatchObject({
      kind: 'received',
      msat: 990
    })
  })

  it('is nothing for a row no wallet paid', () => {
    expect(headlineAmount({})).toBeNull()
    const invoiced = {
      state: 'outcome_not_reported',
      terms_digests: [],
      entries: [{ source: 'host', phase: 'input_invoice_observed', amount_msat: 5 }]
    }
    expect(headlineAmount({ settlement: invoiced as unknown as PayerBook })).toBeNull()
  })
})

describe('the amount a row leads with when a metered bill is recorded (#679)', () => {
  it('leads with the bill, not the deposit the wallet paid, and never changes the wallet figure', () => {
    const deposit = { ...(wallet(1000) as unknown as PayerBook), final_accounted_msat: 17 } as PayerBook
    expect(rowHeadline({ settlement: deposit })).toEqual({ kind: 'billed', text: '0.017 sats · 17 msat billed' })
    expect(headlineAmount({ settlement: deposit })).toMatchObject({ kind: 'paid', msat: 1000 })
    // A bill equal to the payment, or no bill, leaves the wallet figure.
    const exact = { ...deposit, final_accounted_msat: 1000 } as PayerBook
    expect(rowHeadline({ settlement: exact })).toMatchObject({ kind: 'paid', msat: 1000 })
    expect(rowHeadline({ settlement: wallet(3100) })).toMatchObject({ kind: 'paid' })
  })
})

describe('spent and earned totals', () => {
  const tz = 'UTC'
  // Thursday 2026-12-10; its week starts Monday 2026-12-07.
  const now = new Date('2026-12-10T18:00:00Z')

  it('counts today and the Monday-started week, each request once', () => {
    const rows = [
      row('a', { settlement: wallet(3000, {}, ['ex-a']) }, '2026-12-10T01:00:00Z'),
      row('a2', { settlement: wallet(3000, {}, ['ex-a']) }, '2026-12-10T01:00:00Z'),
      row('b', { settlement: wallet(1000) }, '2026-12-07T00:30:00Z'),
      row('c', { settlement: wallet(500) }, '2026-12-06T23:59:00Z'),
      row('d', { provider_settlement: wallet(1000, { credited_msat: 990 }) }, '2026-12-09T12:00:00Z'),
      row('e', { settlement: wallet(70) }, null)
    ]
    expect(periodTotals(rows, now, tz)).toEqual({ spentToday: 3000, spentWeek: 4000, earnedToday: 0, earnedWeek: 990, unlistedWeek: 0 })
  })

  it('dates each payment by its own record, not by the request that ends later', () => {
    // A deposit paid on Sunday and the final payment on Monday, one request.
    const book = {
      state: 'settled',
      terms_digests: [],
      exchange_ids: ['ex-x'],
      entries: [
        {
          source: 'wallet_reported',
          phase: 'input_settlement_observed',
          amount_msat: 700,
          segment: 0,
          capsule_id: 'e1',
          timestamp: '2026-12-06T23:00:00Z'
        },
        {
          source: 'wallet_reported',
          phase: 'output_settlement_observed',
          amount_msat: 300,
          segment: 1,
          capsule_id: 'e2',
          timestamp: '2026-12-07T01:00:00Z'
        }
      ]
    } as unknown as PayerBook
    const rows = [
      row('x', { settlement: book }, '2026-12-07T02:00:00Z'),
      row('x2', { settlement: book }, '2026-12-07T02:00:00Z')
    ]
    expect(periodTotals(rows, now, tz).spentWeek).toBe(300)
  })

  it('does not count rows from the future or a day before the week', () => {
    const rows = [
      row('f', { settlement: wallet(9) }, '2026-12-11T00:00:00Z'),
      row('g', { settlement: wallet(8) }, '2026-12-06T12:00:00Z')
    ]
    expect(periodTotals(rows, now, tz)).toEqual({ spentToday: 0, spentWeek: 0, earnedToday: 0, earnedWeek: 0, unlistedWeek: 0 })
  })
})

describe('money no request lists', () => {
  const now = new Date('2026-12-10T18:00:00Z')
  // A deposit and a final payment on one book, no row for either.
  const book = {
    state: 'settled',
    terms_digests: [],
    exchange_ids: ['ex-skipped'],
    entries: [
      { source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 1000, segment: 0, capsule_id: 'd', timestamp: '2026-12-10T01:00:00Z' },
      { source: 'wallet_reported', phase: 'output_settlement_observed', amount_msat: 300, credited_msat: 290, segment: 1, capsule_id: 'f', timestamp: '2026-12-09T01:00:00Z' }
    ]
  } as unknown as PayerBook

  it('is in the received totals, with the part named', () => {
    expect(periodTotals([], now, 'UTC', [book])).toMatchObject({ earnedToday: 1000, earnedWeek: 1290, unlistedWeek: 1290 })
  })

  it('counts once on its own day when it later joins a row', () => {
    const joined = [{ raw: { exchange_key: 'k', provider_settlement: book } as unknown as PaneCRow }]
    expect(periodTotals(joined, now, 'UTC', [])).toMatchObject({ earnedToday: 1000, earnedWeek: 1290, unlistedWeek: 0 })
  })

  it('is in no period when it has no time, row or no row', () => {
    const untimed = { ...book, entries: book.entries.map((e) => ({ ...e, timestamp: null })) } as unknown as PayerBook
    const joined = [{ timestamp: '2026-12-10T15:00:00Z', raw: { exchange_key: 'k', provider_settlement: untimed } as unknown as PaneCRow }]
    expect(periodTotals([], now, 'UTC', [untimed]).earnedWeek).toBe(0)
    expect(periodTotals(joined, now, 'UTC').earnedWeek).toBe(0)
  })
})

describe('the cap warning', () => {
  const agreement = (digest: string, observed: number, cap: number, over = true, lower = false) => ({
    coverage: over ? 'over_cap' : 'covered',
    side: 'requester',
    acceptance_digest: digest,
    spend: {
      observed_msat: observed,
      lower_bound: lower,
      spend_cap_msat: cap,
      basis: 'agent_origin_assertion',
      observed_by: 'x'
    }
  })

  it('is judged per agreement and cumulatively, with both numbers and the not-enforced words', () => {
    // Every request is 500 msat, under the 900 msat cap; the running total passes it.
    const rows = [
      row('1', { agreement: agreement('A', 500, 900, false) }),
      row('2', { agreement: agreement('A', 1000, 900) }),
      row('3', { agreement: agreement('B', 40, 5000, false) })
    ]
    const notices = overCapNotices(rows)
    expect(notices).toEqual([
      "Spent 1,000 msat against a 900 msat cap (the cap of agreement A, not this node's overall spending limit). This plugin does not stop spending at the cap."
    ])
  })

  it('says at least when the observed amount is a lower bound, and skips a provider row', () => {
    expect(overCapNotices([row('1', { agreement: agreement('A', 2000, 900, true, true) })])[0]).toContain(
      'at least 2,000 msat'
    )
    expect(overCapNotices([row('2', { agreement: { ...agreement('A', 2000, 900), side: 'provider' } })])).toEqual([])
  })

  it('is not hidden by a request-count limit reached first', () => {
    const counted = { ...agreement('A', 1000, 900), coverage: 'over_count' }
    expect(overCapNotices([row('1', { agreement: counted })])).toHaveLength(1)
    expect(agreementView(counted as never, true)?.overCap).toContain('Spent 1,000 msat against a 900 msat cap')
  })

  it('appears on the row as its own warning, apart from the neutral statuses', () => {
    const view = agreementView(agreement('A', 26100, 3000) as never, true)
    expect(view?.overCap).toContain('Spent 26,100 msat against a 3,000 msat cap')
    // Names whose cap it is, so a reader can tell it from the node's overall limit (#679).
    expect(view?.overCap).toContain("the cap of agreement A, not this node's overall spending limit")
    expect(agreementView({ ...agreement('A', 26100, 3000), acceptance_digest: undefined } as never, true)?.overCap).toContain(
      "the agreement's own cap, not this node's overall spending limit"
    )
    expect(agreementView(agreement('A', 26100, 3000) as never, true, true)?.overCap).toBeNull()
    expect(agreementView(agreement('A', 10, 3000, false) as never, true)?.overCap).toBeNull()
  })
})
