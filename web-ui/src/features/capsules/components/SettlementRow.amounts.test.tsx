import { render } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { ProviderSettlementStrip, SettlementEntries, SettlementStrip } from '@/features/capsules/components/SettlementRow'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

// Mesh-LLM/capsules-plugin#391 item 3: amounts are proportional with tabular
// figures; monospace is kept for ids and hashes.
describe('SettlementEntries amounts', () => {
  it('sets the amount in tabular figures, not monospace, and keeps the payment id monospace', () => {
    const book = {
      observed_by: 'payer',
      state: 'settled',
      terms_digests: [],
      entries: [
        {
          capsule_id: 's1',
          timestamp: null,
          phase: 'final_accounted',
          source: 'wallet_reported',
          segment: null,
          payment_hash: 'abcdef0123456789',
          amount_msat: 3100
        }
      ]
    }
    const { container } = render(<SettlementEntries settlement={book as never} />)
    const spans = Array.from(container.querySelectorAll('li span'))
    const amount = spans.find((el) => /3100 msat/.test(el.textContent ?? ''))
    expect(amount).toBeTruthy()
    expect(amount!.className).toContain('tabular-nums')
    expect(amount!.className).not.toContain('font-mono')
    const id = spans.find((el) => /^payment /.test(el.textContent ?? ''))
    expect(id!.className).toContain('font-mono')
  })
})

const entry = (phase: string, extra: Record<string, unknown> = {}) => ({
  capsule_id: phase,
  timestamp: null,
  phase,
  source: 'wallet_reported',
  segment: 0,
  payment_hash: 'abcdef0123456789',
  amount_msat: 3100,
  ...extra
})
const paid = {
  observed_by: 'payer',
  state: 'settled',
  terms_digests: ['a', 'b'],
  final_accounted_msat: 3000,
  agreed_msat: 4000,
  refundable: false,
  delivered_tokens: 12,
  entries: [entry('terms_accepted'), entry('input_settlement_observed'), entry('final_accounted', { source: 'later_source' })]
}
const books: [string, unknown][] = [
  ['no book', null],
  ['terms only', { observed_by: 'payer', state: 'terms_only', terms_digests: [], entries: [] }],
  ['paid, two terms', paid],
  ['matched by segment only', { ...paid, matched_by_segment_only: true }],
  ['unrecognised state', { ...paid, state: 'later_state' }]
]

describe('the payment strips', () => {
  it.each(books)('as payer: %s', (_, book) => {
    render(<SettlementStrip settlement={book as never} />)
  })

  it.each(books)('as provider: %s', (_, book) => {
    render(<ProviderSettlementStrip requester={'e'.repeat(64)} settlement={book as never} />)
  })

  it.each(['payer', 'provider'] as const)('records, as %s', (perspective) => {
    render(<SettlementEntries perspective={perspective} settlement={paid as never} />)
  })

  it('no records', () => {
    render(<SettlementEntries settlement={{ ...paid, entries: [] } as never} />)
  })

  it('a provider with no counterparty', () => {
    render(<ProviderSettlementStrip requester={null} settlement={paid as never} />)
  })
})

// The facts each case above drew, pinned as markup before the pane moves to a
// viewer module (#733): the module must reproduce it unchanged.
afterEach(() => expect(paneSnapshot(document.body)).toMatchSnapshot())
