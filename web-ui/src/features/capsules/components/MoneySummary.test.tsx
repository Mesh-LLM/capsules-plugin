import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { MoneySummary } from '@/features/capsules/components/MoneySummary'
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

afterEach(cleanup)

const paidRow = {
  timestamp: '2026-12-10T15:00:00Z',
  raw: {
    exchange_key: 'k',
    settlement: {
      state: 'settled',
      terms_digests: [],
      entries: [{ source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 3100, segment: 0, timestamp: '2026-12-10T15:00:00Z' }]
    },
    agreement: {
      coverage: 'over_cap',
      side: 'requester',
      acceptance_digest: 'A',
      spend: { observed_msat: 26100, lower_bound: false, spend_cap_msat: 3000, basis: 'agent_origin_assertion', observed_by: 'x' }
    }
  }
} as unknown as ExchangeLedgerRow

describe('what the Requests tab opens with', () => {
  it('leads with paid totals and a loud cap notice', () => {
    render(<MoneySummary now={new Date('2026-12-10T18:00:00Z')} rows={[paidRow]} />)
    expect(screen.getByText('Paid today:')).toBeInTheDocument()
    // The recorded unit, then the other in grey beside it (#424).
    expect(document.querySelector('[data-money-total]')).toHaveTextContent('3,100 msat · 3.1 sats')
    expect(screen.getAllByText('· 3.1 sats')[0]).toHaveClass('text-fg-faint')
    expect(screen.getByRole('alert')).toHaveTextContent('Spent 26,100 msat against a 3,000 msat cap')
    expect(screen.getByText(/^Counts only payments the host reported, not/)).toBeInTheDocument()
  })

  it('draws nothing for a node with no payment', () => {
    const { container } = render(<MoneySummary rows={[{ timestamp: null, raw: { exchange_key: 'z' } } as unknown as ExchangeLedgerRow]} />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('what else the summary says', () => {
  const received = {
    state: 'settled',
    terms_digests: [],
    entries: [{ source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 500, segment: 0, timestamp: '2026-12-10T15:00:00Z' }]
  }

  it('received money, with what no request lists', () => {
    render(<MoneySummary now={new Date('2026-12-10T18:00:00Z')} rows={[]} unlisted={[received as never]} />)
    expect(screen.getByText(/^Includes /)).toBeInTheDocument()
  })

  it('a cap notice with no total in the period', () => {
    render(<MoneySummary now={new Date('2027-03-10T18:00:00Z')} rows={[paidRow]} />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
  })
})

// The facts each case above drew, pinned as markup before the pane moves to a
// viewer module (#733): the module must reproduce it unchanged.
afterEach(() => expect(paneSnapshot(document.body)).toMatchSnapshot())

describe('a payment no request is known for (ln-payments-plugin#71)', () => {
  const now = new Date('2026-12-29T18:00:00Z')
  const paid = { ticket_id: 't', peer_id: '284a8bb62c0491b1', amount_msat: 1000, payment_hash: 'h1' }

  it('says so and counts it as paid today, once per payment', () => {
    render(<MoneySummary rows={[]} unmatched={[{ ...paid, settled_at_ms: now.getTime() }]} now={now} />)
    expect(screen.getByText(/paid to 284a8bb62c at .*; no request on this device matches it\./)).toBeInTheDocument()
    expect(screen.getByText('Paid today:')).toBeInTheDocument()
  })

  it('counts no period for one with no time', () => {
    render(<MoneySummary rows={[]} unmatched={[paid]} now={now} />)
    expect(screen.getByText(/at an unknown time/)).toBeInTheDocument()
    expect(screen.queryByText('Paid today:')).not.toBeInTheDocument()
  })
})
