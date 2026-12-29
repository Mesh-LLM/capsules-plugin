import { describe, expect, it } from 'vitest'
import type { PaneCRow, PayerBook, PeerSettlementCounts } from '@/features/capsules/api/sidecarTypes'
import {
  NOT_REFUNDABLE_TEXT,
  peerSettlementText,
  providerSettlementView,
  settlementCloseCounts,
  settlementCloseLine,
  settlementEntryViews,
  settlementRowView,
  unjoinedSettlementText,
  providerSettlementText
} from '@/features/capsules/lib/settlement-view'

function book(state: string): PayerBook {
  return {
    observed_by: 'payer',
    state,
    terms_digests: ['t'.repeat(64)],
    provider_book: 'not_available',
    entries: [
      {
        capsule_id: 'c1',
        timestamp: '2026-09-27T00:00:00Z',
        phase: 'output_invoice_issued',
        source: 'provider_asserted',
        segment: 1,
        payment_hash: 'b'.repeat(64),
        amount_msat: 123457
      },
      {
        capsule_id: 'c2',
        timestamp: '2026-09-27T00:00:01Z',
        phase: 'output_settlement_observed',
        source: 'wallet_reported',
        segment: 1,
        payment_hash: 'b'.repeat(64),
        amount_msat: 123457
      }
    ]
  }
}

function paneRow(key: string, settlement: PayerBook | null): PaneCRow {
  return {
    exchange_key: key,
    role_tag: 'ASKED',
    header_state: 'absent',
    properties: null,
    has_issue: false,
    mine: { state: 'present-unverified', capsule_id: 'd'.repeat(64) },
    theirs: { state: 'absent', capsule_id: null },
    unilateral: true,
    timestamp: '2026-09-27T00:00:00Z',
    settlement
  }
}

describe('settlementRowView', () => {
  it('renders nothing for an exchange with no payment records, never an unpaid state', () => {
    expect(settlementRowView(null)).toBeNull()
    expect(settlementRowView(undefined)).toBeNull()
  })

  it('names the payer-book state and always says the provider’s book is not available', () => {
    const view = settlementRowView(book('settled'))
    expect(view?.label).toBe('settled · your wallet')
    expect(view?.tone).toBe('good')
    expect(view?.providerBook).toBe('provider’s book: not available')
    expect(settlementRowView(book('no_settlement_seen'))?.label).toBe('unmatched invoice')
    expect(settlementRowView(book('unmatched_settlement'))?.tone).toBe('bad')
  })

  it('shows an unrecognised state as recorded instead of mapping it onto a known one', () => {
    const view = settlementRowView(book('refunded'))
    expect(view?.stateKey).toBe('unrecognised')
    expect(view?.label).toBe('refunded')
  })
})

describe('settlementRowView refinements', () => {
  it('terms accepted with no invoice reads "terms accepted", not paid', () => {
    expect(settlementRowView(book('terms_only'))?.chip).toBe('terms')
    expect(settlementRowView(book('terms_only'))?.chipLabel).toBe('terms accepted')
    expect(settlementRowView(book('settled'))?.chip).toBe('paid')
  })

  it('a settlement matched by segment alone says it had no reference, never the same-reference sentence', () => {
    const view = settlementRowView({ ...book('settled'), matched_by_segment_only: true })
    expect(view?.stateKey).toBe('settled_without_reference')
    expect(view?.label).toBe('settled · your wallet · no reference')
    expect(view?.tooltip).not.toMatch(/same payment reference/)
  })

  it('the page never accepts its own refinement as a state from the wire', () => {
    expect(settlementRowView(book('settled_without_reference'))?.stateKey).toBe('unrecognised')
  })

  it('records naming different terms say so', () => {
    expect(settlementRowView({ ...book('settled'), terms_digests: ['a', 'b'] })?.termsNote).toBe(
      'these payment records name different terms'
    )
    expect(settlementRowView(book('settled'))?.termsNote).toBeNull()
  })
})

describe('settlementEntryViews', () => {
  it('keeps each recorded amount as recorded and names who stated it', () => {
    const [invoice, settled] = settlementEntryViews(book('settled').entries)
    expect(invoice.phase).toBe('Invoice for the answer')
    expect(invoice.sourceLabel).toBe('they stated')
    expect(invoice.amount).toBe('recorded 123457 msat')
    expect(settled.sourceLabel).toBe('your wallet reported')
  })

  it('a payment step with no payment reference says so', () => {
    const [entry] = settlementEntryViews([{ ...book('settled').entries[1], payment_hash: null }])
    expect(entry.referenceNote).toBe('no payment reference recorded')
    expect(settlementEntryViews(book('settled').entries)[1].referenceNote).toBeNull()
  })

  it('shows the latest billed token counts once, on the latest billed entry', () => {
    const base = book('settled').entries[0]
    const billed = { ...base, phase: 'billed_usage', amount_msat: 0, payment_hash: null }
    const usage = { prompt_tokens: 35, completion_tokens: 2, usage_source: 'provider_billed' }
    const [earlier, latest] = settlementEntryViews([billed, billed], 'payer', usage)
    expect(earlier.amount).toBeNull()
    expect(latest.amount).toBe("latest counts: 35 → 2 tokens (provider's statement of what it billed)")
    expect(settlementEntryViews([billed], 'payer', null)[0].amount).toBeNull()
  })

  it('an entry with no amount shows none rather than zero', () => {
    const [entry] = settlementEntryViews([{ ...book('settled').entries[0], amount_msat: null }])
    expect(entry.amount).toBeNull()
  })
})

describe('peerSettlementText', () => {
  const counts: PeerSettlementCounts = {
    paid_exchanges: 3,
    settled_payer_observed: 2,
    no_settlement_seen: 1,
    provider_book: 'not_available'
  }

  it('counts paid and settled from your own records, and names the provider’s book as not available', () => {
    const text = peerSettlementText(counts)
    expect(text).toBe('3 invoiced · 2 paid by your wallet · 1 with an unmatched invoice · provider’s book: not available')
    expect(text).not.toMatch(/lapsed|debt/)
  })

  it('never renders an amount or a rate', () => {
    expect(peerSettlementText(counts)).not.toMatch(/msat|%|rate/)
  })

  it('says nothing for a peer with no paid exchange', () => {
    expect(peerSettlementText(undefined)).toBeNull()
    expect(
      peerSettlementText({ ...counts, paid_exchanges: 0, settled_payer_observed: 0, no_settlement_seen: 0 })
    ).toBeNull()
  })
})

describe('Close card counts', () => {
  it('counts inference CLOSED through the gate it is given, and settled from each row', () => {
    const rows = [
      paneRow('a', book('settled')),
      paneRow('b', { ...book('no_settlement_seen'), entries: [] }),
      paneRow('c', null)
    ]
    const counts = settlementCloseCounts(rows, (row) => row.exchange_key === 'a')
    expect(counts).toEqual({
      exchanges: 3,
      closed: 1,
      paid: 2,
      settled: 1,
      settledWithoutReference: 0,
      walletPaid: 1,
      received: 0,
      earnedMsat: 0
    })
    expect(settlementCloseLine(counts, 'on')).toBe(
      '2 invoiced · 1 paid by your wallet · provider’s book: not available'
    )
  })

  it('a row that reads "no reference" is counted and worded the same way on the card', () => {
    const noReference = { ...book('settled'), matched_by_segment_only: true }
    expect(settlementRowView(noReference)?.label).toBe('settled · your wallet · no reference')
    const counts = settlementCloseCounts([paneRow('a', noReference), paneRow('b', book('settled'))], () => false)
    expect(counts).toMatchObject({ paid: 2, settled: 1, settledWithoutReference: 1 })
    expect(settlementCloseLine(counts, 'on')).toBe(
      '2 invoiced · 2 paid by your wallet · 1 settled · no reference · provider’s book: not available'
    )
  })

  it('a deposit paid with the final invoice still open counts as paid by your wallet', () => {
    const partial = {
      ...book('settled'),
      state: 'outcome_not_reported',
      entries: [
        { source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 700, segment: 0 },
        { source: 'host', phase: 'output_invoice_observed', amount_msat: 300, segment: 1 }
      ]
    } as unknown as PayerBook
    const counts = settlementCloseCounts([paneRow('a', partial)], () => false)
    expect(counts).toMatchObject({ paid: 1, walletPaid: 1 })
  })

  it('one exchange book attached to two rows is counted once', () => {
    const shared = { ...book('settled'), exchange_ids: ['ex-1'] }
    const other = { ...book('no_settlement_seen'), exchange_ids: ['ex-2'] }
    const counts = settlementCloseCounts(
      [paneRow('a', shared), paneRow('a#2', shared), paneRow('b', other)],
      () => false
    )
    expect(counts).toMatchObject({ paid: 2, settled: 1, settledWithoutReference: 0 })
  })

  it('payments off reads as off, never as zero settled', () => {
    const counts = settlementCloseCounts([paneRow('a', null)], () => false)
    expect(settlementCloseLine(counts, 'off')).toBe('Payments: off on this node.')
    expect(settlementCloseLine(counts, 'unknown')).toBe('Payments: not known for this node.')
    expect(settlementCloseLine(counts, undefined)).toBe('Payments: not known for this node.')
  })

  it('an exchange with terms accepted and no invoice is not counted as paid', () => {
    const counts = settlementCloseCounts([paneRow('a', book('terms_only'))], () => false)
    expect(counts.paid).toBe(0)
  })

  it('records held on a node now reporting payments off are still counted', () => {
    const counts = settlementCloseCounts([paneRow('a', book('settled'))], () => false)
    expect(settlementCloseLine(counts, 'off')).toBe(
      '1 invoiced · 1 paid by your wallet · provider’s book: not available'
    )
  })
})

describe('providerSettlementText', () => {
  it('counts the records kept as the provider, and says nothing when there are none', () => {
    expect(providerSettlementText(1)).toBe('1 payment record kept as the provider.')
    expect(providerSettlementText(3)).toBe('3 payment records kept as the provider.')
    expect(providerSettlementText(0)).toBeNull()
    expect(providerSettlementText(undefined)).toBeNull()
  })
})

describe('unjoinedSettlementText', () => {
  it('counts records no row carries instead of dropping them', () => {
    expect(unjoinedSettlementText(['x'])).toBe('1 payment record not matched to a request here.')
    expect(unjoinedSettlementText(['x', 'y'])).toBe('2 payment records not matched to a request here.')
    expect(unjoinedSettlementText([])).toBeNull()
    expect(unjoinedSettlementText(undefined)).toBeNull()
    expect(unjoinedSettlementText([], 1)).toBe('1 payment record not matched to a request here.')
    expect(unjoinedSettlementText(['x'], 2)).toBe('3 payment records not matched to a request here.')
  })
})

const settled_entry = () => ({
  capsule_id: 'p',
  timestamp: null,
  phase: 'input_settlement_observed',
  source: 'wallet_reported',
  segment: 0,
  payment_hash: 'aa',
  amount_msat: 120
})

const UNMATCHED =
  'At least one invoice has no matching wallet report in these records. These records can’t say whether it was paid.'

/** Mesh-LLM/capsules-plugin#559: an invoice with no matching report is not an
 *  invoice the wallet reported nothing for. Each book is one the node serves
 *  where a report exists or money moved. */
describe('an unmatched invoice never says the wallet reported nothing', () => {
  const entry = (phase: string, payment_hash: string | null, amount_msat: number) =>
    ({
      phase,
      source: phase.endsWith('_observed') ? 'wallet_reported' : 'provider_asserted',
      segment: 0,
      payment_hash,
      amount_msat
    }) as PayerBook['entries'][number]
  const retried = [
    entry('input_invoice_issued', 'a', 5),
    entry('input_invoice_issued', 'b', 5),
    entry('input_settlement_observed', null, 5)
  ]

  it.each([
    ['a payer retry with two invoices and one report with no hash', 'outcome_not_reported', retried, null],
    [
      'a payer partial settlement with a final amount',
      'no_settlement_seen',
      [
        entry('input_invoice_issued', 'a', 5),
        entry('input_settlement_observed', 'a', 5),
        { ...entry('output_invoice_issued', 'c', 7), segment: 1 }
      ],
      12
    ]
  ])('%s', (_name, state, entries, final_accounted_msat) => {
    expect(settlementRowView({ ...book(state), entries, final_accounted_msat })?.tooltip).toBe(UNMATCHED)
  })

  it('a provider invoice beside a report with no hash', () => {
    const view = providerSettlementView(
      { ...book('outcome_not_reported'), observed_by: 'provider', entries: retried },
      null
    )
    expect(view?.tooltip).toBe(UNMATCHED)
  })
})

describe('the paid-exchange view: what was charged, who paid, and outcomes the host did not report', () => {
  it('an invoice with no reported outcome says so, as a warning, never as unpaid', () => {
    const view = settlementRowView({ ...book('outcome_not_reported'), final_accounted_msat: null })
    expect(view?.stateKey).toBe('outcome_not_reported')
    expect(view?.label).toBe('outcome not reported')
    expect(view?.tone).toBe('warn')
    expect(view?.tooltip).toBe(UNMATCHED)
    expect(view?.finalAmount).toBeNull()
    expect(view?.label).not.toMatch(/unpaid/)
    expect(`${view?.label} ${view?.tooltip}`).not.toMatch(/balance/)
  })

  it('shows the payer’s own metered bill as recorded, never a sum made here', () => {
    const view = settlementRowView({ ...book('settled'), final_accounted_msat: 579 })
    expect(view?.finalAmount).toBe('metered bill, as you recorded it: 579 msat')
  })

  // #410 (Sherlock2's ruling): what the wallet paid for this request first,
  // then the metered bill, each named and never summed; deposits for the
  // seller's other models are other books, never on this row.
  const deposit = (amount: number) => ({ ...settled_entry(), amount_msat: amount })
  const lab = (): PayerBook => ({
    ...book('settled'),
    final_accounted_msat: 34,
    agreed_msat: 1000,
    refundable: false,
    entries: [
      {
        capsule_id: 'i',
        timestamp: null,
        phase: 'input_invoice_issued',
        source: 'provider_asserted',
        segment: 0,
        payment_hash: 'aa',
        amount_msat: 1000
      },
      deposit(1000),
      {
        capsule_id: 'f',
        timestamp: null,
        phase: 'final_accounted',
        source: 'payer_asserted',
        segment: null,
        payment_hash: null,
        amount_msat: 34
      }
    ]
  })

  const said = 'Billed 34 msat of the 1,000 msat agreed. This record does not say what happens to any amount not billed.'

  it('#853: with no wallet payment shown, how much was paid is still said to be unknown', () => {
    const unpaid = { ...lab(), entries: lab().entries.filter((e) => e.source !== 'wallet_reported') }
    const view = settlementRowView(unpaid)
    expect(view?.walletPaid).toBeNull()
    expect(view?.unbilled).toBe(
      `Billed 34 msat of the 1,000 msat agreed. This record does not say how much was paid, or what happens to any amount not billed. ${NOT_REFUNDABLE_TEXT}`
    )
  })

  it('#410, #826: the lab case reads wallet paid, the metered bill, then what the records say of the rest', () => {
    const view = settlementRowView(lab())
    expect(view?.walletPaid).toBe('your wallet made this payment: 1,000 msat')
    expect(view?.finalAmount).toBe('metered bill, as you recorded it: 34 msat')
    expect(view?.unbilled).toBe(`${said} ${NOT_REFUNDABLE_TEXT}`)
    // No record says who holds the rest (#828), and no difference is printed.
    expect(`${view?.walletPaid} ${view?.finalAmount} ${view?.unbilled}`).not.toMatch(/966|seller|keeps/)
  })

  it('#826: not refundable is said only where the signed terms state it', () => {
    expect(settlementRowView({ ...lab(), refundable: undefined })?.unbilled).toBe(said)
    expect(settlementRowView({ ...lab(), refundable: true })?.unbilled).toBe(said)
  })

  it('#410: two payments are listed in order, never summed, and a final invoice means no deposit line', () => {
    const view = settlementRowView({
      ...lab(),
      final_accounted_msat: 1024,
      entries: [
        deposit(1000),
        {
          capsule_id: 'o',
          timestamp: null,
          phase: 'output_invoice_issued',
          source: 'provider_asserted',
          segment: 1,
          payment_hash: 'bb',
          amount_msat: 24
        },
        {
          capsule_id: 'p2',
          timestamp: null,
          phase: 'output_settlement_observed',
          source: 'wallet_reported',
          segment: 1,
          payment_hash: 'bb',
          amount_msat: 24
        }
      ]
    })
    expect(view?.walletPaid).toBe('your wallet made this payment: 1,000 msat, then 24 msat')
    expect(view?.walletPaid).not.toMatch(/1,024/)
    expect(view?.unbilled).toBeNull()
  })

  it('#410, #826: no line without both figures, or when the bill is not below the agreement', () => {
    expect(settlementRowView({ ...book('terms_only'), entries: [] })?.walletPaid).toBeNull()
    expect(settlementRowView({ ...lab(), final_accounted_msat: null })?.unbilled).toBeNull()
    // No deal record joined the row: nothing says what was agreed.
    expect(settlementRowView({ ...lab(), agreed_msat: undefined })?.unbilled).toBeNull()
    expect(settlementRowView({ ...lab(), final_accounted_msat: 1200 })?.unbilled).toBeNull()
    expect(settlementRowView({ ...lab(), final_accounted_msat: 1000 })?.unbilled).toBeNull()
  })

  it('lists the wallet’s credited amount, fee and a delivered watermark on each step that carries them', () => {
    const [plain, settled, delivered] = settlementEntryViews(
      [
        {
          capsule_id: 'a',
          timestamp: null,
          phase: 'input_invoice_issued',
          source: 'provider_asserted',
          segment: 0,
          payment_hash: 'aa',
          amount_msat: 120
        },
        {
          capsule_id: 'b',
          timestamp: null,
          phase: 'input_settlement_observed',
          source: 'wallet_reported',
          segment: 0,
          payment_hash: 'aa',
          amount_msat: 120,
          credited_msat: 119,
          fee_msat: 1
        },
        {
          capsule_id: 'c',
          timestamp: null,
          phase: 'delivered',
          source: 'provider_asserted',
          segment: null,
          payment_hash: null,
          amount_msat: 0,
          tokens: 42
        }
      ],
      'provider'
    )
    expect(plain.walletNote).toBeNull()
    expect(settled.walletNote).toBe('credited 119 msat · 1 msat deducted')
    expect(settlementEntryViews([{ ...settled_entry(), fee_msat: 2 }])[0].walletNote).toBe('2 msat to route it')
    expect(delivered.walletNote).toBe('42 tokens')
    expect(delivered.phase).toBe('Delivered')
    // #409: a delivered watermark's placeholder 0 is not an amount.
    expect(delivered.amount).toBeNull()
    expect(plain.amount).toBe('recorded 120 msat')
    // #569: a billed_usage record's placeholder 0 is not an amount either.
    expect(
      settlementEntryViews([{ ...settled_entry(), phase: 'billed_usage', source: 'provider_asserted', amount_msat: 0 }])[0]
    ).toMatchObject({ phase: 'Billed tokens', amount: null })
    // Any other phase's recorded 0 is still said.
    const [zero] = settlementEntryViews([
      {
        capsule_id: 'd',
        timestamp: null,
        phase: 'final_accounted',
        source: 'payer_asserted',
        segment: null,
        payment_hash: null,
        amount_msat: 0
      }
    ])
    expect(zero.amount).toBe('recorded 0 msat')
    // #503: a terms_accepted amount is the payer node's overall spending limit
    // then, not this request's price; a provider's own terms_accepted states no
    // limit, so it shows none (Sherlock, 2026-12-18).
    const terms = { ...settled_entry(), phase: 'terms_accepted', source: 'payer_asserted', amount_msat: 500000 }
    expect(settlementEntryViews([terms])[0].amount).toBe(
      "your node's overall spending limit then: 500,000 msat (not what this request cost)"
    )
    expect(settlementEntryViews([terms], 'provider')[0].amount).toBeNull()
    // On the provider's own book, the provider is "you".
    expect(plain.sourceLabel).toBe('you stated')
    expect(settled.sourceLabel).toBe('your wallet reported')
  })

  it('the provider’s own book names who paid, the state its wallet reported, and the delivered watermark', () => {
    const provider: PayerBook = {
      observed_by: 'provider',
      who_paid: 'requester',
      state: 'settled',
      terms_digests: ['t'.repeat(64)],
      entries: [
        {
          phase: 'input_settlement_observed',
          source: 'wallet_reported',
          amount_msat: 1000
        } as PayerBook['entries'][number]
      ],
      delivered_tokens: 42
    }
    const view = providerSettlementView(provider, 'node:aa11bb22cc33')
    expect(view?.label).toBe('received · your wallet')
    expect(view?.whoPaid).toMatch(/^paid by /)
    expect(view?.delivered).toBe('42 tokens delivered, as you recorded')
    // A served row with no recorded counterparty says so; it never guesses.
    expect(providerSettlementView(provider, null)?.whoPaid).toBe('payer not recorded')
    expect(providerSettlementView(provider, undefined)?.whoPaid).toBe('payer not recorded')
    expect(providerSettlementView(provider, '')?.whoPaid).toBe('payer not recorded')
    expect(providerSettlementView({ ...provider, state: 'outcome_not_reported' }, null)?.tone).toBe('warn')
    expect(providerSettlementView({ ...provider, state: 'something_new' }, null)?.stateKey).toBe('unrecognised')
    expect(providerSettlementView(null, null)).toBeNull()
  })

  it('the Peers line counts outcomes not reported, and still no amounts', () => {
    const counts: PeerSettlementCounts = {
      paid_exchanges: 2,
      settled_payer_observed: 1,
      no_settlement_seen: 0,
      outcome_not_reported: 1,
      provider_book: 'not_available'
    }
    const text = peerSettlementText(counts)
    expect(text).toContain('1 outcome not reported')
    expect(text).not.toMatch(/msat|balance/)
  })
})
