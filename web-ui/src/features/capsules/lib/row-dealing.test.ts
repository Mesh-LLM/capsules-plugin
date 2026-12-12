import { describe, expect, it } from 'vitest'
import { rowAmountText, rowTrust, type RowTrustInput } from '@/features/capsules/lib/row-dealing'
import type { ChecksRow } from '@/features/capsules/lib/security-checks-view'

const check = (key: string, state: string, recomputed: boolean) =>
  ({ key, yours: { state, recomputed }, theirs: null }) as unknown as ChecksRow

/** A record that advertised one model and served `served`. */
const offered = (served: string) => ({
  model_attestation: {
    compute_attestation: {
      'x-mesh-poc-v1': { advertisement: { model_id: 'model-a' }, serving_provenance: { model_id: served } }
    }
  }
})

function answers(input: Partial<RowTrustInput>): string[] {
  return rowTrust({
    checks: [],
    checkpointCovered: null,
    state: { kind: 'open_not_asked', date: null },
    ownRecord: null,
    theirRecord: null,
    ...input
  }).map((answer) => answer.key.replace('trust.', ''))
}

describe('the trust line', () => {
  it.each([
    ['this browser checked the log binding', [check('local_inclusion', 'PASS', true)], true, 'rewritten.met'],
    ['only the node says so', [check('local_inclusion', 'PASS', false)], true, 'rewritten.not_checked'],
    ['covered, nothing checked here', [], true, 'rewritten.not_checked'],
    ['no checkpoint covers it', [], false, 'rewritten.not_checkpointed'],
    ['the signature fails', [check('producer_signature', 'FAIL', true)], true, 'rewritten.not_met']
  ])('rewritten: %s', (_, checks, checkpointCovered, expected) => {
    expect(answers({ checks, checkpointCovered })[0]).toBe(expected)
  })

  it.each([
    [{ kind: 'closed' as const, date: null }, 'same_story.met'],
    [{ kind: 'contradicted' as const, date: null }, 'same_story.not_met'],
    [{ kind: 'contradicted' as const, date: null, altered: true as const }, 'same_story.failed'],
    [{ kind: 'open_refused' as const, date: null }, 'same_story.not_checked']
  ])('same story: %o', (state, expected) => {
    expect(answers({ state })[1]).toBe(expected)
  })

  it('as offered only from the advertised model held against the served one', () => {
    expect(answers({})[2]).toBe('as_offered.advertised.absent')
    expect(answers({ ownRecord: offered('model-a') })[2]).toBe('as_offered.advertised.met.one')
    expect(answers({ ownRecord: offered('model-b') })[2]).toBe('as_offered.advertised.not_met.one')
    // Their record counts only once the row is confirmed.
    expect(answers({ theirRecord: offered('model-b') })[2]).toBe('as_offered.advertised.absent')
    expect(answers({ theirRecord: offered('model-b'), state: { kind: 'closed', date: null } })[2]).toBe(
      'as_offered.advertised.not_met.one'
    )
  })

  it('never claims a countersignature', () => {
    expect(answers({ state: { kind: 'closed', date: null } })[3]).toBe('stands_behind.not_checked')
  })
})

describe('the verdict’s amount', () => {
  it('is nothing for a row with no payment records', () => {
    expect(rowAmountText({ settlement: null, providerSettlement: null, counterparty: null })).toBeNull()
  })

  it('keeps the wallet’s payment and the metered bill apart, never summed', () => {
    const settlement = {
      state: 'settled',
      matched_by_segment_only: false,
      terms_digests: ['a'],
      final_accounted_msat: 900,
      entries: [
        { source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 1000, segment: 0 }
      ]
    } as never
    expect(rowAmountText({ settlement, providerSettlement: null, counterparty: null })).toBe(
      'your wallet made this payment: 1,000 msat · metered bill, as you recorded it: 900 msat'
    )
  })
})

describe("the advertisement check's words on a row (#504)", () => {
  it.each([
    ['match', offered('model-a'), 'Record matches the advertisement'],
    ['mismatch', offered('model-b'), '1 record doesn’t match its advertisement'],
    ['nothing to compare', null, 'Not compared with an advertisement']
  ])('%s', (_name, ownRecord, words) => {
    const answer = rowTrust({
      checks: [],
      checkpointCovered: null,
      state: { kind: 'open_not_asked', date: null },
      ownRecord: ownRecord as unknown as RowTrustInput['ownRecord'],
      theirRecord: null
    })[2]
    expect(answer.text.replace("'", '’')).toBe(words)
  })
})
