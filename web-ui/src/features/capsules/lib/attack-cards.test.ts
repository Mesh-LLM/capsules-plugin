import { describe, expect, it } from 'vitest'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { buildAttackCards } from '@/features/capsules/lib/attack-cards'
import { fixtureHalfBody, fixtureMineCell, fixtureTheirsCell } from '@/features/capsules/lib/pushed-half-fixtures'
import { HERO_BY_ROLE, HERO_DESCRIPTION, pageRole } from '@/features/capsules/lib/tooltip-copy'

function row(overrides: Record<string, unknown> = {}): PaneCRow {
  return {
    exchange_key: 'k',
    role_tag: 'served',
    mine: { state: 'present' },
    theirs: { state: 'absent' },
    ...overrides
  } as unknown as PaneCRow
}

describe('buildAttackCards', () => {
  it('reads "N/M unchanged" and shows what is not checked, never a guess', () => {
    const [rewrote, leftOut, swapped] = buildAttackCards({ records: 13, covered: 13, witness: 'off', rows: [] })
    expect(rewrote).toMatchObject({ title: 'Rewrote the record', badge: '13/13 unchanged', tone: 'good' })
    const partial = buildAttackCards({ records: 13, covered: 9, witness: 'off', rows: [] })[0]
    // The 4 not yet in a checkpoint are unchecked, never read as changed (#519).
    expect(partial.badge).toBe('9 of 13 covered by a checkpoint so far')
    expect(partial.badgeNote).toBe('The rest wait for the next checkpoint.')
    expect(partial.tone).toBe('muted')
    expect(partial.badge).not.toMatch(/unchanged/)
    expect(rewrote.rows.map((r) => [r.label, r.value])).toEqual([
      ['Sealed when it happened', '13'],
      ['In a signed checkpoint', '13/13'],
      ['Held by an outside witness', 'off · only you can check']
    ])
    expect(rewrote.action).toEqual({ label: 'Turn on a witness', target: 'integrity' })
    expect(leftOut.badge).toBe('no peer record yet')
    expect(leftOut.rows.at(-1)).toMatchObject({ label: 'Their full history compared', value: 'not checked' })
    expect(swapped).toMatchObject({ badge: 'your checks: none yet', tone: 'muted', action: null })
  })

  it('says nothing is sealed yet for an empty node and reports missing coverage as "not reported"', () => {
    const [empty] = buildAttackCards({ records: 0, covered: null, witness: 'unknown', rows: [] })
    expect(empty.badge).toBe('not checked')
    const [partial] = buildAttackCards({ records: 4, covered: null, witness: 'latest', rows: [] })
    expect(partial.rows[1].value).toBe('not reported')
    expect(partial.action).toBeNull()
  })

  const adjudicated = (verdict: string) => ({ state: 'adjudicated', verdict, referee: 'r', tier: 1 })
  const half = (bracket: string, referee_row: unknown, extra: Record<string, unknown> = {}) =>
    row({ role_tag: 'ASKED', twin: { bracket_id: bracket, same_answer: false, other_row: 'x', referee_row, ...extra } })

  it('does not count a pair this node only served as one it sent', () => {
    const served = row({ role_tag: 'SERVED', twin: { bracket_id: 'b9', same_answer: null, other_row: null, referee_row: null } })
    const [, , selling] = buildAttackCards({ records: 1, covered: 1, witness: 'off', rows: [served] })
    expect(selling.rows[0].value).toBe('0 pairs')
    const [, , mixed] = buildAttackCards({ records: 2, covered: 2, witness: 'off', rows: [served, half('b1', null)] })
    expect(mixed.rows[0].value).toBe('1 pair')
  })

  it('counts a pair once and always shows how many were checked', () => {
    const [, , swapped] = buildAttackCards({
      records: 4,
      covered: 4,
      witness: 'off',
      rows: [
        half('b1', adjudicated('contradicted:abcd')),
        half('b1', adjudicated('contradicted:abcd')),
        half('b2', adjudicated('corroborated')),
        half('b3', adjudicated('inconclusive'))
      ]
    })
    expect(swapped).toMatchObject({ badge: 'your checks: 1 caught · 3 checked', tone: 'bad' })
    expect(swapped.rows.map((r) => r.value)).toEqual(['3 pairs', '1 caught · 3 checked'])
    expect(swapped.action).toEqual({ label: 'Open the verdict', target: 'exchanges' })
  })

  it('with nothing asked it reads "not checked"; "not comparable" and an unjudged pair are no check', () => {
    const [, , swapped] = buildAttackCards({
      records: 2,
      covered: 2,
      witness: 'off',
      rows: [
        half('b1', { state: 'not_adjudicated', reason: 'twins_agree' }),
        half('b2', adjudicated('not_comparable')),
        half('b3', null)
      ]
    })
    expect(swapped).toMatchObject({ badge: 'your checks: none yet', tone: 'muted', action: null })
    expect(swapped.rows[1].value).toBe('not checked')
  })

  it('never reads another node\'s ask or an inferred mismatch', () => {
    const [, , swapped] = buildAttackCards({
      records: 2,
      covered: 2,
      witness: 'off',
      rows: [
        // A verdict a referee delivered to this node about its own answer: someone else's ask.
        row({ adjudication: { verdict: 'contradicted:me', about_this_node: true, referee_node_id: 'r' } }),
        // The two answers differ, but nobody was asked: an inferred mismatch.
        half('b1', null, { same_answer: false })
      ]
    })
    expect(swapped.badge).toBe('your checks: none yet')
  })

  it('a half the door refused counts as a disagreement and as a counterparty, even with no record received', () => {
    const refused = row({
      theirs: { state: 'absent', capsule_id: null, evidence_outcome: 'claims_refused', evidence_outcome_reason: 'model_mismatch' }
    })
    const [, leftOut] = buildAttackCards({ records: 1, covered: 1, witness: 'off', rows: [refused] })
    expect(leftOut).toMatchObject({ badge: '1 of 1 differ', tone: 'bad' })
    expect(leftOut.rows.map((r) => r.value)).toEqual(['1/1', '0/1', '0/0', 'not checked'])
  })

  it('counts a confirmed row’s weights only when both records name them (#513)', () => {
    const withWeights = (body: Record<string, unknown>) => ({
      ...body,
      model_attestation: {
        compute_attestation: {
          ...(body.model_attestation as { compute_attestation: Record<string, unknown> }).compute_attestation,
          weights_digest: { digest: 'd'.repeat(64) }
        }
      }
    })
    const confirmed = (weighed: boolean) => {
      const mine = fixtureMineCell()
      const theirs = fixtureTheirsCell('agrees')
      return row({
        role_tag: 'ASKED',
        mine: weighed ? { ...mine, record: withWeights(fixtureHalfBody({ capsuleId: 'mine-1' })) } : mine,
        theirs: weighed ? { ...theirs, record: withWeights(theirs.record as Record<string, unknown>) } : theirs
      })
    }
    const [, leftOut] = buildAttackCards({ records: 2, covered: 2, witness: 'off', rows: [confirmed(true), confirmed(false)] })
    expect(leftOut.rows.slice(1, 3).map((r) => [r.label, r.value])).toEqual([
      ['Confirmed requests', '2/2'],
      ['Confirmed with model weights compared', '1/2']
    ])
  })

  it('says a held receipt that does not count instead of "none held"', () => {
    const receiptCheck = 'a witness receipt is held, but could not be checked: its key is not fetched yet'
    const held = (witness: 'pending' | 'latest', check: string | null) =>
      buildAttackCards({ records: 2, covered: 2, witness, rows: [], receiptCheck: check })[0].rows[2]
    expect(held('pending', receiptCheck)).toMatchObject({ value: 'receipt does not count', note: receiptCheck })
    expect(held('pending', null).value).toBe('on · none held yet')
    expect(held('latest', receiptCheck).value).toBe('held')
    expect(held('latest', receiptCheck).note).toBeUndefined()
  })

  it('offers "Turn on a witness" only when the witness is off or unknown', () => {
    const actionFor = (witness: 'off' | 'unknown' | 'pending' | 'earlier' | 'latest') =>
      buildAttackCards({ records: 2, covered: 2, witness, rows: [] })[0].action
    expect(actionFor('off')).not.toBeNull()
    expect(actionFor('unknown')).not.toBeNull()
    for (const on of ['pending', 'earlier', 'latest'] as const) expect(actionFor(on)).toBeNull()
  })
})

describe('the page speaks for its role (#388)', () => {
  it('reads the role from the rows: all asked, all served, or both; none says nothing', () => {
    expect(pageRole(['ASKED', 'ASKED'])).toBe('buying')
    expect(pageRole(['SERVED'])).toBe('selling')
    expect(pageRole(['SERVED', 'FAILED', 'ASKED'])).toBe('both')
    expect(pageRole(['FAILED'])).toBeNull()
    expect(pageRole([])).toBeNull()
  })

  it('each role has its own label and header line; buying keeps today\'s line', () => {
    expect(HERO_BY_ROLE.buying.description).toBe(HERO_DESCRIPTION)
    expect(HERO_BY_ROLE.selling.description).not.toMatch(/gave you|cheat you/)
    expect(new Set(Object.values(HERO_BY_ROLE).map((h) => h.label)).size).toBe(3)
  })

  it('a node that only sells reads the swapped-model card from the seller\'s side; titles stay', () => {
    const selling = buildAttackCards({ records: 1, covered: 1, witness: 'off', rows: [], role: 'selling' })
    const buying = buildAttackCards({ records: 1, covered: 1, witness: 'off', rows: [], role: 'buying' })
    expect(selling[2].summary).toMatch(/your answers with its own answer to the same request/)
    expect(buying[2].summary).toBe('A peer serves a cheaper model or quant than it advertised.')
    expect(selling.map((card) => card.title)).toEqual(buying.map((card) => card.title))
  })
  describe('referee verdicts about this node (#601 item 1)', () => {
    const zero = { count: 0, verdict_capsule_ids: [] as string[] }
    const counts = (over: Record<string, { count: number; verdict_capsule_ids: string[] }> = {}) =>
      ({ corroborated: zero, contradicted: zero, inconclusive: zero, not_comparable: zero, ...over }) as never
    const swappedRows = (aboutThisNode?: never | null) =>
      buildAttackCards({ records: 1, covered: 1, witness: 'off', rows: [], aboutThisNode })[2].rows

    it('shows no row when the plugin does not report them, never a guessed "none"', () => {
      expect(swappedRows().map((r) => r.label)).toEqual(['Requests you sent to two machines', 'Referee checks you asked for'])
      expect(swappedRows(null).length).toBe(2)
    })

    it('reads "none received" when none are held, with the tip, and leaves the badge alone', () => {
      const cards = buildAttackCards({ records: 1, covered: 1, witness: 'off', rows: [], aboutThisNode: counts() })
      const row = cards[2].rows.at(-1)
      expect(row).toMatchObject({ label: 'Referee verdicts on your answers', value: 'none received', tone: 'muted' })
      expect(row?.tip).toMatch(/doesn’t prove this node swapped its model/)
      expect(cards[2]).toMatchObject({ badge: 'your checks: none yet', tone: 'muted', action: null })
    })

    it('shows the non-zero counts and the records they are made of', () => {
      const row = swappedRows(
        counts({
          contradicted: { count: 1, verdict_capsule_ids: ['v1'] },
          corroborated: { count: 2, verdict_capsule_ids: ['v2', 'v3'] }
        })
      ).at(-1)
      expect(row).toMatchObject({ value: '1 contradicted · 2 corroborated', tone: 'bad' })
      expect(row?.recordIds).toEqual(['v1', 'v2', 'v3'])
      expect(row?.note).toBeUndefined()
    })

    it('says both what inconclusive means and where the rest are', () => {
      const row = swappedRows(counts({ inconclusive: { count: 4, verdict_capsule_ids: ['v1', 'v2', 'v3', 'v4'] } })).at(-1)
      expect(row?.note).toBe('Inconclusive: the referee couldn’t decide between the two answers. The others are in this node’s records.')
    })

    it('keeps the badge unchanged with a contradicted verdict held, and caps the links at three', () => {
      const cards = buildAttackCards({
        records: 1,
        covered: 1,
        witness: 'off',
        rows: [],
        aboutThisNode: counts({
          contradicted: { count: 1, verdict_capsule_ids: ['v1'] },
          corroborated: { count: 3, verdict_capsule_ids: ['v2', 'v3', 'v4'] }
        })
      })
      expect(cards[2]).toMatchObject({ badge: 'your checks: none yet', tone: 'muted', action: null })
      const row = cards[2].rows.at(-1)
      expect(row?.recordIds).toEqual(['v1', 'v2', 'v3'])
      expect(row?.note).toBe('The others are in this node’s records.')
    })
  })
})
