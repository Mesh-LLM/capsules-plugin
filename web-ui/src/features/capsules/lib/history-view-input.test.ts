import { HISTORY_CHECK_IDS, historyViewHtml } from '@action-state-group/capsule-viewer/history-view'
import { describe, expect, it } from 'vitest'
import { NOT_RUN, PERIOD_COUNTS_NOT_RUN, VERIFIER_CHECK_IDS, type HistoryVerdict } from '@/features/capsules/lib/history-verify'
import { CHECK_ID, historyViewInput } from '@/features/capsules/lib/history-view-input'

const context = {
  nodeKeyId: 'b'.repeat(64),
  savedAt: '2026-11-03T04:00:00Z',
  builtBy: 'test',
  sharing: {
    standard_history: true,
    history_segments: 'peers',
    record_at_completion: 'counterparty',
    adjudications: 'off',
    exchange_corroboration: true
  } as const
}

// The view wraps each value in its own element, so assertions read the text.
const textOf = (html: string) => new DOMParser().parseFromString(html, 'text/html').body.textContent ?? ''

describe('historyViewInput', () => {
  it('maps every check id the verifier can report onto the view’s closed list', () => {
    expect(Object.keys(CHECK_ID).sort()).toEqual([...VERIFIER_CHECK_IDS].sort())
    for (const mapped of Object.values(CHECK_ID)) expect(HISTORY_CHECK_IDS).toContain(mapped)
    // Every id the verifier reports, passing; the always-not-run ones come from NOT_RUN.
    const notRun = new Set<string>([...NOT_RUN, PERIOD_COUNTS_NOT_RUN].map((c) => c.id))
    const ids = VERIFIER_CHECK_IDS.filter((id) => !notRun.has(id))
    const verdict: HistoryVerdict = {
      kind: 'answered',
      verified: false,
      checks: [...ids.map((id) => ({ id, status: 'pass' as const, detail: '' })), PERIOD_COUNTS_NOT_RUN, ...NOT_RUN],
      checkpoints: []
    }
    const input = historyViewInput(verdict, context)
    for (const check of input.checks) expect(HISTORY_CHECK_IDS).toContain(check.id)
    expect(input.checks.length).toBe(new Set(input.checks.map((c) => c.id)).size)
    expect(input.checks.filter((c) => c.status === 'not_run').map((c) => c.id)).toEqual(
      expect.arrayContaining(['witness', 'envelope_signature', 'key_is_node', 'reply_bound', 'period_counts'])
    )
  })

  const cp = (witness?: HistoryVerdict['checkpoints'][number]['witness']) => ({
    size: 5,
    entries: 3,
    time: '2026-11-03T01:00:00Z',
    anchor: 'ab'.repeat(32),
    ...(witness ? { witness } : {})
  })
  const answered = (over: Partial<HistoryVerdict>): HistoryVerdict => ({
    kind: 'answered',
    verified: true,
    checks: [{ id: 'checkpoints', status: 'pass', detail: '' }],
    checkpoints: [cp()],
    keyId: 'c'.repeat(64),
    ...over
  })
  const stamped = { state: 'passed', by: 'w', at: '2026-11-03T02:00:00Z' } as const

  it('draws the checkpoint log as one chain, never as rows', () => {
    const input = historyViewInput(answered({ checks: [{ id: 'checkpoints', status: 'pass', detail: '' }, ...NOT_RUN] }), context)
    expect(input.kind).toBe('deal')
    expect(input.holder.node).toBe('c'.repeat(64))
    expect(input.rows).toEqual([])
    expect(input.rows_shared).toBe(false)
    expect(input.chain).toEqual({ entries: 3, last_sealed_at: '2026-11-03T01:00:00Z', anchor: 'ab'.repeat(32), witness: { state: 'not_checked' } })
    const html = textOf(historyViewHtml(input))
    expect(html).toContain("3 entries in this node's sealed log")
    expect(html).not.toContain('No deals yet')
  })

  it('takes the last checkpoint’s time stamp, and hides the chain when a signature check fails', () => {
    const failed = answered({
      verified: false,
      checks: [{ id: 'checkpoints', status: 'pass', detail: '' }, { id: 'witness_receipts', status: 'fail', detail: '' }],
      checkpoints: [cp(stamped), cp({ state: 'failed' })]
    })
    expect(historyViewInput(failed, context).chain?.witness).toEqual({ state: 'failed' })
    expect(historyViewHtml(historyViewInput(failed, context))).toContain('didn')
    const bad: HistoryVerdict = { ...failed, checks: [{ id: 'checkpoints', status: 'fail', detail: '' }] }
    expect(historyViewInput(bad, context).chain).toBeUndefined()
  })

  it('never reads as time-stamped throughout when an earlier checkpoint is open', () => {
    const open = answered({
      checks: [{ id: 'checkpoints', status: 'pass', detail: '' }, { id: 'witness_receipts', status: 'not_run', detail: '' }],
      checkpoints: [cp({ state: 'not_checked', unregistered: true }), cp(stamped)]
    })
    const input = historyViewInput(open, context)
    expect(input.checks.find((c) => c.id === 'witness')).toEqual({ id: 'witness', status: 'not_run' })
    // The chip lists it as not checked, and the page never reads as locked.
    expect(historyViewHtml(input)).toContain('Witness receipt · registration')
    expect(historyViewHtml(input)).not.toContain('Locked as it happened')
  })

  it('draws a refused or unreadable answer with no chain', () => {
    for (const kind of ['refused', 'unreadable'] as const) {
      const verdict: HistoryVerdict = { kind, verified: false, checks: [], checkpoints: [], reason: 'x' }
      const input = historyViewInput(verdict, context)
      expect(input.chain).toBeUndefined()
      expect(() => historyViewHtml(input)).not.toThrow()
    }
  })

  describe('the mark on Action State’s own witness (#443)', () => {
    const own = { ...stamped, by: 'witness.example', own: true as const }
    const draw = (witness: HistoryVerdict['checkpoints'][number]['witness'], witnesses: string[], marks?: number[]) =>
      historyViewInput(answered({ checkpoints: [cp(witness)] }), {
        ...context,
        sharing: { ...context.sharing, witnesses, ...(marks ? { own_witnesses: marks } : {}) }
      })

    it('keeps the mark where the chain and the list agree', () => {
      const input = draw(own, ['https://witness.example/'], [0])
      expect(input.chain?.witness).toMatchObject({ own: true })
      expect(input.sharing.own_witnesses).toEqual([0])
      expect(historyViewHtml(input)).toContain('your directory')
    })

    it("says which witness is the directory's own, by its host, only when that is one host (#679)", () => {
      const input = draw(own, ['https://witness.example/path'], [0])
      expect(input.sharing.own_witness_domain).toBe('witness.example')
      expect(input.chain?.witness).toMatchObject({ own: true, own_witness_domain: 'witness.example' })
      expect(historyViewHtml(input)).toMatch(/a witness your directory lists as its own<\/data><data[^>]*key="witness\.domain">\s*\(<data[^>]*>witness\.example</)
      // A host the view would refuse (trailing dot, IP address) names no domain and does not break the page.
      // A host of exactly n characters, in labels of 50.
      const hostOf = (n: number) => `${('a'.repeat(49) + '.').repeat(Math.ceil(n / 50)).slice(0, n - 1)}z`
      expect(hostOf(253)).toHaveLength(253)
      expect(draw(own, [`https://${hostOf(253)}/`], [0]).sharing.own_witness_domain).toBe(hostOf(253))
      for (const odd of ['https://witness.example./', 'https://[::1]/', `https://${hostOf(254)}/`]) {
        const bad = draw(own, [odd], [0])
        expect(bad.sharing.own_witness_domain).toBeUndefined()
        expect(() => historyViewHtml(bad)).not.toThrow()
      }
      const two = draw(own, ['https://witness.example', 'https://witness.example/b', 'https://other.example'], [0, 2])
      expect(two.sharing.own_witness_domain).toBeUndefined()
      expect(draw(own, ['https://witness.example/'], []).sharing.own_witness_domain).toBeUndefined()
    })

    it('drops both marks when two spellings of one witness would differ', () => {
      for (const input of [
        draw(own, ['https://Witness.example.'], []),
        draw({ ...stamped, by: 'witness.example' }, ['https://witness.example'], [0]),
        draw(undefined, ['https://witness.example', 'http://witness.example/'], [0])
      ]) {
        expect(input.chain?.witness).not.toHaveProperty('own')
        expect(input.sharing.own_witnesses).toBeUndefined()
        expect(() => historyViewHtml(input)).not.toThrow()
      }
    })
  })

  it('leaves out a witness list the view would refuse the whole page over', () => {
    const input = historyViewInput(answered({ checkpoints: [cp(stamped)] }), {
      ...context,
      sharing: { ...context.sharing, witnesses: [`https://${'w'.repeat(300)}.example`], own_witnesses: [0] }
    })
    expect(input.sharing).not.toHaveProperty('witnesses')
    expect(input.sharing).not.toHaveProperty('own_witnesses')
    expect(() => historyViewHtml(input)).not.toThrow()
  })

  it('keeps node-supplied text inside what the view accepts', () => {
    for (const reason of ['', 'x'.repeat(300)]) {
      const refusal: HistoryVerdict = { kind: 'refused', verified: false, checks: [{ id: 'refusal', status: 'not_run', detail: '' }], checkpoints: [], reason }
      expect(() => historyViewHtml(historyViewInput(refusal, context))).not.toThrow()
    }
  })

  it('does not say a complementary count is under the floor', () => {
    const verdict: HistoryVerdict = {
      kind: 'answered',
      verified: true,
      checks: [],
      checkpoints: [{ size: 5, entries: 3, time: '2026-11-03T01:00:00Z', anchor: 'ab'.repeat(32) }],
      keyId: 'c'.repeat(64),
      counts: [
        {
          from: '2026-10-26',
          to: '2026-11-01',
          cells: [
            { what: 'model a', value: 'withheld (below the floor)' },
            { what: 'model b', value: 'withheld (showing it would let a count under the floor be worked out)' }
          ]
        }
      ]
    }
    const html = textOf(historyViewHtml(historyViewInput(verdict, context)))
    expect(html).toContain('model a: fewer than 5')
    expect(html).not.toContain('model b: fewer than 5')
    expect(html).toContain('model b: withheld')
  })
})
