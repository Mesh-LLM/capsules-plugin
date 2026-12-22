import { describe, expect, it } from 'vitest'
import { mlDsaKeysFrom, servedHistoryFrom } from '@/features/capsules/api/client'

const KEY = 'a'.repeat(64)
const SHARING = {
  standard_history: false,
  history_segments: 'counterparties',
  record_at_completion: 'counterparty',
  adjudications: 'deliver_to_subjects',
  exchange_corroboration: false
}
const reply = (fields: Record<string, unknown>) => `${JSON.stringify(fields)}\n`

describe('servedHistoryFrom', () => {
  it('takes a card the node signed under its own key, bytes unchanged', () => {
    const text = reply({ responder: KEY, derivation: 'history_card/1' })
    expect(servedHistoryFrom({ form: 'history_card/1', outcome: 'answered', reply: text, node_key_id: KEY, sharing: SHARING })).toEqual({
      replyText: text,
      outcome: 'answered',
      form: 'history_card',
      nodeKeyId: KEY,
      sharing: SHARING
    })
  })

  // #591: an empty list means the node names no witness; an absent one means it did not say.
  it('keeps an empty witness list, and leaves the field out when the node sent none', () => {
    const text = reply({ responder: KEY })
    const served = (sharing: Record<string, unknown>) =>
      servedHistoryFrom({ form: 'history_card/1', outcome: 'answered', reply: text, node_key_id: KEY, sharing }).sharing
    expect(served({ ...SHARING, witnesses: [] })).toEqual({ ...SHARING, witnesses: [] })
    expect(served(SHARING)).not.toHaveProperty('witnesses')
  })

  it('names a Service History by its form', () => {
    const text = reply({ responder: KEY })
    expect(servedHistoryFrom({ form: 'service_history/3', outcome: 'answered', reply: text, node_key_id: KEY, sharing: SHARING }).form).toBe('service_history')
  })

  it('refuses a card signed under another key', () => {
    const text = reply({ responder: 'b'.repeat(64) })
    expect(() => servedHistoryFrom({ form: 'history_card/1', outcome: 'answered', reply: text, node_key_id: KEY, sharing: SHARING })).toThrow(
      'signed under another key'
    )
    expect(() => servedHistoryFrom({ form: 'history_card/1', outcome: 'answered', reply: reply({ responder: KEY }) })).toThrow(
      'signed under another key'
    )
  })

  it('takes a refusal as it is, which names no responder', () => {
    const text = reply({ reason: 'coverage_unsatisfiable', sig: '00' })
    expect(servedHistoryFrom({ form: 'history_card/1', outcome: 'refused', reply: text, node_key_id: KEY, sharing: SHARING }).outcome).toBe('refused')
  })

  it('refuses a body that does not say what the node shares', () => {
    const text = reply({ responder: KEY })
    const base = { form: 'history_card/1', outcome: 'answered', reply: text, node_key_id: KEY }
    for (const sharing of [undefined, {}, { ...SHARING, standard_history: 'yes' }, { ...SHARING, history_segments: 'none' }, { ...SHARING, adjudications: undefined }]) {
      expect(() => servedHistoryFrom({ ...base, sharing })).toThrow('did not say what it shares')
    }
  })

  it('takes a body with no Service History setting, from a key that serves none, and adds none', () => {
    const text = reply({ responder: KEY })
    const { standard_history: _omitted, ...sharing } = SHARING
    const got = servedHistoryFrom({ form: 'history_card/2', outcome: 'answered', reply: text, node_key_id: KEY, sharing })
    expect(got.sharing).toEqual(sharing)
    expect('standard_history' in got.sharing).toBe(false)
  })

  it('refuses a body that is not a history', () => {
    for (const body of [null, 'text', {}, { outcome: 'answered', reply: 7 }, { outcome: 'maybe', reply: '{}' }]) {
      expect(() => servedHistoryFrom(body)).toThrow('this node did not give its history')
    }
  })
})

describe('mlDsaKeysFrom', () => {
  it('reads a list, and an absent field as none (an older node)', () => {
    expect(mlDsaKeysFrom(['ab', 'cd'])).toEqual({ mlDsaKeys: ['ab', 'cd'] })
    expect(mlDsaKeysFrom([])).toEqual({ mlDsaKeys: [] })
    expect(mlDsaKeysFrom(undefined)).toEqual({ mlDsaKeys: [] })
  })

  it('calls anything else unknown, never none', () => {
    for (const bad of [null, [null], [1], 'ab', {}, 7]) {
      expect(mlDsaKeysFrom(bad)).toEqual({ mlDsaKeys: [], mlDsaKeysUnreadable: true })
    }
    // A list that lost an entry keeps the keys it could read, flagged.
    expect(mlDsaKeysFrom(['ab', '', 7, 'cd'])).toEqual({ mlDsaKeys: ['ab', 'cd'], mlDsaKeysUnreadable: true })
  })
})
