import { describe, expect, it } from 'vitest'
import { formatExchangeTimestamp } from '@/features/capsules/lib/local-time'
import type { RecordsStatus } from '@/features/capsules/api/recordsClient'
import {
  CLEANUP_OPTIONS,
  NEW_LOG_PENDING,
  cleanupBlockedReason,
  cleanupResultMessage,
  exchangeTextNotice,
  heroStatusLine,
  signingKeyFact,
  recordKeyFacts,
  historyCountNote,
  unlistedRecordsNote,
  receiptCheckNote,
  HISTORY_COUNT_NOTE,
  lastCheckpointFact,
  nothingIsShared,
  WITNESS_RESTART_SAVED,
  recordsLocationFact,
  sharingRows,
  type HeroCounts
} from '@/features/capsules/lib/your-records'
import { SAMPLE_DATA_UNAVAILABLE } from '@/features/capsules/lib/tooltip-copy'

function status(overrides: Partial<RecordsStatus> = {}): RecordsStatus {
  return {
    records_path: '/data/ledger',
    record_count: 8,
    head: 'a'.repeat(64),
    log_id: 'capsules',
    stored_text_count: 0,
    new_history_pending: null,
    sharing: {
      record_at_completion: { value: 'counterparty', source: 'default' },
      history_segments: { value: 'counterparties', source: 'default' },
      adjudications: { value: 'deliver_to_subjects', source: 'default' },
      exchange_corroboration: { value: 'on', source: 'default' },
      witness: { value: null, source: 'default' }
    } as RecordsStatus['sharing'],
    ...overrides
  }
}

describe('hero line 3', () => {
  it('says the whole tab in one sentence, with the witness posture', () => {
    expect(heroStatusLine({ records: 8, confirmed: 3, disagreements: 0, witness: 'off' })).toBe(
      '8 records · 3 saved as confirmed · 0 disagreements · no outside witness'
    )
    expect(heroStatusLine({ records: 1, confirmed: 0, disagreements: 1, witness: 'latest' })).toBe(
      '1 record · 0 saved as confirmed · 1 disagreement · also held by a witness you don’t run'
    )
  })

  // Sherlock2's ruling on #411: the header names the latest witnessed
  // checkpoint's time, the same one each row's witness line names.
  it('says up to which checkpoint a witness holds, by its time in the viewer\'s zone', () => {
    const at = '2026-11-28T02:00:00Z'
    for (const witness of ['latest', 'earlier'] as const) {
      expect(heroStatusLine({ records: 2, confirmed: 1, disagreements: 0, witness, witnessedAt: at }).split(' · ')[3]).toBe(
        `also held by a witness you don’t run, up to ${formatExchangeTimestamp(at)}`
      )
    }
    // No witnessed checkpoint: no "up to" clause.
    expect(heroStatusLine({ records: 2, confirmed: 1, disagreements: 0, witness: 'pending', witnessedAt: null })).not.toMatch(/up to/)
  })

  // The live run: a witness was set and held earlier checkpoints, the latest
  // line was a cut not offered yet, and the line said "witness off — your
  // choice". Only a witness that is not set reads as off.
  it('never says the witness is off or comments on the choice; the other states say where a witness stands', () => {
    const line = (witness: HeroCounts['witness']) =>
      heroStatusLine({ records: 2, confirmed: 1, disagreements: 0, witness }).split(' · ')[3]
    expect(line('earlier')).toBe('held by a witness you don’t run up to an earlier checkpoint')
    expect(line('pending')).toBe('no checkpoint held by a witness yet (witness on)')
    expect(line('unknown')).toBe('no outside witness')
    // Off by default: the hero states the fact without "witness off — your choice".
    expect(line('off')).toBe('no outside witness')
    for (const state of ['latest', 'earlier', 'pending', 'unknown', 'off'] as const) {
      expect(line(state)).not.toMatch(/off|your choice/)
    }
  })
})

// Ported from the mesh-llm console fork (your-records.test.ts).
describe('What you share', () => {
  it('four switches in order, each with its setting, where it was set, and one sentence', () => {
    const rows = sharingRows(status())
    expect(rows.map((r) => r.key)).toEqual(['record_at_completion', 'history_segments', 'adjudications', 'witness'])
    expect(rows.map((r) => r.state)).toEqual([
      'to the other side',
      'to nodes you’ve dealt with',
      'to the node it’s about',
      'off'
    ])
    expect(rows.every((r) => r.source === 'default')).toBe(true)
    expect(rows[3].whatLeaves).toBe('Nothing is sent: no witness named.')
  })

  it('reads a saved prospective as counterparties, which it always behaved as', () => {
    const row = (value: string) =>
      sharingRows(status({ sharing: { ...status().sharing, history_segments: { value, source: 'set' } } }))[1]
    expect(row('prospective').state).toBe(row('counterparties').state)
    expect(row('prospective').whatLeaves).toBe(row('counterparties').whatLeaves)
  })

  it('a set witness names where checkpoints go, and never records or text', () => {
    const rows = sharingRows(
      status({ sharing: { ...status().sharing, witness: { value: 'https://w.example', source: 'set' } } })
    )
    expect(rows[3]).toMatchObject({ state: 'on', source: 'set' })
    expect(rows[3].whatLeaves).toBe('Your checkpoints, never records or text, go to https://w.example.')
  })

  // #590: a node with no witness reports the string "off" (any letter case), which is not a witness.
  it.each(['off', 'OFF', ' Off ', '', null])('a witness value of %j reads off and ends in no destination', (value) => {
    const s = status({ sharing: { ...status().sharing, witness: { value, source: 'default' } } })
    const row = sharingRows(s)[3]
    expect(row.state).toBe('off')
    expect(row.whatLeaves).toBe('Nothing is sent: no witness named.')
    expect(row.whatLeaves).not.toMatch(/go to/)
  })

  it('says "your choice" only when the owner set the witness off', () => {
    const s = status({ sharing: { ...status().sharing, witness: { value: 'off', source: 'set' } } })
    expect(sharingRows(s)[3].whatLeaves).toBe('Nothing is sent: witness off — your choice.')
  })

  // The saved list changed after start-up (the console cleared it): the node still sends to the old witness.
  it('does not claim nothing is sent while a changed witness list waits for a restart', () => {
    const cleared = status({ sharing: { ...status().sharing, witness: { value: 'off', source: 'set', restart_needed: true } } })
    const row = sharingRows(cleared)[3]
    expect(row.state).toBe('off')
    expect(row.whatLeaves).toBe(WITNESS_RESTART_SAVED)
    expect(row.whatLeaves).not.toMatch(/Nothing is sent/)
  })

  it('without a status, no setting is claimed', () => {
    const rows = sharingRows(null)
    expect(rows.every((r) => r.state === null && r.source === null)).toBe(true)
  })
})

describe('Clean up records', () => {
  it('offers exactly three choices, and none of them removes a record', () => {
    expect(CLEANUP_OPTIONS.map((o) => o.action)).toEqual(['delete_stored_text', 'rebuild_index', 'start_new_log'])
    for (const option of CLEANUP_OPTIONS) expect(option.title).not.toMatch(/delete (a|one|this) record/i)
  })

  it('never runs on sample data or without a node that answered; a new log needs the box ticked and none waiting', () => {
    expect(cleanupBlockedReason('rebuild_index', { sample: true, status: status(), confirmed: true })).toBe(
      SAMPLE_DATA_UNAVAILABLE
    )
    expect(cleanupBlockedReason('rebuild_index', { sample: false, status: null, confirmed: true })).not.toBeNull()
    expect(cleanupBlockedReason('rebuild_index', { sample: false, status: status(), confirmed: false })).toBeNull()
    expect(cleanupBlockedReason('start_new_log', { sample: false, status: status(), confirmed: false })).not.toBeNull()
    expect(cleanupBlockedReason('start_new_log', { sample: false, status: status(), confirmed: true })).toBeNull()
    const waiting = status({ new_history_pending: { requested_at: 't', closing_record_id: 'c' } })
    expect(cleanupBlockedReason('start_new_log', { sample: false, status: waiting, confirmed: true })).toBe(
      NEW_LOG_PENDING
    )
  })

  it('names the record each cleanup sealed, and says so when nothing was', () => {
    const sealed = { capsule_id: 'c'.repeat(64), record_number: 9, kind: 'x' }
    expect(cleanupResultMessage({ action: 'delete_stored_text', deleted_count: 3, sealed })).toBe(
      'Deleted the stored text of 3 records. Sealed as record 9.'
    )
    expect(cleanupResultMessage({ action: 'delete_stored_text', deleted_count: 0, sealed: null })).toBe(
      'There was no stored text to delete, so nothing was sealed.'
    )
    expect(cleanupResultMessage({ action: 'rebuild_index', records_checked: 8, sealed })).toMatch(/Checked 8 records/)
    expect(cleanupResultMessage({ action: 'start_new_log', sealed })).toMatch(/next time this node starts/)
  })
})

describe('Your records facts', () => {
  it('location and checkpoint in words', () => {
    expect(recordsLocationFact(status(), false)).toBe('/data/ledger')
    expect(recordsLocationFact(null, true)).toBe('Not shown on sample data.')
    expect(lastCheckpointFact(8, '2026-09-26T17:37:20.014Z')).toBe(
      'Covers 8 records, made no later than 2026-09-26T17:37:20.014Z.'
    )
    expect(lastCheckpointFact(0, null)).toBe('No checkpoint yet.')
  })
})

describe('Local only', () => {
  const off = { value: 'off', source: 'set' as const }
  const allOff = status({
    sharing: {
      record_at_completion: off,
      history_segments: off,
      adjudications: off,
      exchange_corroboration: off,
      witness: { value: null, source: 'default' }
    } as ReturnType<typeof status>['sharing']
  })

  // #590: a node with no witness reports "off", in any letter case.
  it.each(['off', 'OFF'])('holds when the witness value is %j', (value) => {
    expect(nothingIsShared({ ...allOff, sharing: { ...allOff.sharing!, witness: { value, source: 'default' } } })).toBe(true)
  })

  it('does not hold while a cleared witness list waits for a restart', () => {
    const waiting = { ...allOff, sharing: { ...allOff.sharing!, witness: { value: 'off', source: 'set' as const, restart_needed: true } } }
    expect(nothingIsShared(waiting)).toBe(false)
  })

  it('holds only when every switch is off', () => {
    expect(nothingIsShared(allOff)).toBe(true)
  })

  it('does not hold with the referee on: it sends a prompt to a peer', () => {
    const refereeOn = {
      ...allOff,
      sharing: { ...allOff.sharing, adjudicate_differing_twins: { value: 'on', source: 'set' } }
    } as typeof allOff
    expect(nothingIsShared(refereeOn)).toBe(false)
  })

  it('does not hold while corroboration is on or missing: it answers a stranger', () => {
    const withCorroboration = (value: string | null) =>
      ({
        ...allOff,
        sharing: { ...allOff.sharing, exchange_corroboration: value === null ? undefined : { value, source: 'default' } }
      }) as typeof allOff
    expect(nothingIsShared(withCorroboration('on'))).toBe(false)
    expect(nothingIsShared(withCorroboration(null))).toBe(false)
  })

  it('does not hold with the defaults, with any one switch on, or without a status', () => {
    expect(nothingIsShared(status())).toBe(false)
    expect(
      nothingIsShared(
        status({ sharing: { ...allOff.sharing, record_at_completion: { value: 'counterparty', source: 'set' } } })
      )
    ).toBe(false)
    expect(
      nothingIsShared(status({ sharing: { ...allOff.sharing, history_segments: { value: 'peers', source: 'set' } } }))
    ).toBe(false)
    expect(
      nothingIsShared(
        status({ sharing: { ...allOff.sharing, adjudications: { value: 'deliver_to_subjects', source: 'set' } } })
      )
    ).toBe(false)
    expect(
      nothingIsShared(
        status({ sharing: { ...allOff.sharing, witness: { value: 'https://w.example', source: 'set' } } })
      )
    ).toBe(false)
    expect(nothingIsShared(null)).toBe(false)
  })
})

describe('witness URL on the page', () => {
  it('shows scheme://host/path only: never credentials, a query or a fragment', () => {
    const s = status()
    const witness = { value: 'https://user:secret@witness.example:8443/log/v1?token=abc#frag', source: 'set' as const }
    const row = sharingRows({ ...s, sharing: { ...s.sharing, witness } }).find((r) => r.key === 'witness')
    expect(row?.whatLeaves).toBe('Your checkpoints, never records or text, go to https://witness.example:8443/log/v1.')
    expect(row?.whatLeaves).not.toMatch(/user|secret|token|frag/)
  })
})

describe('exchangeTextNotice', () => {
  const base = {
    records_path: '/d',
    record_count: 1,
    head: null,
    log_id: 'l',
    stored_text_count: 0,
    new_history_pending: null,
    sharing: {} as never
  }

  it('says plainly that this node keeps exchange text, where, for how long, and that nothing is shared', () => {
    expect(exchangeTextNotice({ ...base, exchange_text: { kept: true, retention_days: 30 } })).toEqual({
      text: 'This node keeps the text of requests on its own disk (deleted after 30 days). Nothing is shared.',
      offerDelete: false
    })
    expect(exchangeTextNotice({ ...base, exchange_text: { kept: true, retention_days: 1 } })?.text).toContain(
      'after 1 day)'
    )
  })

  it('once keeping is off, still says so while kept text is on disk, and offers to delete it now', () => {
    expect(
      exchangeTextNotice({ ...base, stored_text_count: 3, exchange_text: { kept: false, retention_days: 30 } })
    ).toEqual({
      text: 'This node still holds 3 kept texts on its own disk (deleted after 30 days, or delete them now). Nothing is shared.',
      offerDelete: true
    })
    expect(
      exchangeTextNotice({ ...base, stored_text_count: 1, exchange_text: { kept: false, retention_days: 30 } })?.text
    ).toContain('holds 1 kept text on')
  })

  it('says nothing when no text is kept or held, or the plugin cannot say', () => {
    expect(exchangeTextNotice({ ...base, exchange_text: { kept: false, retention_days: 30 } })).toBeNull()
    expect(exchangeTextNotice({ ...base, stored_text_count: 2 })).toBeNull()
    expect(exchangeTextNotice(base)).toBeNull()
    expect(exchangeTextNotice(null)).toBeNull()
  })
})

describe('historyCountNote (#591)', () => {
  it('says what the entries beyond the records are, singular and plural', () => {
    expect(historyCountNote({ covered_leaf_count: 96, covered_record_count: 4 })).toContain(
      '4 of them are records. The other 92 are padding: empty filler entries the node adds so a checkpoint does not show exactly how many records it holds. They are not records.'
    )
    expect(historyCountNote({ covered_leaf_count: 2, covered_record_count: 1 })).toContain(
      '1 of them is a record. The other one is padding: an empty filler entry the node adds so a checkpoint does not show exactly how many records it holds. It is not a record.'
    )
  })
  it('says all entries are records when there is no padding', () => {
    expect(historyCountNote({ covered_leaf_count: 3, covered_record_count: 3 })).toContain(
      '3 entries in this node’s sealed log, up to its latest checkpoint: all of them are records.'
    )
  })
  it('reads right for one entry and for a node with only padding', () => {
    expect(historyCountNote({ covered_leaf_count: 1, covered_record_count: 1 })).toContain(
      '1 entry in this node’s sealed log, up to its latest checkpoint: it is a record.'
    )
    expect(historyCountNote({ covered_leaf_count: 5, covered_record_count: 0 })).toContain(
      'None of them are records. All 5 are padding: empty filler entries'
    )
    expect(historyCountNote({ covered_leaf_count: 1, covered_record_count: 0 })).toContain(
      'It is padding, not a record: an empty filler entry'
    )
  })
  it('falls back when either figure is missing or impossible', () => {
    expect(historyCountNote(null)).toBe(HISTORY_COUNT_NOTE)
    expect(historyCountNote({ covered_record_count: 3 })).toBe(HISTORY_COUNT_NOTE)
    expect(historyCountNote({ covered_leaf_count: 2, covered_record_count: 5 })).toBe(HISTORY_COUNT_NOTE)
  })
  it('does not call the difference padding when the node counted an unreadable line', () => {
    // The node's own fixture: 3 covered leaves, 2 records, 1 unreadable line, no padding.
    expect(
      historyCountNote({ covered_leaf_count: 3, covered_record_count: 2, unparsable_line_count: 1 })
    ).toBe(HISTORY_COUNT_NOTE)
    expect(historyCountNote({ covered_leaf_count: 96, covered_record_count: 4, unparsable_line_count: 0 })).toContain(
      'The other 92 are padding'
    )
  })
})

describe('signingKeyFact (#591)', () => {
  it('gives the key History names the node by, and nothing when the node did not say', () => {
    expect(signingKeyFact({ records_path: '/d', signing_key_id: '5f51dfeada3e' } as RecordsStatus)).toBe('5f51dfeada3e')
    expect(signingKeyFact({ records_path: '/d' } as RecordsStatus)).toBeNull()
    expect(signingKeyFact(null)).toBeNull()
  })
})

describe('unlistedRecordsNote (#597)', () => {
  it('says how many of the hero’s records Peers and Requests list, and that the rest are not requests', () => {
    expect(unlistedRecordsNote({ unlisted_records: { total: 3, reasons: [] } }, 7)).toBe(
      'Peers and Requests list 4 of these 7 records. The other 3 are not requests.'
    )
  })

  it('names the kind when every unlisted record is the node’s own sharing-settings record', () => {
    const one = { unlisted_records: { total: 1, reasons: [{ reason: 'policy_version', count: 1 }] } }
    expect(unlistedRecordsNote(one, 7)).toBe(
      'Peers and Requests list 6 of these 7 records. The other one records this node’s sharing settings, not a request.'
    )
    const two = { unlisted_records: { total: 2, reasons: [{ reason: 'policy_version', count: 2 }] } }
    expect(unlistedRecordsNote(two, 7)).toBe(
      'Peers and Requests list 5 of these 7 records. The other 2 record this node’s sharing settings, not requests.'
    )
    const mixed = {
      unlisted_records: {
        total: 2,
        reasons: [
          { reason: 'settlement', count: 1 },
          { reason: 'policy_version', count: 1 }
        ]
      }
    }
    expect(unlistedRecordsNote(mixed, 7)).toBe(
      'Peers and Requests list 5 of these 7 records. The other 2 are not requests.'
    )
  })

  it('does not call a request a non-request: an exchange record with no row of its own gets its own line', () => {
    const folded = { unlisted_records: { total: 1, reasons: [{ reason: 'same_exchange', count: 1 }] } }
    expect(unlistedRecordsNote(folded, 7)).toBe(
      'Requests has a row for 6 of these 7 records. The other one has no row of its own: it is a second record of a request already listed, a request with nothing to match it by, or not a request.'
    )
    const mixed = {
      unlisted_records: {
        total: 3,
        reasons: [
          { reason: 'policy_version', count: 1 },
          { reason: 'uncorrelated', count: 2 }
        ]
      }
    }
    expect(unlistedRecordsNote(mixed, 7)).toBe(
      'Requests has a row for 4 of these 7 records. The other 3 have no row of their own: each is a second record of a request already listed, a request with nothing to match it by, or not a request.'
    )
  })

  it('uses the singular for one record', () => {
    expect(unlistedRecordsNote({ unlisted_records: { total: 1, reasons: [] } }, 7)).toBe(
      'Peers and Requests list 6 of these 7 records. The other one is not a request.'
    )
  })

  it('says nothing when there are none, the node does not report it, or the figure exceeds the rows', () => {
    expect(unlistedRecordsNote({ unlisted_records: { total: 0, reasons: [] } }, 7)).toBeNull()
    expect(unlistedRecordsNote({}, 7)).toBeNull()
    expect(unlistedRecordsNote(null, 7)).toBeNull()
    expect(unlistedRecordsNote({ unlisted_records: { total: 9, reasons: [] } }, 7)).toBeNull()
  })
})

describe('receiptCheckNote (#597)', () => {
  it('says how many receipt-check records the log holds, singular and plural', () => {
    expect(receiptCheckNote({ receipt_audit_count: 1 })).toBe(
      'This node’s log also holds 1 receipt-check record, not counted above or listed here. The History page counts it once a checkpoint covers it.'
    )
    expect(receiptCheckNote({ receipt_audit_count: 2 })).toBe(
      'This node’s log also holds 2 receipt-check records, not counted above or listed here. The History page counts them once a checkpoint covers them.'
    )
  })

  it('prints no line with none or no figure', () => {
    expect(receiptCheckNote({ receipt_audit_count: 0 })).toBeNull()
    expect(receiptCheckNote({})).toBeNull()
    expect(receiptCheckNote(null)).toBeNull()
  })
})

describe('recordKeyFacts (#695)', () => {
  it('names each key by algorithm and every id its records can carry, and none for a node with no ML-DSA key', () => {
    expect(
      recordKeyFacts([
        { alg: 'ML-DSA-65', public_key: 'aa', key_ids: ['11'] },
        { alg: 'ML-DSA-87', public_key: 'bb', key_ids: ['22', '33'] }
      ])
    ).toEqual(['ML-DSA-65 11', 'ML-DSA-87 22 or 33'])
    expect(recordKeyFacts([])).toEqual([])
  })
})

describe('the header with a witness receipt that does not count', () => {
  const receiptCheck = 'a witness receipt is held, but did not pass the check: bad signature'
  const last = (witness: HeroCounts['witness'], check: string | null) =>
    heroStatusLine({ records: 2, confirmed: 1, disagreements: 0, witness, receiptCheck: check }).split(' · ')[3]

  it('says it where it said no checkpoint is held, and only there', () => {
    expect(last('pending', receiptCheck)).toBe(receiptCheck)
    expect(last('off', receiptCheck)).toBe(receiptCheck)
    expect(last('pending', null)).toBe('no checkpoint held by a witness yet (witness on)')
    expect(last('latest', receiptCheck)).toBe('also held by a witness you don’t run')
    expect(
      heroStatusLine({ records: 2, confirmed: 1, disagreements: 0, witness: 'earlier', receiptCheck })
    ).toContain(`earlier checkpoint · ${receiptCheck}`)
  })
})
