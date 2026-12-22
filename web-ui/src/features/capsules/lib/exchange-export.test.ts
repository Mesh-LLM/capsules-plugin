import { describe, expect, it, vi } from 'vitest'
import { ed25519 } from '@noble/curves/ed25519'
import { coseKeyThumbprint, parseCoseKey } from '@action-state-group/agent-action-capsule'
import { buildIntegrityEvidenceFile, exchangeRowsToCsv } from '@/features/capsules/lib/exchange-export'
import { hex, signedBy } from '@/features/capsules/lib/cose-test-signing'
import { checkProducerSignature, describeRecordKeys, hexBytes, type RecordKey } from '@/features/capsules/lib/producer-signature'
import recordVectors from '@/features/capsules/lib/fixtures/pq-mldsa/record.json'
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import type { PaneARow, PaneCRow } from '@/features/capsules/api/sidecarTypes'

function row(overrides: Partial<ExchangeLedgerRow>): ExchangeLedgerRow {
  return {
    exchangeKey: 'exch-1',
    timestamp: '2026-09-08T00:00:00Z',
    roleTag: 'ASKED',
    counterparty: 'node:aa11bb22',
    confirmed: true,
    localOnly: false,
    hasIssue: false,
    checksText: '—',
    rightCellState: { kind: 'closed', date: null },
    contentToggleState: { your: { kind: 'populated', date: null }, their: { kind: 'not_asked', date: null } },
    sessionId: null,
    twinBracketId: null,
    raw: {} as PaneCRow,
    ...overrides
  }
}

const named = (r: ExchangeLedgerRow) => r.counterparty

describe('exchangeRowsToCsv', () => {
  it('names the other side and your role as the row on screen does', () => {
    const csv = exchangeRowsToCsv(
      [row({ counterparty: 'key:0123456789abcdef', roleTag: 'ASKED' }), row({ roleTag: 'SERVED' })],
      (r) => (r.roleTag === 'ASKED' ? 'Ethans-Mac-Mini (b1746b6a33)' : null)
    )
    const [, asked, served] = csv.split('\n')
    expect(asked).toContain(',Ethans-Mac-Mini (b1746b6a33),You asked,')
    expect(served).toContain(',,You served,')
    expect(csv).not.toContain('key:')
  })

  it('keeps a self-reported name that looks like a formula as text', () => {
    for (const name of ['=HYPERLINK("x")', '+1', '-1', '@sum', '＝1', '＋1', '－1', '＠sum']) {
      const csv = exchangeRowsToCsv([row({})], () => name)
      const cell = csv.split('\n')[1]
      expect(cell).toContain(name.includes('"') ? `"'=HYPERLINK(""x"")"` : `,'${name},`)
    }
  })

  it('is a distinct view export — the header names the exported columns', () => {
    const csv = exchangeRowsToCsv([row({})], named)
    const [header] = csv.split('\n')
    expect(header).toBe('Time,Exchange ID,Counterparty,Your role,Confirmed')
  })

  // The plugin computes no checks for a row yet, so the file claims none (#507).
  it('has no Checks column', () => {
    const csv = exchangeRowsToCsv([row({ checksText: 'checkpoint signed' })], named)
    expect(csv).not.toContain('Checks')
    expect(csv).not.toContain('checkpoint signed')
  })

  it('quotes a field containing a comma', () => {
    const csv = exchangeRowsToCsv([row({})], () => 'a, b')
    expect(csv).toContain('"a, b"')
  })
})

type Vector = { name: string; record: Record<string, unknown>; keys: string[] }
const vectors = recordVectors.cases as unknown as Vector[]
const vector = (name: string): Vector => vectors.find((c) => c.name === name)!
const rawKeys = (v: Vector): string[] => v.keys.map((k) => hex(parseCoseKey(hexBytes(k) as Uint8Array).pub))
const sealed = (record: Record<string, unknown>): PaneARow =>
  ({ capsule_id: String(record.capsule_id), record, timestamp: null, rungs: {} }) as unknown as PaneARow
type ExportedFile = { schema: string; sealed: PaneARow[]; ml_dsa_keys: string[]; record_keys: RecordKey[] }

describe('buildIntegrityEvidenceFile (#696: an ML-DSA row checks from the file alone)', () => {
  it.each([
    ['ML-DSA-65', 'mldsa65-kid-sha256-keyid-sha256-signer', 1],
    ['ML-DSA-87 under its SHA-256 id', 'mldsa87-kid-sha256-keyid-sha256-signer', 2],
    ['ML-DSA-87 under its SHA-384 id', 'mldsa87-kid-sha256-keyid-sha384-signer', 2]
  ])('%s: the file holds the key and the id the row names, and the row verifies from it', async (alg, name, ids) => {
    const v = vector(name)
    const file = await buildIntegrityEvidenceFile([sealed(v.record)], null, { status: 'ready', mlDsaKeys: rawKeys(v) })
    expect(file.ok).toBe(true)
    if (!file.ok) return
    const body = JSON.parse(file.text) as ExportedFile
    expect(body.schema).toBe('mesh-ledger-integrity-evidence/1')
    expect(body.ml_dsa_keys).toEqual(rawKeys(v))
    // The vector holds the signer and one other key: each is listed, labelled by its size.
    expect(body.record_keys.map((k) => k.public_key)).toEqual(rawKeys(v))
    const named = body.record_keys.filter((k) => k.key_ids.includes(v.record.key_id as string))
    expect(named).toHaveLength(1)
    expect(named[0].alg).toBe(alg.split(' ')[0])
    expect(named[0].key_ids).toHaveLength(ids)
    // Offline: the row and the keys read from the file, nothing from the app.
    expect(await checkProducerSignature(body.sealed[0].record as Record<string, unknown>, { ed25519: null, mlDsa: body.ml_dsa_keys })).toBe('verified')
  })

  it('refuses a file whose ML-DSA row has no key: list empty, key not the signer, loading, or not served', async () => {
    const v = vector('mldsa65-kid-sha256-keyid-sha256-signer')
    const other = vector('mldsa87-kid-sha256-keyid-sha256-signer')
    const rows = [sealed(v.record)]
    for (const keys of [
      { status: 'ready', mlDsaKeys: [] },
      { status: 'ready', mlDsaKeys: rawKeys(other) },
      { status: 'pending' },
      { status: 'error' }
    ] as const) {
      const file = await buildIntegrityEvidenceFile(rows, null, keys)
      expect(file.ok).toBe(false)
      if (!file.ok) expect(file.message).toMatch(/not saved/)
    }
  })

  it('refuses a row whose key_id names a held key that is not the one that signed it', async () => {
    // `key_id` names one key of the vector but a different one signed: holding only the named key cannot check the row.
    const v = vector('mldsa87-kid-sha256-keyid-sha384-other')
    const rows = [sealed(v.record)]
    const all = await describeRecordKeys(rawKeys(v))
    const named = all!.find((k) => k.key_ids.includes(v.record.key_id as string))!
    expect(named).toBeDefined()
    // Only the key `key_id` names is held: it did not sign, so the row cannot be checked from the file.
    const onlyNamed = await buildIntegrityEvidenceFile(rows, null, { status: 'ready', mlDsaKeys: [named.public_key] })
    expect(onlyNamed.ok).toBe(false)
    if (!onlyNamed.ok) expect(onlyNamed.message).toMatch(/could not be tied to one key/)
    const both = await buildIntegrityEvidenceFile(rows, null, { status: 'ready', mlDsaKeys: rawKeys(v) })
    expect(both.ok).toBe(false)
  })

  it('refuses a row whose declared algorithm differs from the held key’s', async () => {
    // A held ML-DSA-65 key whose thumbprint, computed as if ML-DSA-87, is named by a (forged) record.
    const v = vector('mldsa65-kid-sha256-keyid-sha256-signer')
    // The envelope's declared alg flipped from -49 to -50 and `key_id` set to a key's thumbprint under -50: for
    // whichever held key signed it, only the algorithm check can refuse the row.
    for (const raw of rawKeys(v)) {
      const asAlg87 = await coseKeyThumbprint({ kty: 7, alg: -50, crv: 0, pub: hexBytes(raw) as Uint8Array }, 'SHA-256')
      const record = {
        ...v.record,
        signature: String(v.record.signature).replace('a301383003', 'a301383103'),
        key_id: hex(asAlg87 as Uint8Array)
      }
      const file = await buildIntegrityEvidenceFile([sealed(record)], null, { status: 'ready', mlDsaKeys: rawKeys(v) })
      expect(file.ok).toBe(false)
    }
  })

  it('leaves record_keys out, and keeps the keys, when no id can be computed for an Ed25519-only file', async () => {
    const v = vector('mldsa65-kid-sha256-keyid-sha256-signer')
    const spy = vi.spyOn(globalThis.crypto.subtle, 'digest').mockRejectedValue(new Error('no digest'))
    try {
      const file = await buildIntegrityEvidenceFile(
        [sealed(signedBy({ capsule_id: 'ab'.repeat(32) }, ed25519.utils.randomSecretKey()))],
        null,
        { status: 'ready', mlDsaKeys: rawKeys(v) }
      )
      expect(file.ok).toBe(true)
      if (!file.ok) return
      const body = JSON.parse(file.text) as Record<string, unknown>
      expect(body.ml_dsa_keys).toEqual(rawKeys(v))
      expect(body).not.toHaveProperty('record_keys')
    } finally {
      spy.mockRestore()
    }
  })

  it('treats a failing digest as no digest: no file with ML-DSA rows, a file without them', async () => {
    const v = vector('mldsa65-kid-sha256-keyid-sha256-signer')
    const spy = vi.spyOn(globalThis.crypto.subtle, 'digest').mockRejectedValue(new Error('no digest'))
    try {
      const withRow = await buildIntegrityEvidenceFile([sealed(v.record)], null, { status: 'ready', mlDsaKeys: rawKeys(v) })
      expect(withRow.ok).toBe(false)
      const edOnly = await buildIntegrityEvidenceFile(
        [sealed(signedBy({ capsule_id: 'ab'.repeat(32) }, ed25519.utils.randomSecretKey()))],
        null,
        { status: 'ready', mlDsaKeys: rawKeys(v) }
      )
      expect(edOnly.ok).toBe(true)
    } finally {
      spy.mockRestore()
    }
  })

  it('leaves a file with only Ed25519 rows as before, with or without keys', async () => {
    const secret = ed25519.utils.randomSecretKey()
    const rows = [sealed(signedBy({ capsule_id: 'ab'.repeat(32) }, secret))]
    for (const keys of [{ status: 'pending' }, { status: 'error' }, { status: 'ready', mlDsaKeys: [] }] as const) {
      const file = await buildIntegrityEvidenceFile(rows, null, keys)
      expect(file.ok).toBe(true)
      if (!file.ok) continue
      const body = JSON.parse(file.text) as ExportedFile
      expect(body.sealed).toHaveLength(1)
      // Keys the node gave and reported empty are written as []; keys not known are left out, never [].
      if (keys.status === 'ready') {
        expect(body.ml_dsa_keys).toEqual([])
        expect(body.record_keys).toEqual([])
      } else {
        expect(body).not.toHaveProperty('ml_dsa_keys')
        expect(body).not.toHaveProperty('record_keys')
      }
    }
  })

  it('writes every key a node holds, even one no exported row names', async () => {
    const a = vector('mldsa65-kid-sha256-keyid-sha256-signer')
    const b = vector('mldsa87-kid-sha256-keyid-sha256-signer')
    const file = await buildIntegrityEvidenceFile([sealed(a.record)], null, { status: 'ready', mlDsaKeys: [...rawKeys(a), ...rawKeys(b)] })
    expect(file.ok).toBe(true)
    if (file.ok) expect(new Set((JSON.parse(file.text) as ExportedFile).record_keys.map((k) => k.alg))).toEqual(new Set(['ML-DSA-65', 'ML-DSA-87']))
  })
})
