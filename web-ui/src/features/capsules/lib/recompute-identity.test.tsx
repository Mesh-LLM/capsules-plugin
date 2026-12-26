// A record fetched from a peer counts as signature-verified only under the key
// this node was told that peer signs with (Mesh-LLM/capsules-plugin#414),
// through the real fetch reply into the row's verdict.
import { ed25519 } from '@noble/curves/ed25519'
import { act, renderHook, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { peerKeysFor } from '@/features/capsules/api/evidenceRequestClient'
import { pluginHost } from '@/plugin-host/host'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { recomputeCapsuleId } from '@/features/capsules/lib/canonical'
import { hex, signedBy } from '@/features/capsules/lib/cose-test-signing'
import { recordVerdict } from '@/features/capsules/lib/exchange-row-state'
import { fixtureHalfBody } from '@/features/capsules/lib/pushed-half-fixtures'
import { fetchSignedStatement } from '@/features/capsules/api/client'
import type { CapsuleRecord } from '@/features/capsules/api/types'
import { parseCoseKey } from '@action-state-group/agent-action-capsule'
import { coseSign1 } from '@/features/capsules/lib/cose-test-signing'
import { hexBytes } from '@/features/capsules/lib/producer-signature'
import recordVectors from '@/features/capsules/lib/fixtures/pq-mldsa/record.json'
import {
  checkOwnRecordSignature,
  usePeerLedgerRecompute,
  useRecomputedIdentity
} from '@/features/capsules/lib/recompute-identity'

vi.mock('@/features/capsules/api/evidenceRequestClient', () => ({ peerKeysFor: vi.fn() }))
vi.mock('@/plugin-host/host', () => ({ pluginHost: vi.fn() }))
vi.mock('@/features/capsules/api/client', () => ({ fetchSignedStatement: vi.fn() }))

const PEER = ed25519.utils.randomSecretKey()
const OTHER = ed25519.utils.randomSecretKey()
const PEER_KEY = hex(ed25519.getPublicKey(PEER))

/** Their record, with the `capsule_id` its body really produces. */
async function theirRecord(secret: Uint8Array): Promise<Record<string, unknown>> {
  const body = fixtureHalfBody()
  return signedBy({ ...body, capsule_id: await recomputeCapsuleId(body) }, secret)
}

/** The peer's reply as `mesh_ledger_fetch` gives it, with a PEM of its own choosing. */
function replyWith(record: Record<string, unknown>) {
  const fetchPlugin = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({
      status: 'found',
      capsule: record,
      signed_statement_b64: 'AAA=',
      node_pub_key_pem: '-----BEGIN PUBLIC KEY-----\nAAA=\n-----END PUBLIC KEY-----'
    })
  })
  vi.mocked(pluginHost).mockReturnValue({ network: { fetchPlugin } } as unknown as ReturnType<typeof pluginHost>)
}

async function fetched(record: Record<string, unknown>, askedId = String(record.capsule_id)) {
  replyWith(record)
  const row = { theirs: { state: 'NOT_CHECKED', capsule_id: askedId, peer_id: 'peer-1' } } as unknown as PaneCRow
  const hook = renderHook(() => usePeerLedgerRecompute(row))
  act(() => hook.result.current.fetch())
  await waitFor(() => expect(hook.result.current.status).toBe('found'))
  return hook.result.current
}

describe('a fetched record is judged under the peer’s announced key (#414)', () => {
  beforeEach(() => {
    vi.mocked(peerKeysFor).mockResolvedValue({ ed25519: PEER_KEY, mlDsa: [] })
  })

  it('verifies when the announced key signed it, and confirms', async () => {
    const record = await theirRecord(PEER)
    const result = await fetched(record)
    expect(result).toMatchObject({ idMatch: true, signatureOk: true })
    expect(recordVerdict(result, record, 'fetched', null)).toEqual({ kind: 'closed', weights: 'neither' })
  })

  it('fails a record signed by another key, whatever key the reply supplies', async () => {
    const record = await theirRecord(OTHER)
    const result = await fetched(record)
    expect(result).toMatchObject({ idMatch: true, signatureOk: false })
    expect(recordVerdict(result, record, 'fetched', null)).toEqual({ kind: 'no_verdict', why: 'not_verified' })
  })

  it('fails a signature that covers another id', async () => {
    const record = await theirRecord(PEER)
    const elsewhere = signedBy({ ...record, capsule_id: 'a'.repeat(64) }, PEER)
    const result = await fetched({ ...record, signature: elsewhere.signature })
    expect(result.signatureOk).toBe(false)
  })

  it('fails a record that names, and signs, an id other than the one asked for', async () => {
    const record = await theirRecord(PEER)
    const renamed = signedBy({ ...record, capsule_id: 'b'.repeat(64) }, PEER)
    const result = await fetched(renamed, String(record.capsule_id))
    expect(result).toMatchObject({ idMatch: true, signatureOk: false })
  })

  it('leaves the signature unchecked when no key is announced', async () => {
    vi.mocked(peerKeysFor).mockResolvedValue({ ed25519: null, mlDsa: [] })
    const record = await theirRecord(PEER)
    const result = await fetched(record)
    expect(result.signatureOk).toBeNull()
    expect(recordVerdict(result, record, 'fetched', null)).toEqual({ kind: 'no_verdict', why: 'not_verified' })
  })

  it('fails a record that carries no signature', async () => {
    const { signature: _signature, ...unsigned } = await theirRecord(PEER)
    expect((await fetched(unsigned)).signatureOk).toBe(false)
  })
})

// This node's own record, judged under the keys the node itself serves
// (`node_pub_key_pem`, `/ledger` `ml_dsa_keys`), never a key the record names.
describe('this node’s own record signature (#689)', () => {
  type VectorCase = { name: string; record: Record<string, unknown>; keys: string[] }
  const cases = recordVectors.cases as unknown as VectorCase[]
  const named = (name: string) => cases.find((c) => c.name === name)!
  const rawKeys = (c: VectorCase) => c.keys.map((k) => hex(parseCoseKey(hexBytes(k) as Uint8Array).pub))
  const own = (c: VectorCase) => c.record as CapsuleRecord

  /** The SPKI PEM `/ledger` serves for an Ed25519 key. */
  function pemOf(secret: Uint8Array): string {
    const der = Uint8Array.from([...hexBytes('302a300506032b6570032100')!, ...ed25519.getPublicKey(secret)])
    return `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...der))}\n-----END PUBLIC KEY-----`
  }

  const ID = 'ab'.repeat(32)

  it.each([
    ['ML-DSA-65 (-49)', 'mldsa65-kid-sha256-keyid-sha256-signer'],
    ['ML-DSA-87 (-50)', 'mldsa87-kid-sha384-keyid-sha384-signer']
  ])('verifies a %s record under the node’s served ML-DSA key', async (_alg, name) => {
    const c = named(name)
    expect(await checkOwnRecordSignature(own(c), null, rawKeys(c))).toBe(true)
  })

  it('verifies an Ed25519 (-8) record under the key from node_pub_key_pem', async () => {
    const record = signedBy({ capsule_id: ID }, PEER) as CapsuleRecord
    expect(await checkOwnRecordSignature(record, pemOf(PEER), [])).toBe(true)
    // A node that also serves ML-DSA keys still verifies its older Ed25519 records.
    const c = named('mldsa65-kid-sha256-keyid-sha256-signer')
    expect(await checkOwnRecordSignature(record, pemOf(PEER), rawKeys(c))).toBe(true)
  })

  it('does not verify under a key that is not the node’s: wrong ML-DSA key, wrong Ed25519 key', async () => {
    const c = named('mldsa65-kid-sha256-keyid-sha256-other')
    expect(await checkOwnRecordSignature(own(c), null, rawKeys(c))).toBe(false)
    const record = signedBy({ capsule_id: ID }, OTHER) as CapsuleRecord
    expect(await checkOwnRecordSignature(record, pemOf(PEER), [])).toBe(false)
  })

  it('does not verify an ML-DSA record whose key_id names another held key (kid swap)', async () => {
    const c = named('mldsa65-kid-sha256-keyid-sha256-signer')
    const other = named('mldsa87-kid-sha256-keyid-sha256-signer')
    const swapped = { ...c.record, key_id: other.record.key_id } as CapsuleRecord
    const held = [...rawKeys(c), ...rawKeys(other)]
    expect(await checkOwnRecordSignature(own(c), null, held)).toBe(true)
    expect(await checkOwnRecordSignature(swapped, null, held)).toBe(false)
  })

  it('does not verify a corrupted envelope', async () => {
    const c = named('mldsa65-signature-altered')
    expect(await checkOwnRecordSignature(own(c), null, rawKeys(c))).toBe(false)
  })

  it('reads an ML-DSA record as not checkable (never verified, never failed) with no key served, and checks it without WebCrypto ML-DSA', async () => {
    const c = named('mldsa65-kid-sha256-keyid-sha256-signer')
    // An old node serves no ML-DSA keys and, here, no Ed25519 key either.
    expect(await checkOwnRecordSignature(own(c), null, [])).toBeNull()
    // An old node with an Ed25519 key: the ML-DSA record's key is unresolved, so it cannot be told apart from a forgery.
    expect(await checkOwnRecordSignature(own(c), pemOf(PEER), [])).toBeNull()
    const real = globalThis.crypto.subtle
    const subtle = new Proxy(real, {
      get(target, prop) {
        if (prop === 'importKey') {
          return async (format: string, data: BufferSource, algorithm: { name?: string } | string, ...rest: unknown[]) => {
            const name = typeof algorithm === 'string' ? algorithm : algorithm.name
            if (name?.startsWith('ML-DSA')) throw new DOMException('no ML-DSA', 'NotSupportedError')
            return (target.importKey as (...args: unknown[]) => Promise<CryptoKey>)(format, data, algorithm, ...rest)
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      }
    })
    vi.stubGlobal('crypto', { subtle, getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) })
    try {
      expect(await checkOwnRecordSignature(own(c), null, rawKeys(c))).toBe(true)
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('does not verify a record with only one of signature and key_id (a partial envelope)', async () => {
    const full = signedBy({ capsule_id: ID }, PEER)
    const { key_id: _keyId, ...noKeyId } = full
    const { signature: _signature, ...noSignature } = full
    expect(await checkOwnRecordSignature(noKeyId as CapsuleRecord, pemOf(PEER), [])).toBe(false)
    expect(await checkOwnRecordSignature(noSignature as CapsuleRecord, pemOf(PEER), [])).toBe(false)
  })

  it('does not let a malformed or empty envelope field fall back to a valid statement', async () => {
    const statement = hexBytes(coseSign1(Uint8Array.from([1, 2, 3]), PEER))!
    vi.mocked(fetchSignedStatement).mockResolvedValue(statement)
    for (const bad of [{ signature: '' }, { key_id: 7 }, { signature: '', key_id: '' }, { signature: 1, key_id: null }, { signature: null }, { key_id: null }]) {
      const record = { capsule_id: ID, ...bad } as unknown as CapsuleRecord
      expect(await checkOwnRecordSignature(record, pemOf(PEER), [])).toBe(false)
    }
  })

  it('keeps the signed-statement check for a record with no envelope (an older ledger)', async () => {
    const record = { capsule_id: ID } as CapsuleRecord
    const statement = (secret: Uint8Array) => hexBytes(coseSign1(Uint8Array.from([1, 2, 3]), secret))
    vi.mocked(fetchSignedStatement).mockResolvedValue(statement(PEER))
    expect(await checkOwnRecordSignature(record, pemOf(PEER), [])).toBe(true)
    vi.mocked(fetchSignedStatement).mockResolvedValue(statement(OTHER))
    expect(await checkOwnRecordSignature(record, pemOf(PEER), [])).toBe(false)
    vi.mocked(fetchSignedStatement).mockResolvedValue(null)
    expect(await checkOwnRecordSignature(record, pemOf(PEER), [])).toBeNull()
  })

  it('judges the same record again when the served keys change, never keeping an earlier verdict', async () => {
    const c = named('mldsa65-kid-sha256-keyid-sha256-signer')
    const keys = rawKeys(c)
    const hook = renderHook(({ k }) => useRecomputedIdentity(own(c), null, k), { initialProps: { k: [] as string[] } })
    await waitFor(() => expect(hook.result.current.signatureOk).toBeNull())
    hook.rerender({ k: keys })
    await waitFor(() => expect(hook.result.current.signatureOk).toBe(true))
    hook.rerender({ k: [] })
    await waitFor(() => expect(hook.result.current.signatureOk).toBeNull())
  })

  it('drops the earlier verdict at once when the same record id comes back with another envelope', async () => {
    const good = named('mldsa65-kid-sha256-keyid-sha256-signer')
    const altered = named('mldsa65-signature-altered')
    const keys = rawKeys(good)
    const hook = renderHook(({ r }) => useRecomputedIdentity(r, null, keys), { initialProps: { r: own(good) } })
    await waitFor(() => expect(hook.result.current.signatureOk).toBe(true))
    // Same capsule_id (the envelope is outside it), another signature: never the old pass.
    hook.rerender({ r: { ...own(good), signature: altered.record.signature } as CapsuleRecord })
    expect(hook.result.current).toEqual({ idMatch: null, signatureOk: null })
    await waitFor(() => expect(hook.result.current.signatureOk).toBe(false))
  })

  it('tells apart envelopes a string coercion would merge, and renders an envelope that cannot be coerced', async () => {
    const good = named('mldsa65-kid-sha256-keyid-sha256-signer')
    const keys = rawKeys(good)
    const hook = renderHook(({ r }) => useRecomputedIdentity(r, null, keys), { initialProps: { r: own(good) } })
    await waitFor(() => expect(hook.result.current.signatureOk).toBe(true))
    // An array holding the same text coerces to the same string, but it is not the envelope.
    hook.rerender({ r: { ...own(good), signature: [good.record.signature] } as unknown as CapsuleRecord })
    expect(hook.result.current.signatureOk).toBeNull()
    await waitFor(() => expect(hook.result.current.signatureOk).toBe(false))
    // An object with no usable toString must not throw during render.
    const opaque = Object.assign(Object.create(null), {}) as unknown as string
    expect(() => hook.rerender({ r: { ...own(good), signature: opaque } as CapsuleRecord })).not.toThrow()
    await waitFor(() => expect(hook.result.current.signatureOk).toBe(false))
  })
})
