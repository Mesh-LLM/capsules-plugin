// Producer signatures under the keys this node holds: EdDSA (-8), ML-DSA-65
// (-49) and ML-DSA-87 (-50). The ML-DSA cases are the agent-action-capsule
// cross-implementation vectors (`fixtures/pq-mldsa/`, ts/v0.21.0), written by
// the Go reference from the draft, not by the library under test.
import { ed25519 } from '@noble/curves/ed25519'
import { parseCoseKey, probeMlDsa } from '@action-state-group/agent-action-capsule'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { coseSign1, hex, signedBy } from '@/features/capsules/lib/cose-test-signing'
import { checkProducerSignature, hexBytes, type NodeKeys } from '@/features/capsules/lib/producer-signature'
import recordVectors from '@/features/capsules/lib/fixtures/pq-mldsa/record.json'

type RecordCase = {
  name: string
  record: Record<string, unknown>
  keys: string[]
  expected: { verdict: 'authored' | 'invalid' | 'unchecked'; without_mldsa?: 'authored' | 'invalid' | 'unchecked' }
}

/** The raw public keys of a vector's COSE_Key candidates: what the plugin hands this page. */
function rawKeys(coseKeys: readonly string[]): string[] {
  return coseKeys.map((k) => hex(parseCoseKey(hexBytes(k) as Uint8Array).pub))
}

const OUTCOME = { authored: 'verified', invalid: 'invalid', unchecked: 'unchecked' } as const

describe('ML-DSA producer signatures (AAC pq-mldsa record vectors)', () => {
  it('runs on a runtime with WebCrypto ML-DSA', async () => {
    expect(await probeMlDsa()).toBe(true)
  })

  const cases = recordVectors.cases as unknown as RecordCase[]
  it.each(cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const keys: NodeKeys = { ed25519: null, mlDsa: rawKeys(c.keys) }
    expect(await checkProducerSignature(c.record, keys)).toBe(OUTCOME[c.expected.verdict])
  })

  it('never takes the key from the record: with none held the signature is not checked, never passed', async () => {
    const authored = cases.find((c) => c.expected.verdict === 'authored' && c.name.startsWith('mldsa65'))
    expect(authored).toBeDefined()
    // No ML-DSA key held for this peer: its signature can't be checked, never passed.
    expect(await checkProducerSignature(authored!.record, { ed25519: null, mlDsa: [] })).toBe('unchecked')
  })

  it('does not accept a signature by one held key whose key_id names another held key', async () => {
    const c65 = cases.find((c) => c.name === 'mldsa65-kid-sha256-keyid-sha256-signer')!
    const other = cases.find((c) => c.name === 'mldsa87-kid-sha256-keyid-sha256-signer')!
    // Hold both keys; the record is signed by the first and names the second.
    const keys: NodeKeys = { ed25519: null, mlDsa: [...rawKeys(c65.keys), ...rawKeys(other.keys)] }
    const wrongName = { ...c65.record, key_id: other.record.key_id }
    expect(await checkProducerSignature(c65.record, keys)).toBe('verified')
    expect(await checkProducerSignature(wrongName, keys)).toBe('invalid')
  })
})

describe('EdDSA (-8) producer signatures', () => {
  const SECRET = ed25519.utils.randomSecretKey()
  const KEY = hex(ed25519.getPublicKey(SECRET))
  const record = signedBy({ capsule_id: 'ab'.repeat(32) }, SECRET)

  it('verifies under the announced key', async () => {
    expect(await checkProducerSignature(record, { ed25519: KEY, mlDsa: [] })).toBe('verified')
  })

  it('compares the announced key without regard to hex case', async () => {
    expect(await checkProducerSignature(record, { ed25519: KEY.toUpperCase(), mlDsa: [] })).toBe('verified')
  })

  it('fails under any other key, and with no key held', async () => {
    const other = hex(ed25519.getPublicKey(ed25519.utils.randomSecretKey()))
    expect(await checkProducerSignature(record, { ed25519: other, mlDsa: [] })).toBe('invalid')
    expect(await checkProducerSignature(record, { ed25519: null, mlDsa: [] })).toBe('invalid')
  })

  it('fails a record that names the announced key but is signed by another', async () => {
    const forged = { ...signedBy({ capsule_id: 'ab'.repeat(32) }, ed25519.utils.randomSecretKey()), key_id: KEY }
    expect(await checkProducerSignature(forged, { ed25519: KEY, mlDsa: [] })).toBe('invalid')
  })

  it('fails when the envelope does not sign the record’s own id', async () => {
    expect(await checkProducerSignature({ ...record, capsule_id: '08'.repeat(32) }, { ed25519: KEY, mlDsa: [] })).toBe(
      'invalid'
    )
  })

  it.each(['content_type', 'kid'] as const)('rejects an envelope with no %s in its protected header', async (omit) => {
    const id = Uint8Array.from({ length: 32 }, () => 0xab)
    const bare = { capsule_id: hex(id), key_id: KEY, signature: coseSign1(id, SECRET, omit) }
    expect(await checkProducerSignature(bare, { ed25519: KEY, mlDsa: [] })).toBe('invalid')
  })

  it('holds a peer’s Ed25519 key alongside ML-DSA keys: the Ed25519 record still verifies', async () => {
    const c = (recordVectors.cases as unknown as RecordCase[])[0]
    expect(await checkProducerSignature(record, { ed25519: KEY, mlDsa: rawKeys(c.keys) })).toBe('verified')
  })
})

describe('a browser with no WebCrypto ML-DSA', () => {
  afterEach(() => vi.unstubAllGlobals())

  /** A SubtleCrypto that has everything but ML-DSA, as an older browser does. */
  function withoutMlDsa() {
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
    vi.stubGlobal('crypto', { subtle, getRandomValues: real ? globalThis.crypto.getRandomValues.bind(globalThis.crypto) : undefined })
  }

  const cases = recordVectors.cases as unknown as RecordCase[]

  it('reads a well-formed ML-DSA record as not checked, never as signed and never as forged', async () => {
    withoutMlDsa()
    const authored = cases.find((c) => c.name === 'mldsa65-kid-sha256-keyid-sha256-signer')!
    expect(await checkProducerSignature(authored.record, { ed25519: null, mlDsa: rawKeys(authored.keys) })).toBe(
      'unchecked'
    )
  })

  it('still calls a record that names another key invalid', async () => {
    withoutMlDsa()
    const other = cases.find((c) => c.name === 'mldsa65-kid-sha256-keyid-sha256-other')!
    expect(await checkProducerSignature(other.record, { ed25519: null, mlDsa: rawKeys(other.keys) })).toBe('invalid')
  })

  // The vectors' own rule for a runtime with no ML-DSA verifier (their README):
  // `without_mldsa` when a case gives it, else an expected `authored` reads as `unchecked`.
  it.each(cases.map((c) => [c.name, c] as const))('%s grades as the vectors say without ML-DSA', async (_n, c) => {
    withoutMlDsa()
    const expected = c.expected.without_mldsa ?? c.expected.verdict
    const outcome = await checkProducerSignature(c.record, { ed25519: null, mlDsa: rawKeys(c.keys) })
    expect(outcome).toBe(OUTCOME[expected === 'authored' ? 'unchecked' : expected])
  })

  it('does not disturb an Ed25519 record', async () => {
    withoutMlDsa()
    const secret = ed25519.utils.randomSecretKey()
    const record = signedBy({ capsule_id: 'cd'.repeat(32) }, secret)
    expect(await checkProducerSignature(record, { ed25519: hex(ed25519.getPublicKey(secret)), mlDsa: [] })).toBe(
      'verified'
    )
  })
})

describe('a WebCrypto call that throws', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('is a check that could not run for an ML-DSA record, and leaves an Ed25519 record verified', async () => {
    const real = globalThis.crypto.subtle
    const subtle = new Proxy(real, {
      get(target, prop) {
        if (prop === 'importKey') {
          return async (format: string, data: BufferSource, algorithm: { name?: string } | string, ...rest: unknown[]) => {
            const name = typeof algorithm === 'string' ? algorithm : algorithm.name
            if (name?.startsWith('ML-DSA')) throw new DOMException('broken', 'OperationError')
            return (target.importKey as (...args: unknown[]) => Promise<CryptoKey>)(format, data, algorithm, ...rest)
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      }
    })
    vi.stubGlobal('crypto', { subtle, getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) })
    const c = (recordVectors.cases as unknown as RecordCase[]).find((x) => x.name === 'mldsa65-kid-sha256-keyid-sha256-signer')!
    await expect(checkProducerSignature(c.record, { ed25519: null, mlDsa: rawKeys(c.keys) })).resolves.toBe('unchecked')
    const secret = ed25519.utils.randomSecretKey()
    const record = signedBy({ capsule_id: 'ef'.repeat(32) }, secret)
    await expect(checkProducerSignature(record, { ed25519: hex(ed25519.getPublicKey(secret)), mlDsa: [] })).resolves.toBe(
      'verified'
    )
  })
})

describe('a runtime with no SubtleCrypto at all', () => {
  afterEach(() => vi.unstubAllGlobals())

  // No digest and no ML-DSA verifier: every vector grades as the vectors' own
  // rule for a runtime with no ML-DSA verifier says, so a key that is provably
  // another key (same-length identifiers that differ) is still invalid and a
  // record that needs a digest to be told is only not checked.
  const cases = recordVectors.cases as unknown as RecordCase[]
  it.each(cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    vi.stubGlobal('crypto', { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) })
    // Two vectors name the other key by a SHA-384 thumbprint against a SHA-256 kid
    // (or the reverse): telling them needs a SHA-384 digest this runtime lacks, so
    // the AAC library itself grades them `unchecked` here (verifyRecordSignature,
    // checked by hand against ts/v0.21.0), not the `invalid` of a runtime with SHA-384.
    const needsSha384 = ['mldsa87-kid-sha256-keyid-sha384-other', 'mldsa87-kid-sha384-keyid-sha256-other'].includes(c.name)
    const expected = needsSha384 ? 'unchecked' : (c.expected.without_mldsa ?? c.expected.verdict)
    const outcome = await checkProducerSignature(c.record, { ed25519: null, mlDsa: rawKeys(c.keys) })
    expect(outcome).toBe(OUTCOME[expected === 'authored' ? 'unchecked' : expected])
  })
})
