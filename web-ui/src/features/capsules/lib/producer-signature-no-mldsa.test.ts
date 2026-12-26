// With no ML-DSA verifier at all (no WebCrypto ML-DSA, and the runtime's
// JavaScript fallback blocked), an ML-DSA record is not checked: never signed,
// never forged.
import { ed25519 } from '@noble/curves/ed25519'
import { parseCoseKey } from '@action-state-group/agent-action-capsule'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ML_DSA_FALLBACK } from '@/lib/test/ml-dsa-fallback'
import { hex, signedBy } from '@/features/capsules/lib/cose-test-signing'
import recordVectors from '@/features/capsules/lib/fixtures/pq-mldsa/record.json'

vi.doMock(ML_DSA_FALLBACK, () => {
  throw new Error('blocked')
})
const { checkProducerSignature, hexBytes } = await import('@/features/capsules/lib/producer-signature')
const { checkOwnRecordSignature } = await import('@/features/capsules/lib/recompute-identity')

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

describe('this node’s own ML-DSA record with no verifier at all', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('is not checkable', async () => {
    const c = (recordVectors.cases as unknown as RecordCase[]).find((x) => x.name === 'mldsa65-kid-sha256-keyid-sha256-signer')!
    vi.stubGlobal('crypto', { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) })
    const record = c.record as unknown as Parameters<typeof checkOwnRecordSignature>[0]
    expect(await checkOwnRecordSignature(record, null, rawKeys(c.keys))).toBeNull()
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
