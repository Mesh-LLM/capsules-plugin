// A record's producer signature, checked under a key this node was told the
// producer signs with -- never under a key the record or its sender names
// for itself. Shared by "Ask them for their record" (`ask-for-record.ts`), the
// fetched-record check (`recompute-identity.ts`) and THE gate's SERVED-row
// check (`exchange-row-state.ts`).
//
// The envelope is verified by the agent-action-capsule library's
// `verifyProducerEnvelope` (EdDSA -8, ML-DSA-65 -49, ML-DSA-87 -50, with the
// protected-`kid` rules of draft-mih-scitt-agent-action-capsule-07). It does not
// know which keys this node holds for the producer, so this module adds the
// binding: the record's `key_id` must name the key that actually verified it.
import { coseSign1KeyId } from '@/features/capsules/lib/cose'
import {
  coseKeyThumbprint,
  probeMlDsa,
  verifyProducerEnvelope,
  type CoseKey
} from '@action-state-group/agent-action-capsule'

function str(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null
}

export function hexBytes(hex: string): Uint8Array | null {
  if (!/^([0-9a-f]{2})+$/i.test(hex)) return null
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return bytes
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i])
}

/** The keys this node holds for one producer: the Ed25519 key id it was told
 *  (hex), and its ML-DSA public keys (raw, hex). Never read from a record. */
export type NodeKeys = { ed25519: string | null; mlDsa: readonly string[] }

export const NO_NODE_KEYS: NodeKeys = { ed25519: null, mlDsa: [] }

/** A stable name for a set of keys, so a verdict can say which keys it was
 *  reached under (`KeyedOutcome`). */
export function keysFingerprint(keys: NodeKeys): string {
  return `${keys.ed25519?.toLowerCase() ?? ''}|${keys.mlDsa.map((k) => k.toLowerCase()).sort().join(',')}`
}

/** What a producer signature check found. `unchecked` is a check that could
 *  not run (no ML-DSA verifier, native or the runtime's JavaScript one, or the
 *  signing key is not one this node holds): neither verified nor a forgery. */
export type SignatureOutcome = 'verified' | 'invalid' | 'unchecked'

/** A verdict with the keys it was reached under (`keysFingerprint`): a
 *  consumer that is bound to other keys now must not count it. */
export type KeyedOutcome = { outcome: SignatureOutcome; keys: string }

export async function checkKeyedSignature(record: Record<string, unknown>, keys: NodeKeys): Promise<KeyedOutcome> {
  return { outcome: await checkProducerSignature(record, keys), keys: keysFingerprint(keys) }
}

/** `PeerRecomputeState.signatureOk` for an outcome: `null` is a check that could not run. */
export function outcomeOk(outcome: SignatureOutcome): boolean | null {
  return outcome === 'verified' ? true : outcome === 'invalid' ? false : null
}

/** The announced key's bytes, when the item names that same key. */
export function announcedKeyBytes(namedKeyId: unknown, announcedKeyId: string | null): Uint8Array | null {
  const named = str(namedKeyId)?.toLowerCase()
  if (!announcedKeyId || named !== announcedKeyId.toLowerCase()) return null
  const key = hexBytes(announcedKeyId)
  return key && key.length === 32 ? key : null
}

const ALG_MLDSA65 = -49
const ALG_MLDSA87 = -50
const AKP = 7
const ML_DSA_KEY_ALG: Record<number, number> = { 1952: ALG_MLDSA65, 2592: ALG_MLDSA87 }

/** The node's ML-DSA public keys as COSE keys (the size picks -49 or -50);
 *  an entry that is not hex or not an ML-DSA key size is dropped. */
function mlDsaCoseKeys(keys: readonly string[]): CoseKey[] {
  const out: CoseKey[] = []
  for (const hex of keys) {
    const pub = hexBytes(hex)
    const alg = pub ? ML_DSA_KEY_ALG[pub.length] : undefined
    if (pub && alg) out.push({ kty: AKP, alg, crv: 0, pub })
  }
  return out
}

/** Whether `keyId` is the RFC 9679 thumbprint of the key that verified the
 *  envelope, under the hash its own length selects (SHA-384 only for -50);
 *  `undefined` when this runtime has no digest to compute it with. */
async function keyIdNamesSigner(keyId: Uint8Array, alg: number, pub: Uint8Array): Promise<boolean | undefined> {
  const hash = keyId.length === 32 ? 'SHA-256' : keyId.length === 48 && alg === ALG_MLDSA87 ? 'SHA-384' : null
  if (!hash) return false
  const print = await coseKeyThumbprint({ kty: AKP, alg, crv: 0, pub }, hash)
  // No digest in this runtime: it could not be told, which is not "names another key".
  return print === undefined ? undefined : sameBytes(print, keyId)
}

/** A record's producer signature: a COSE_Sign1 over its own 32-byte
 *  `capsule_id`, under a key this node was told the peer signs with. `key_id`
 *  must name the key that verified it: for Ed25519 the announced key itself,
 *  for ML-DSA a thumbprint of one of the node's keys. A record naming any
 *  other key is `invalid`. A check that could not run (no ML-DSA
 *  verifier, an ML-DSA record when no key of that peer is held, a failed
 *  WebCrypto call) is `unchecked`. */
export async function checkProducerSignature(
  record: Record<string, unknown>,
  keys: NodeKeys
): Promise<SignatureOutcome> {
  try {
    return await gradeProducerSignature(record, keys)
  } catch {
    // A WebCrypto computation that failed is a check that could not run, never a
    // pass and never a failed signature, and never a rejection that takes the
    // caller's whole pane with it.
    return 'unchecked'
  }
}

async function gradeProducerSignature(record: Record<string, unknown>, keys: NodeKeys): Promise<SignatureOutcome> {
  const envelope = hexBytes(str(record.signature) ?? '')
  const keyId = hexBytes(str(record.key_id) ?? '')
  const capsuleId = str(record.capsule_id)?.toLowerCase()
  if (!envelope || !keyId || !capsuleId) return 'invalid'
  const announced = keys.ed25519 ? hexBytes(keys.ed25519) : null
  const ed25519 = announced && announced.length === 32 ? announced : null
  const mlDsa = mlDsaCoseKeys(keys.mlDsa)
  // Settles whether this browser has WebCrypto ML-DSA before the verifier reads it
  // (`mldsaAvailable` can say true until the first probe); a failed probe leaves
  // the verifier to report the same itself.
  await probeMlDsa().catch(() => false)
  const result = await verifyProducerEnvelope(capsuleId, envelope, mlDsa)
  if (result.signatureNotChecked !== undefined) {
    // Well formed, but this browser cannot check the signature itself. The key
    // the record names can still be told apart from the one that signed it:
    // resolve the held key by `kid`, then check `key_id` names that key.
    if (result.kid === undefined) return 'unchecked'
    const alg = protectedAlg(envelope)
    const signer = await heldKeyForKid(result.kid, mlDsa)
    if (signer === undefined) return keyIdCouldNameKid(keyId, result.kid, alg) ? 'unchecked' : 'invalid'
    if (signer) {
      const names = await keyIdNamesSigner(keyId, signer.alg, signer.pub)
      return names === false ? 'invalid' : 'unchecked'
    }
    return keyIdCouldNameKid(keyId, result.kid, alg) ? 'unchecked' : 'invalid'
  }
  if (!result.ok) {
    // No node key resolved the envelope's `kid`: a check that could not run when
    // `key_id` could name that key, and a record naming another key otherwise.
    const unresolved = result.findings.some((f) => f.code === 'envelope_key_unresolved')
    return unresolved && result.kid !== undefined && keyIdCouldNameKid(keyId, result.kid, protectedAlg(envelope))
      ? 'unchecked'
      : 'invalid'
  }
  const { alg, publicKey } = result
  if (alg === undefined || !publicKey) return 'invalid'
  if (alg === -8) {
    // The raw key is the `kid`; it must be the key this node was told, and the record must name it.
    return ed25519 && sameBytes(publicKey, ed25519) && sameBytes(keyId, ed25519) ? 'verified' : 'invalid'
  }
  const names = await keyIdNamesSigner(keyId, alg, publicKey)
  return names === undefined ? 'unchecked' : names ? 'verified' : 'invalid'
}

/** The held ML-DSA key whose RFC 9679 thumbprint is `kid` (SHA-256 for 32
 *  bytes, SHA-384 for 48): `null` when none, `undefined` when this runtime has
 *  no digest to tell. */
async function heldKeyForKid(kid: Uint8Array, held: readonly CoseKey[]): Promise<CoseKey | null | undefined> {
  const hash = kid.length === 32 ? 'SHA-256' : kid.length === 48 ? 'SHA-384' : null
  if (!hash) return null
  for (const key of held) {
    const print = await coseKeyThumbprint(key, hash)
    if (print === undefined) return undefined
    if (sameBytes(print, kid)) return key
  }
  return null
}

/** The COSE `alg` in a COSE_Sign1's protected header, or `undefined` when it
 *  cannot be read. Only used to grade a record no node key resolved: the
 *  library leaves `alg` unset on a failure, and SHA-384 key ids are -50 only. */
export function protectedAlg(envelope: Uint8Array): number | undefined {
  let at = 0
  const head = (): { major: number; value: number } | null => {
    const first = envelope[at++]
    if (first === undefined) return null
    const major = first >> 5
    const info = first & 31
    if (info < 24) return { major, value: info }
    if (info === 24 && at < envelope.length) return { major, value: envelope[at++] }
    if (info === 25 && at + 1 < envelope.length) {
      const value = (envelope[at] << 8) | envelope[at + 1]
      at += 2
      return { major, value }
    }
    return null
  }
  if (envelope[at++] !== 0xd2 || envelope[at++] !== 0x84) return undefined
  const protectedBytes = head()
  if (!protectedBytes || protectedBytes.major !== 2) return undefined
  const end = at + protectedBytes.value
  const map = head()
  if (!map || map.major !== 5) return undefined
  for (let i = 0; i < map.value; i++) {
    const label = head()
    const value = head()
    if (!label || !value || at > end) return undefined
    if (value.major === 2 || value.major === 3) at += value.value
    if (label.major === 0 && label.value === 1) return value.major === 1 ? -1 - value.value : value.value
  }
  return undefined
}

/** Whether `keyId` could name a key whose protected `kid` is `kid`, with no key
 *  to compute from: the same bytes; never another value of `kid`'s own length
 *  (two thumbprints of one key under one hash are equal); else a thumbprint
 *  length the algorithm allows (SHA-384 for -50 only). Used only when no node
 *  key resolved `kid`, to tell "could not check" from "names another key". */
function keyIdCouldNameKid(keyId: Uint8Array, kid: Uint8Array, alg: number | undefined): boolean {
  if (sameBytes(keyId, kid)) return true
  if (keyId.length === kid.length) return false
  return keyId.length === 32 || (keyId.length === 48 && alg === ALG_MLDSA87)
}

const ALGORITHM_LABEL: Record<number, string> = { [-8]: 'EdDSA / Ed25519', [ALG_MLDSA65]: 'ML-DSA-65', [ALG_MLDSA87]: 'ML-DSA-87' }

/** The signing algorithm a record's own envelope declares, by name; `null`
 *  when it carries no readable envelope or names an algorithm this page does
 *  not know. Read off the record, never assumed. */
export function recordAlgorithmLabel(record: Record<string, unknown> | null | undefined): string | null {
  const envelope = hexBytes(str(record?.signature) ?? '')
  const alg = envelope ? protectedAlg(envelope) : undefined
  return alg === undefined ? null : (ALGORITHM_LABEL[alg] ?? null)
}

/** One ML-DSA key this node holds, named the way a record names it: `key_ids`
 *  are the RFC 9679 thumbprints (hex) a record's `key_id` can carry for it,
 *  under SHA-256 and, for ML-DSA-87, SHA-384 too. Shown in "Your records" and
 *  written into the evidence file so an ML-DSA row there checks offline. */
export type RecordKey = { alg: 'ML-DSA-65' | 'ML-DSA-87'; public_key: string; key_ids: string[] }

const toHex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

/** The node's ML-DSA keys as `RecordKey`s, labelled by their real size (an
 *  entry that is not hex or not an ML-DSA key size is dropped, as the checks
 *  above do). `undefined` when this runtime has no digest to compute a
 *  thumbprint with: never a partial mapping. */
export async function describeRecordKeys(keys: readonly string[]): Promise<RecordKey[] | undefined> {
  const out: RecordKey[] = []
  for (const key of mlDsaCoseKeys(keys)) {
    const hashes: Array<'SHA-256' | 'SHA-384'> = key.alg === ALG_MLDSA87 ? ['SHA-256', 'SHA-384'] : ['SHA-256']
    const ids: string[] = []
    for (const hash of hashes) {
      const print = await coseKeyThumbprint(key, hash)
      if (print === undefined) return undefined
      ids.push(toHex(print))
    }
    out.push({ alg: key.alg === ALG_MLDSA87 ? 'ML-DSA-87' : 'ML-DSA-65', public_key: toHex(key.pub), key_ids: ids })
  }
  return out
}

/** How many of these records are ML-DSA signed and cannot be tied to one of
 *  `keys` by what they name: the key their envelope's protected `kid` points at
 *  must be held, and the record's `key_id` must be a thumbprint of that same
 *  key. Those cannot be checked from a file holding only `keys`. `undefined`
 *  when this runtime has no digest to tell. */
export async function mlDsaRowsWithoutKey(
  records: ReadonlyArray<Record<string, unknown>>,
  keys: readonly string[]
): Promise<number | undefined> {
  const held = mlDsaCoseKeys(keys)
  let missing = 0
  for (const record of records) {
    if (!recordAlgorithmLabel(record)?.startsWith('ML-DSA')) continue
    const envelope = hexBytes(str(record.signature) ?? '')
    const keyId = hexBytes(str(record.key_id) ?? '')
    const kid = envelope ? coseSign1KeyId(envelope) : undefined
    const alg = envelope ? protectedAlg(envelope) : undefined
    if (!kid || !keyId || alg === undefined) {
      missing += 1
      continue
    }
    const signer = await heldKeyForKid(kid, held)
    if (signer === undefined) return undefined
    // The held key must be of the algorithm the envelope declares, and `key_id` a thumbprint of it.
    if (!signer || signer.alg !== alg) {
      missing += 1
      continue
    }
    const names = await keyIdNamesSigner(keyId, alg, signer.pub)
    if (names === undefined) return undefined
    if (!names) missing += 1
  }
  return missing
}
