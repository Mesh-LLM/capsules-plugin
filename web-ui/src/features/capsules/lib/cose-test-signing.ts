// Test-only signing for records: a producer's COSE_Sign1 over a record's
// `capsule_id`, as `producer-signature.ts` checks it. Imported by tests only.
import { ed25519 } from '@noble/curves/ed25519'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { servedBinding, servedNodeKeys } from '@/features/capsules/lib/exchange-row-state'
import { checkProducerSignature } from '@/features/capsules/lib/producer-signature'

export const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

const CAPSULE_ID_MEDIA_TYPE = 'application/agent-action-capsule-id'

function cborHead(major: number, length: number): number[] {
  if (length < 24) return [(major << 5) | length]
  if (length < 256) return [(major << 5) | 24, length]
  return [(major << 5) | 25, length >> 8, length & 255]
}

const bstr = (bytes: Uint8Array): number[] => [...cborHead(2, bytes.length), ...bytes]
const tstr = (text: string): number[] => {
  const bytes = new TextEncoder().encode(text)
  return [...cborHead(3, bytes.length), ...bytes]
}

/** A COSE_Sign1 (EdDSA, attached payload) over `payload`, as the producer
 *  signs a record's `capsule_id`: protected header `{alg: -8, content type:
 *  the capsule-id media type, kid: the raw public key}`, the AAC Producer
 *  Envelope. `omit` leaves a protected-header field out, for a rejection test. */
export function coseSign1(payload: Uint8Array, secret: Uint8Array, omit?: 'content_type' | 'kid'): string {
  const publicKey = ed25519.getPublicKey(secret)
  const fields: number[][] = []
  if (omit !== 'content_type') fields.push([0x03, ...tstr(CAPSULE_ID_MEDIA_TYPE)])
  if (omit !== 'kid') fields.push([0x04, ...bstr(publicKey)])
  fields.push([0x01, 0x27])
  const protectedHeader = Uint8Array.of(...cborHead(5, fields.length), ...fields.flat())
  const sigStructure = Uint8Array.of(
    0x84,
    ...tstr('Signature1'),
    ...bstr(protectedHeader),
    0x40,
    ...bstr(payload)
  )
  const sig = ed25519.sign(sigStructure, secret)
  return hex(
    Uint8Array.of(0xd2, 0x84, ...bstr(protectedHeader), 0xa0, ...bstr(payload), ...bstr(sig))
  )
}

/** `body` signed by `secret`: its `key_id` names that key and `signature`
 *  covers its 64-hex `capsule_id`. */
export function signedBy(body: Record<string, unknown>, secret: Uint8Array): Record<string, unknown> {
  const id = String(body.capsule_id)
  const bytes = Uint8Array.from(id.match(/../g) ?? [], (b) => Number.parseInt(b, 16))
  return { ...body, key_id: hex(ed25519.getPublicKey(secret)), signature: coseSign1(bytes, secret) }
}

/** What `attachPushedHalfRecompute` does to a served row before the pane query
 *  resolves: settle the requester-key check of the held record into
 *  `theirs.requester_signature`, so a test can read the gate synchronously. */
export async function withRequesterSignature<
  T extends { mine?: PaneCRow['mine']; theirs: PaneCRow['theirs'] }
>(row: T): Promise<T> {
  const served = servedBinding(row.mine)
  if (!served || !row.theirs.record) return row
  const requester_signature = await checkProducerSignature(row.theirs.record, servedNodeKeys(served))
  return { ...row, theirs: { ...row.theirs, requester_signature } }
}
