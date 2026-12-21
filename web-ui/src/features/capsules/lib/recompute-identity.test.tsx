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
import { usePeerLedgerRecompute } from '@/features/capsules/lib/recompute-identity'

vi.mock('@/features/capsules/api/evidenceRequestClient', () => ({ peerKeysFor: vi.fn() }))
vi.mock('@/plugin-host/host', () => ({ pluginHost: vi.fn() }))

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
