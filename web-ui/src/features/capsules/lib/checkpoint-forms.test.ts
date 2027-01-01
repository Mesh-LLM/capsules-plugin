// Step 1 of capsules-plugin#771: the verifier the page moves to next (cll
// 0.18.0, agent-action-capsule 0.29.0, as capsule-viewer 0.54.0 pins them) on
// one `cll-02` log signed in both checkpoint forms. The fixture is written by
// crates/evidence-plugin/src/checkpoint_forms_proof.rs.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { verifyScrapiReceipt } from 'aac-next/witness'
import {
  checkpointMetadata,
  checkpointOutcome,
  earlierFormCheckpointMetadata,
  verifyCheckpoint,
  verifyEarlierFormCheckpoint
} from '../../../../node_modules/cll-next/dist/browser.js'

interface Signed {
  statement: string
  receipt_b64: string
}
const fixture = JSON.parse(
  readFileSync(path.resolve(process.cwd(), '../crates/evidence-plugin/tests/fixtures/checkpoint-forms.json'), 'utf8')
) as {
  node_key: string
  witness_key: string
  before_upgrade: { size: number; statement: string }
  checkpoints: { size: number; older: Signed; current: Signed }[]
}

const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'))
const service = bytes(`302a300506032b6570032100${fixture.witness_key}`)
const older = [fixture.before_upgrade.statement, ...fixture.checkpoints.map((c) => c.older.statement)]

describe('one cll-02 log in both checkpoint forms, read by cll 0.18.0', () => {
  it('names the older form, by its own read only', async () => {
    expect(older).toHaveLength(3)
    for (const statement of older) {
      expect(await checkpointOutcome(bytes(statement))).toBe('earlier-form')
      expect(await verifyCheckpoint(bytes(statement))).toBe(false)
      expect(await verifyEarlierFormCheckpoint(bytes(statement))).toBe(true)
    }
  })

  it('verifies the current form', async () => {
    for (const { current } of fixture.checkpoints) {
      expect(await checkpointOutcome(bytes(current.statement))).toBe('verified')
      expect(await verifyCheckpoint(bytes(current.statement))).toBe(true)
    }
  })

  it("is signed by this node's key, in both forms", async () => {
    for (const statement of older) {
      expect((await earlierFormCheckpointMetadata(bytes(statement)))?.keyId).toBe(fixture.node_key)
    }
    for (const { current } of fixture.checkpoints) {
      expect((await checkpointMetadata(bytes(current.statement)))?.keyId).toBe(fixture.node_key)
    }
  })

  it('stays consistent across the change of form', async () => {
    let previous = await earlierFormCheckpointMetadata(bytes(fixture.before_upgrade.statement))
    for (const { size, older: old, current } of fixture.checkpoints) {
      const meta = await checkpointMetadata(bytes(current.statement))
      const twin = await earlierFormCheckpointMetadata(bytes(old.statement))
      expect([meta?.size, meta?.root]).toEqual([BigInt(size), twin?.root])
      expect([meta?.previousSize, meta?.previousRoot]).toEqual([previous?.size, previous?.root])
      previous = meta
    }
  })

  it('checks each SCRAPI receipt against its own statement only', async () => {
    expect(fixture.checkpoints).toHaveLength(2)
    for (const { older: old, current } of fixture.checkpoints) {
      for (const [statement, receipt, own] of [
        [old, old, true],
        [current, current, true],
        [current, old, false],
        [old, current, false]
      ] as const) {
        const outcome = await verifyScrapiReceipt(new Uint8Array(Buffer.from(receipt.receipt_b64, 'base64')), {
          checkpointCose: bytes(statement.statement),
          servicePublicKeySpki: service
        })
        expect(outcome.ok).toBe(own)
      }
    }
  })
})
