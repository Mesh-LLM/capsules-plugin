import { describe, expect, it } from 'vitest'
import type { CapsuleRecord } from '@/features/capsules/api/types'
import {
  billedTokenText,
  formatModelIdentity,
  friendlyModelName,
  rowModel,
  servingProvenance
} from '@/features/capsules/lib/serving-provenance'

describe('formatModelIdentity', () => {
  it('shortens the digest half of a family/digest ref, design §3A verbatim example', () => {
    expect(formatModelIdentity('local-gguf/7089c7abcdef0123456789')).toBe('local-gguf/7089c7…')
  })

  it('leaves a digest of 8 chars or fewer unshortened', () => {
    expect(formatModelIdentity('local-gguf/abcd1234')).toBe('local-gguf/abcd1234')
  })

  it('a ref with no "/" renders as-is -- nothing to split into family/digest', () => {
    expect(formatModelIdentity('qwen2.5-7b')).toBe('qwen2.5-7b')
  })

  it('null (no model ref on the record) -> null, never a placeholder', () => {
    expect(formatModelIdentity(null)).toBeNull()
  })
})

describe('friendlyModelName', () => {
  const named = (modelId: string) =>
    friendlyModelName(
      servingProvenance({
        model_attestation: { model_id: modelId, compute_attestation: { 'x-mesh-poc-v1': { serving_provenance: {} } } }
      } as unknown as CapsuleRecord)
    )

  it('names a local GGUF served by a name (#560)', () => {
    expect(named('e2e-model')).toBe('e2e-model')
  })

  it('takes the name, hover ref and source from one side', () => {
    const side = (modelId: string) =>
      servingProvenance({
        model_attestation: { model_id: modelId, compute_attestation: { 'x-mesh-poc-v1': { serving_provenance: {} } } }
      } as unknown as CapsuleRecord)
    expect(rowModel(side('e2e-model'), side('other'))).toEqual({ name: 'e2e-model', ref: 'e2e-model', theirs: false })
    expect(rowModel(side('auto'), side('e2e-model'))).toEqual({ name: 'e2e-model', ref: 'e2e-model', theirs: true })
    expect(rowModel(side('auto'), side('unknown'))).toEqual({ name: 'unnamed model', ref: 'auto', theirs: false })
    // A model whose own name reads like the placeholder is still our name.
    expect(rowModel(side('unnamed model experimental'), side('other'))?.theirs).toBe(false)
    const unnamed = servingProvenance({
      model_attestation: {
        compute_attestation: {
          'x-mesh-poc-v1': { serving_provenance: { architecture: 'llama', parameter_size: '3B' } }
        }
      }
    } as unknown as CapsuleRecord)
    expect(rowModel(side('auto'), unnamed)).toEqual({ name: 'Llama-3B', ref: null, theirs: true })
  })

  it('reads a hash id or a routing word as no name', () => {
    expect(named('local-gguf/sha256-abc')).toBe('unnamed model')
    expect(named('auto')).toBe('unnamed model')
  })
})

describe('an architecture is looked up by its own key only (#564)', () => {
  const arch = (architecture: string) =>
    servingProvenance({
      model_attestation: {
        model_id: 'local-gguf/abc',
        compute_attestation: { 'x-mesh-poc-v1': { serving_provenance: { architecture, parameter_size: '3B' } } }
      }
    } as unknown as CapsuleRecord)

  it.each(['constructor', '__proto__', 'toString', 'hasOwnProperty'])('%s names no family', (inherited) => {
    const sp = arch(inherited)
    expect(friendlyModelName(sp)).toBe('unnamed model')
    // an inherited key must not make the row prefer this side as "named"
    const named = servingProvenance({
      model_attestation: { model_id: 'real-name', compute_attestation: { 'x-mesh-poc-v1': { serving_provenance: {} } } }
    } as unknown as CapsuleRecord)
    expect(rowModel(sp, named)?.name).toBe('real-name')
  })

  it('still names a known family', () => {
    expect(friendlyModelName(arch('llama'))).toBe('Llama-3B')
  })
})

describe('billedTokenText (#569)', () => {
  const billed = { prompt_tokens: 38, completion_tokens: 1, usage_source: 'provider_billed' }

  it('shows the seller\'s billed counts with their source', () => {
    expect(billedTokenText(billed)).toBe("38 → 1 token (provider's statement of what it billed)")
  })

  it('shows a stated zero as 0, never as nothing', () => {
    expect(billedTokenText({ ...billed, prompt_tokens: 12, completion_tokens: 0 })).toBe(
      "12 → 0 tokens (provider's statement of what it billed)"
    )
  })

  it('shows nothing when the book holds none, a count is missing, or the label is not the provider\'s billing', () => {
    expect(billedTokenText(null)).toBeNull()
    expect(billedTokenText(undefined)).toBeNull()
    expect(billedTokenText({ ...billed, completion_tokens: undefined })).toBeNull()
    expect(billedTokenText({ ...billed, usage_source: 'payer_counted' })).toBeNull()
  })
})
