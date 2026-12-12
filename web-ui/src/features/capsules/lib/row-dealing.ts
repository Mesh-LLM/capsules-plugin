// An Evidence row in the layer order every surface showing a deal keeps
// (capsule-viewer `dealing` pack, #423): verdict with the amount, facts, one
// trust line, then "Technical details". The words are the pack's; this file
// only picks which answer the row's own evidence supports.
import { dealingSay, DEALING_WORDING, type TrustQuestion } from '@action-state-group/capsule-viewer/dealing-wording'
import type { PayerBook } from '@/features/capsules/api/sidecarTypes'
import type { CapsuleRecord, JsonRecord } from '@/features/capsules/api/types'
import { reconcileAdvertisedVsServed } from '@/features/capsules/lib/advertisement'
import { markOfCell } from '@/features/capsules/lib/check-groups'
import type { RightCellState } from '@/features/capsules/lib/exchange-row-state'
import type { ChecksRow } from '@/features/capsules/lib/security-checks-view'
import { providerSettlementView, settlementRowView, walletReceivedText } from '@/features/capsules/lib/settlement-view'
import { pocBlock } from '@/features/capsules/lib/serving-provenance'

/** The row's own words beside the pack's (no pack word is repeated here). */
export const ROW_DOES_NOT_SHOW =
  'Whether the answer was right, or whether anything was left out of these records.'

export interface RowTrustInput {
  checks: readonly ChecksRow[]
  checkpointCovered: boolean | null
  state: RightCellState
  ownRecord: CapsuleRecord | null
  theirRecord: CapsuleRecord | null
}

const LOG_PROPERTIES = [
  'content_binding',
  'producer_signature',
  'local_inclusion',
  'checkpoint_signature',
  'continuity'
]

/** "Unchanged" only when this browser itself checked the record's place in the
 *  log; the node's own say-so is "not checked here". */
function rewritten({ checks, checkpointCovered }: RowTrustInput): string {
  const mine = (key: string) => markOfCell(checks.find((row) => row.key === key)?.yours ?? null)
  if (LOG_PROPERTIES.some((key) => mine(key) === 'failed')) return 'trust.rewritten.not_met'
  if (mine('local_inclusion') === 'here') return 'trust.rewritten.met'
  return checkpointCovered === false ? 'trust.rewritten.not_checkpointed' : 'trust.rewritten.not_checked'
}

/** "They recorded something different" only for their valid record that
 *  differs; a record that doesn't match its id is a failed one. */
function sameStory({ state }: RowTrustInput): string {
  if (state.kind === 'closed') return 'trust.same_story.met'
  if (state.kind !== 'contradicted') return 'trust.same_story.not_checked'
  return state.altered ? 'trust.same_story.failed' : 'trust.same_story.not_met'
}

function offerResult(record: CapsuleRecord): 'match' | 'mismatch' | null {
  const poc = pocBlock(record)
  const { overall } = reconcileAdvertisedVsServed(
    poc.advertisement as JsonRecord | undefined,
    poc.serving_provenance as JsonRecord | undefined
  )
  return overall === 'match' || overall === 'mismatch' ? overall : null
}

/** The offer on Mesh is the node's advertisement, held against what its record
 *  says served. The row may be free, so it takes the pack's words that name no
 *  deal. Their record counts only once the row is confirmed. */
function asOffered({ ownRecord, theirRecord, state }: RowTrustInput): string {
  const result =
    (ownRecord ? offerResult(ownRecord) : null) ??
    (theirRecord && state.kind === 'closed' ? offerResult(theirRecord) : null)
  if (result === 'match') return 'trust.as_offered.advertised.met.one'
  return result === 'mismatch' ? 'trust.as_offered.advertised.not_met.one' : 'trust.as_offered.advertised.absent'
}

// A row holds no countersignature evidence, so none is ever claimed.
const standsBehind = () => 'trust.stands_behind.not_checked'

const ANSWERS: Record<TrustQuestion, (input: RowTrustInput) => string> = {
  rewritten,
  same_story: sameStory,
  as_offered: asOffered,
  stands_behind: standsBehind
}

export type TrustAnswer = { question: TrustQuestion; key: string; text: string }

/** The trust line's answers, in the pack's order. */
export function rowTrust(input: RowTrustInput): TrustAnswer[] {
  return DEALING_WORDING.trust.map((question) => {
    const key = ANSWERS[question](input)
    const values = key.startsWith('trust.as_offered.advertised.not_met') ? { k: '1' } : undefined
    return { question, key, text: dealingSay(key, values) }
  })
}

/** The amount the verdict sentence carries: the payment's state, then the
 *  wallet's payment, the metered bill and a provider's receipt, each said as
 *  itself and never summed. `null` for a row with no payment records. */
export function rowAmountText(input: {
  settlement: PayerBook | null | undefined
  providerSettlement: PayerBook | null | undefined
  counterparty: string | null | undefined
}): string | null {
  const parts: (string | null)[] = []
  const paid = settlementRowView(input.settlement)
  // A settled payment's amounts already say whose wallet; every other state is said.
  if (paid) parts.push(paid.stateKey === 'settled' && paid.walletPaid ? null : paid.label, paid.walletPaid, paid.finalAmount, paid.termsNote)
  const served = providerSettlementView(input.providerSettlement, input.counterparty)
  if (served) {
    const received = walletReceivedText(input.providerSettlement as PayerBook)
    parts.push(
      served.stateKey === 'settled' && received ? null : served.label,
      received ? `Received by your wallet: ${received}` : null,
      served.termsNote
    )
  }
  const said = parts.filter((part): part is string => Boolean(part))
  return said.length > 0 ? said.join(' · ') : null
}
