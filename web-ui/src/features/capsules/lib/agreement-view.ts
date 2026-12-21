// The service evidence agreement strip on an exchange row: the coverage label
// this node worked out for its own side, the profile's ordering finding, and
// the count and spend against the agreement's terms.
import type { AgreementCoverage } from '@/features/capsules/api/sidecarTypes'
import { shortId } from '@/features/capsules/lib/short-id'
import { AGREEMENT_COVERAGE_TOOLTIPS, AGREEMENT_FINDING_TOOLTIPS } from '@/features/capsules/lib/tooltip-copy'

type CoverageKey = keyof typeof AGREEMENT_COVERAGE_TOOLTIPS
type FindingKey = keyof typeof AGREEMENT_FINDING_TOOLTIPS
type Tone = 'good' | 'warn' | 'muted'

const COVERAGE_LABEL: Record<CoverageKey, string> = {
  covered: 'covered by the agreement',
  outside_window: 'not covered: outside window',
  over_count: 'not covered: over count',
  over_cap: 'not covered: over cap',
  cap_not_evaluable: 'cap not evaluable',
  set_up_after: 'not covered: agreement set up after this request',
  not_cited: 'agreement present; request does not cite it',
  no_agreement: 'no agreement',
  not_evaluated: 'agreement cited; not evaluated on this node'
}

const COVERAGE_TONE: Record<CoverageKey, Tone> = {
  covered: 'good',
  outside_window: 'warn',
  over_count: 'warn',
  over_cap: 'warn',
  cap_not_evaluable: 'muted',
  set_up_after: 'muted',
  not_cited: 'warn',
  no_agreement: 'muted',
  not_evaluated: 'muted'
}

const FINDING_LABEL: Record<FindingKey, string> = {
  accepted_before_action: 'accepted before the request',
  accepted_execution_cites: 'agreement present; ordering not established',
  accepted_not_cited: 'accepted; not cited by the provider',
  not_accepted: 'not accepted',
  accepted_after_action: 'accepted after the request',
  not_evaluated: 'ordering not checked',
  evaluation_failed: 'ordering not checked'
}

export type AgreementView = {
  coverageKey: CoverageKey | 'unrecognised'
  /** `null` when the coverage pill is not drawn: a cap result on a row
   *  served for pay (#388), where the cap is the payer's. */
  label: string | null
  tooltip: string
  tone: Tone
  side: string
  finding: { key: FindingKey | 'unrecognised'; label: string; tooltip: string } | null
  count: string | null
  spend: string | null
  /** Said when this agreement's own cumulative spend is over its cap (#389):
   *  the figures, and that this plugin does not enforce the cap. */
  overCap: string | null
}

function msat(n: number): string {
  return `${n.toLocaleString('en-US')} msat`
}

/** The warning for an agreement whose cumulative spend passed its cap: both
 *  numbers, and that the cap is the agent's own statement, not enforced here. */
export function overCapText(
  spend: { observed_msat: number; lower_bound: boolean; spend_cap_msat: number },
  acceptanceDigest?: string
): string {
  // Name whose cap it is (#679): the agreement's own, not the node's overall spending limit.
  const whose = acceptanceDigest
    ? `the cap of agreement ${shortId(acceptanceDigest)}, not this node's overall spending limit`
    : "the agreement's own cap, not this node's overall spending limit"
  return `${spend.lower_bound ? 'Spent at least' : 'Spent'} ${msat(spend.observed_msat)} against a ${msat(spend.spend_cap_msat)} cap (${whose}). This plugin does not stop spending at the cap.`
}

/** Whether the requester's own spend passed its cap, judged from the figures:
 *  a request-count limit reached first (`over_count`) does not hide it. A
 *  provider's row is not a spend. */
export function spendPassedCap(agreement: {
  side?: string
  spend?: { observed_msat: number; spend_cap_msat: number } | null
}): boolean {
  return !!agreement.spend && agreement.side !== 'provider' && agreement.spend.observed_msat > agreement.spend.spend_cap_msat
}

/** The coverage results that are about the spend cap. */
const CAP_COVERAGE: ReadonlySet<string> = new Set(['over_cap', 'cap_not_evaluable'])

/** The strip for a row's `agreement`, or `null` when there is nothing to
 *  say. A paid exchange with no `agreement` says "no agreement", so nothing
 *  on a paid row reads as covered by default. On a row this node served for
 *  pay (`servedForPay`), the spend cap is the payer's and means nothing to
 *  the seller, so no cap pill is drawn: neither a cap result nor the spend
 *  against the cap (#388). */
export function agreementView(
  agreement: AgreementCoverage | undefined,
  paid: boolean,
  servedForPay = false
): AgreementView | null {
  if (!agreement) {
    if (!paid) return null
    return {
      coverageKey: 'no_agreement',
      label: COVERAGE_LABEL.no_agreement,
      tooltip: AGREEMENT_COVERAGE_TOOLTIPS.no_agreement,
      tone: 'muted',
      side: '',
      finding: null,
      count: null,
      spend: null,
      overCap: null
    }
  }
  const known = Object.hasOwn(COVERAGE_LABEL, agreement.coverage)
  const coverageKey = known ? (agreement.coverage as CoverageKey) : 'unrecognised'
  const side = agreement.side === 'provider' ? 'as the provider' : 'as the requester'
  const cited = !['set_up_after', 'no_agreement', 'not_evaluated'].includes(agreement.coverage)
  let finding: AgreementView['finding'] = null
  if (cited) {
    // A null finding says why: the provider's record is not held yet, or the
    // check itself failed.
    const key =
      agreement.finding ?? (agreement.finding_not_evaluated === 'evaluation_failed' ? 'evaluation_failed' : 'not_evaluated')
    // On the provider's own row "not cited by the provider" would address the
    // provider itself (#679): say it is this node's record that does not cite it.
    const own = agreement.side === 'provider' && key === 'accepted_not_cited'
    finding = Object.hasOwn(FINDING_LABEL, key)
      ? {
          key: key as FindingKey,
          label: own ? 'accepted; not cited in your record of this request' : FINDING_LABEL[key as FindingKey],
          tooltip: own
            ? 'The agreement was accepted, but your own record of this request does not cite it.'
            : AGREEMENT_FINDING_TOOLTIPS[key as FindingKey]
        }
      : { key: 'unrecognised', label: key, tooltip: 'A finding this page does not recognise, shown as recorded.' }
  }
  const count =
    agreement.count && agreement.count.max_exchanges !== null
      ? `request ${agreement.count.position} of ${agreement.count.max_exchanges}`
      : null
  const spend =
    agreement.spend && !servedForPay
      ? `${agreement.spend.lower_bound ? 'at least ' : ''}${msat(agreement.spend.observed_msat)} of a ${msat(agreement.spend.spend_cap_msat)} cap`
      : null
  const capHidden = servedForPay && CAP_COVERAGE.has(agreement.coverage)
  const overCap = agreement.spend && !servedForPay && spendPassedCap(agreement) ? overCapText(agreement.spend, agreement.acceptance_digest) : null
  return {
    coverageKey,
    label: capHidden ? null : known ? COVERAGE_LABEL[coverageKey as CoverageKey] : agreement.coverage,
    tooltip: known
      ? AGREEMENT_COVERAGE_TOOLTIPS[coverageKey as CoverageKey]
      : 'An agreement coverage this page does not recognise, shown as recorded.',
    // Covered reads as good only when the agreement is shown to come first.
    tone: !known
      ? 'muted'
      : coverageKey === 'covered' && agreement.finding !== 'accepted_before_action'
        ? 'muted'
        : COVERAGE_TONE[coverageKey as CoverageKey],
    side,
    finding,
    count,
    spend,
    overCap
  }
}
