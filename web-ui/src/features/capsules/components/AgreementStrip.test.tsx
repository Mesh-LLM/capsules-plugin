// Facts the pane shows, pinned as drawn markup before it moves to a viewer module
// (#733): the module must reproduce it unchanged.
import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { AgreementStrip } from '@/features/capsules/components/AgreementStrip'
import type { AgreementCoverage } from '@/features/capsules/api/sidecarTypes'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

const spend = (observed_msat: number, lower_bound = false) => ({
  observed_msat,
  lower_bound,
  spend_cap_msat: 3000,
  basis: 'agent_origin_assertion',
  observed_by: 'x'
})

const cases: [string, AgreementCoverage | undefined, boolean, boolean][] = [
  ['nothing on an unpaid row', undefined, false, false],
  ['no agreement on a paid row', undefined, true, false],
  ['covered, with count and spend', { side: 'requester', coverage: 'covered', finding: 'accepted_before_action', count: { position: 2, max_exchanges: 5 }, spend: spend(1000) }, true, false],
  ['covered but not accepted first', { side: 'requester', coverage: 'covered', finding: 'accepted_after_action' }, true, false],
  ['over cap, lower bound, as requester', { side: 'requester', coverage: 'over_cap', acceptance_digest: 'ab'.repeat(32), spend: spend(26100, true), finding: null, finding_not_evaluated: 'evaluation_failed' }, true, false],
  ['cap result hidden when served for pay', { side: 'provider', coverage: 'over_cap', finding: 'accepted_not_cited', spend: spend(26100) }, true, true],
  ['unrecognised coverage and finding', { side: 'provider', coverage: 'later_kind', finding: 'later_finding' }, true, false]
]

describe('AgreementStrip draws', () => {
  it.each(cases)('%s', (_, agreement, paid, servedForPay) => {
    const { container } = render(<AgreementStrip agreement={agreement} paid={paid} servedForPay={servedForPay} />)
    expect(paneSnapshot(container)).toMatchSnapshot()
  })
})
