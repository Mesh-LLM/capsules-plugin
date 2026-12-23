import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AttackCards } from '@/features/capsules/components/AttackCards'
import { buildAttackCards } from '@/features/capsules/lib/attack-cards'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

describe('AttackCards', () => {
  it('shows the three attacks with their badge and rows, and routes a card action', async () => {
    const onAction = vi.fn()
    render(
      <AttackCards cards={buildAttackCards({ records: 13, covered: 13, witness: 'off', rows: [] })} onAction={onAction} />
    )
    const region = screen.getByRole('region', { name: 'Three ways a stranger could cheat you' })
    for (const title of ['Rewrote the record', 'Left something out', 'Swapped the model']) {
      expect(within(region).getByRole('heading', { name: title })).toBeInTheDocument()
    }
    expect(within(region).getByText('13/13 unchanged')).toBeInTheDocument()
    expect(within(region).getByText('13/13')).toBeInTheDocument()
    await userEvent.click(within(region).getByRole('button', { name: 'Turn on a witness' }))
    expect(onAction).toHaveBeenCalledWith('integrity')
    await userEvent.click(within(region).getByRole('button', { name: 'Ask a peer for their history' }))
    expect(onAction).toHaveBeenCalledWith('peers')
  })
})

describe('AttackCards with verdicts', () => {
  const bucket = (ids: string[]) => ({ count: ids.length, verdict_capsule_ids: ids })
  const none = bucket([])

  it.each([
    ['one verdict', { contradicted: bucket(['a'.repeat(64)]), corroborated: none, inconclusive: none, not_comparable: none }],
    ['more than the link cap', { contradicted: bucket(['a'.repeat(64)]), corroborated: bucket(['b'.repeat(64), 'c'.repeat(64)]), inconclusive: bucket(['d'.repeat(64)]), not_comparable: none }],
    ['none received', { contradicted: none, corroborated: none, inconclusive: none, not_comparable: none }]
  ])('partly covered, %s', (_, aboutThisNode) => {
    render(<AttackCards cards={buildAttackCards({ records: 13, covered: 4, witness: 'earlier', rows: [], aboutThisNode })} onAction={() => {}} />)
    expect(screen.getByText('4 of 13 covered by a checkpoint so far')).toBeInTheDocument()
  })
})

// The facts each case above drew, pinned as markup before the pane moves to a
// viewer module (#733): the module must reproduce it unchanged.
afterEach(() => expect(paneSnapshot(document.body)).toMatchSnapshot())
