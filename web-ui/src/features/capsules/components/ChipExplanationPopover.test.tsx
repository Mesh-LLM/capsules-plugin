// Facts the pane shows, pinned as drawn markup before it moves to a viewer module
// (#733): the module must reproduce it unchanged.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { ChipExplanationPopover } from '@/features/capsules/components/ChipExplanationPopover'
import type { ChecksSideCell } from '@/features/capsules/lib/security-checks-view'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

const cell = { state: 'PASS', label: 'established', detail: 'what was found' } as ChecksSideCell

describe('ChipExplanationPopover draws', () => {
  it('the chip, its hover line, and the four-part explanation on click and keyboard', async () => {
    const user = userEvent.setup()
    render(
      <ChipExplanationPopover cell={cell} detail="a second line" factKey="binding" propertyKey="identity_authority">
        <span>established</span>
      </ChipExplanationPopover>
    )
    const button = screen.getByRole('button')
    expect(document.body).toMatchSnapshot('closed')
    await user.tab()
    expect(button).toHaveFocus()
    expect(paneSnapshot(await screen.findByRole('tooltip'))).toMatchSnapshot('focus')
    await user.keyboard('{Enter}')
    expect(paneSnapshot(document.querySelector('[data-chip-explanation]')!)).toMatchSnapshot('open')
  })

  it('says how to change a result that did not pass', async () => {
    const user = userEvent.setup()
    render(
      <ChipExplanationPopover cell={{ ...cell, state: 'FAIL' }} factKey="binding" propertyKey="identity_authority">
        <span>failed</span>
      </ChipExplanationPopover>
    )
    await user.click(screen.getByRole('button'))
    expect(paneSnapshot(document.querySelector('[data-chip-explanation]')!)).toMatchSnapshot()
  })

  it('opens on a mouse click too', async () => {
    const user = userEvent.setup()
    render(
      <ChipExplanationPopover cell={cell} factKey="authority" propertyKey="identity_authority">
        <span>established</span>
      </ChipExplanationPopover>
    )
    await user.hover(screen.getByRole('button'))
    expect(paneSnapshot(await screen.findByRole('tooltip'))).toMatchSnapshot()
    await user.click(screen.getByRole('button'))
    expect(paneSnapshot(document.querySelector('[data-chip-explanation]')!)).toMatchSnapshot()
  })
})
