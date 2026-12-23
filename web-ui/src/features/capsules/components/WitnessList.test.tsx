// Facts the pane shows, pinned as drawn markup before it moves to a viewer module
// (#733): the module must reproduce it unchanged.
import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { WitnessList } from '@/features/capsules/components/WitnessList'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

const row = (tone: 'good' | 'pending' | 'bad' | 'muted', extra: Record<string, unknown> = {}) => ({
  name: `witness ${tone}`,
  url: `https://${tone}.example`,
  status: `status ${tone}`,
  detail: null,
  key: null,
  tone,
  ...extra
})

describe('WitnessList draws', () => {
  it('nothing with nothing to say', () => {
    expect(paneSnapshot(render(<WitnessList rows={[]} />).container)).toMatchSnapshot()
  })

  it('a note or a problem with no witness', () => {
    expect(paneSnapshot(render(<WitnessList note="a restart note" problems={['a key problem']} rows={[]} />).container)).toMatchSnapshot()
  })

  it('each tone, detail, key, note and problem', () => {
    const { container } = render(
      <WitnessList
        note="a restart note"
        problems={['a key problem']}
        rows={[row('good', { detail: 'why', key: 'a key' }), row('pending'), row('bad'), row('muted')]}
      />
    )
    expect(paneSnapshot(container)).toMatchSnapshot()
  })
})
