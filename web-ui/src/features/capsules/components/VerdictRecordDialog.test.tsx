// Facts the pane shows, pinned as drawn markup before it moves to a viewer module
// (#733): the module must reproduce it unchanged.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { VerdictRecordDialog } from '@/features/capsules/components/VerdictRecordDialog'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

const fetchVerdictRecord = vi.hoisted(() => vi.fn())
vi.mock('@/features/capsules/api/verdictClient', () => ({ fetchVerdictRecord }))

const capsule = {
  model_attestation: {
    compute_attestation: {
      adjudication: {
        verdict: `contradicted:${'e'.repeat(64)}`,
        half_a_capsule_id: 'a'.repeat(64),
        half_b_capsule_id: 'b'.repeat(64),
        referee_capsule_id: 'r'.repeat(64),
        split_margin: { threshold: '1.5' }
      }
    }
  }
}

function open(onOpenChange = vi.fn()) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <VerdictRecordDialog capsuleId={'c'.repeat(64)} onOpenChange={onOpenChange} open />
    </QueryClientProvider>
  )
  return onOpenChange
}

describe('VerdictRecordDialog draws', () => {
  it.each([
    ['a checked record', { capsule, signed_by_key_id: 'k'.repeat(64), verify_ok: true, recorded_as: 'issued' }],
    ['a bad signature', { capsule, verify_ok: false, signature_error: 'bad bytes' }],
    ['a legacy record', { capsule: {}, legacy: true, verify_ok: false }]
  ])('%s, and closes', async (_, record) => {
    fetchVerdictRecord.mockResolvedValue(record)
    const onOpenChange = open()
    await screen.findByTestId('verdict-record-signature')
    expect(paneSnapshot(screen.getByRole('dialog'))).toMatchSnapshot()
    await userEvent.click(screen.getByRole('button', { name: 'Close' }))
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('the default margin', async () => {
    const block = capsule.model_attestation.compute_attestation.adjudication
    fetchVerdictRecord.mockResolvedValue({
      capsule: { model_attestation: { compute_attestation: { adjudication: { ...block, split_margin: { threshold: '4.41' } } } } },
      verify_ok: true
    })
    open()
    expect(await screen.findByTestId('verdict-record-margin')).toBeInTheDocument()
    expect(paneSnapshot(screen.getByRole('dialog'))).toMatchSnapshot()
  })

  it('the record still loading', () => {
    fetchVerdictRecord.mockReturnValue(new Promise(() => {}))
    open()
    expect(paneSnapshot(screen.getByRole('dialog'))).toMatchSnapshot()
  })

  it('a load failure', async () => {
    fetchVerdictRecord.mockRejectedValue(new Error('no'))
    open()
    await screen.findByRole('status')
    expect(paneSnapshot(screen.getByRole('dialog'))).toMatchSnapshot()
  })
})
