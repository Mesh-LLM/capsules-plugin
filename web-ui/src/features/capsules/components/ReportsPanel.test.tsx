// Facts the pane shows, pinned as drawn markup before it moves to a viewer module
// (#733): the module must reproduce it unchanged.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { ReportsPanel } from '@/features/capsules/components/ReportsPanel'

const api = vi.hoisted(() => ({
  fetchSettlementReportStatus: vi.fn(),
  fetchSettlementReport: vi.fn(),
  fetchServedHistory: vi.fn()
}))
vi.mock('@/features/capsules/api/client', () => api)

const draw = () =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ReportsPanel />
    </QueryClientProvider>
  )

describe('ReportsPanel draws', () => {
  it.each([
    ['no status', { kind: 'unknown' }],
    ['not ready', { kind: 'not_ready', why: 'no report yet' }],
    ['ready without a seal time', { kind: 'ready', sealedAt: null, date: null }]
  ])('%s', async (_, status) => {
    api.fetchSettlementReportStatus.mockResolvedValue(status)
    const { container } = draw()
    await vi.waitFor(() => expect(api.fetchSettlementReportStatus).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(container).toMatchSnapshot()
  })

  it('the reason when a press is refused', async () => {
    api.fetchSettlementReportStatus.mockResolvedValue({ kind: 'unknown' })
    api.fetchSettlementReport.mockResolvedValue({ kind: 'refused', why: 'the seal does not match' })
    const { container } = draw()
    await userEvent.click(screen.getAllByRole('button')[0])
    await screen.findByRole('status')
    expect(container).toMatchSnapshot()
  })

  it('a failed save', async () => {
    api.fetchSettlementReportStatus.mockResolvedValue({ kind: 'unknown' })
    api.fetchServedHistory.mockRejectedValue(new Error('nobody answered'))
    const { container } = draw()
    await userEvent.click(screen.getAllByRole('button')[1])
    await screen.findByRole('status')
    expect(container).toMatchSnapshot()
  })
})
