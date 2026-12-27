// Facts the pane shows, pinned as drawn markup before it moves to a viewer module
// (#733): the module must reproduce it unchanged.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { ReportsPanel } from '@/features/capsules/components/ReportsPanel'
import { formatExchangeTimestamp } from '@/features/capsules/lib/local-time'
import { paneSnapshot } from '@/features/capsules/components/pane-snapshot'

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
  const SEALED_AT = '2026-12-10T15:00:00Z'

  it.each([
    ['no status', { kind: 'unknown' }, null],
    ['not ready', { kind: 'not_ready', why: 'no report yet' }, /no report yet/],
    ['ready without a seal time', { kind: 'ready', sealedAt: null, date: null }, /when it was sealed is not recorded/],
    ['ready with a seal time', { kind: 'ready', sealedAt: SEALED_AT, date: '2026-12-10' }, /reporting up to 2026-12-10/]
  ])('%s', async (_, status, line) => {
    api.fetchSettlementReportStatus.mockResolvedValue(status)
    const { container } = draw()
    if (line) await screen.findByText(line)
    else await vi.waitFor(() => expect(api.fetchSettlementReportStatus).toHaveBeenCalled())
    expect(paneSnapshot(container, [formatExchangeTimestamp(SEALED_AT)])).toMatchSnapshot()
  })

  it('buttons disabled while saving, and a reason said once', async () => {
    api.fetchSettlementReportStatus.mockResolvedValue({ kind: 'not_ready', why: 'no report yet' })
    let answer: (value: unknown) => void = () => {}
    api.fetchSettlementReport.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    const { container } = draw()
    await screen.findByText('no report yet')
    await userEvent.click(screen.getAllByRole('button')[0])
    expect(paneSnapshot(container)).toMatchSnapshot('saving')
    answer({ kind: 'refused', why: 'no report yet' })
    await screen.findByRole('status')
    expect(paneSnapshot(container)).toMatchSnapshot('refused')
  })

  it('the reason when a press is refused', async () => {
    api.fetchSettlementReportStatus.mockResolvedValue({ kind: 'unknown' })
    api.fetchSettlementReport.mockResolvedValue({ kind: 'refused', why: 'the seal does not match' })
    const { container } = draw()
    await userEvent.click(screen.getAllByRole('button')[0])
    await screen.findByRole('status')
    expect(paneSnapshot(container)).toMatchSnapshot()
  })

  it('a failed save', async () => {
    api.fetchSettlementReportStatus.mockResolvedValue({ kind: 'unknown' })
    api.fetchServedHistory.mockRejectedValue(new Error('nobody answered'))
    const { container } = draw()
    await userEvent.click(screen.getAllByRole('button')[1])
    await screen.findByRole('status')
    expect(paneSnapshot(container)).toMatchSnapshot()
  })

  it('shows the signing key the saved History page names (#2392)', async () => {
    api.fetchSettlementReportStatus.mockResolvedValue({ kind: 'unknown' })
    api.fetchServedHistory.mockResolvedValue({ nodeKeyId: '362dec25b5bf' + 'a'.repeat(52) })
    draw()
    expect(await screen.findByText('362dec25b5bf')).toBeInTheDocument()
  })
})
