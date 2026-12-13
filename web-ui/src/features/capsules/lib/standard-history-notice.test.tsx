import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'

import { fetchRecordsStatus, type RecordsStatus } from '@/features/capsules/api/recordsClient'
import { useStandardHistoryNotice } from '@/features/capsules/lib/use-your-records'

vi.mock('@/features/capsules/api/recordsClient', () => ({ fetchRecordsStatus: vi.fn() }))

const status = { standard_history_notice: 'the notice' } as RecordsStatus

function setup(sample: boolean) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  return { client, ...renderHook(() => useStandardHistoryNotice({ sample }), { wrapper }) }
}

describe('useStandardHistoryNotice (#73)', () => {
  it('gives nothing in sample mode, and does not ask the node', () => {
    const { result } = setup(true)
    expect(result.current).toBeNull()
    expect(fetchRecordsStatus).not.toHaveBeenCalled()
  })

  it('drops the notice when a later read fails, though the answer is still cached', async () => {
    vi.mocked(fetchRecordsStatus).mockResolvedValueOnce(status).mockRejectedValue(new Error('down'))
    const { result, client } = setup(false)
    await waitFor(() => expect(result.current).toBe('the notice'))
    await client.refetchQueries()
    await waitFor(() => expect(result.current).toBeNull())
  })
})
