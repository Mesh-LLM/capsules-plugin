// The row reads its words from capsule-viewer's `dealing` pack: change one
// there and the row changes (#423).
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { ExchangeStreamRow } from '@/features/capsules/components/ExchangeStreamRow'
import { buildExchangeLedgerRows } from '@/features/capsules/lib/exchange-ledger'

vi.mock('@action-state-group/capsule-viewer/dealing-wording', async (importOriginal) => {
  const real = await importOriginal<typeof import('@action-state-group/capsule-viewer/dealing-wording')>()
  return {
    ...real,
    dealingSay: (key: string, values?: Record<string, string>) =>
      key === 'layer.technical' ? 'A changed pack word' : real.dealingSay(key, values)
  }
})

describe('the row and the pack', () => {
  it('shows a changed pack word', () => {
    const [row] = buildExchangeLedgerRows(
      [
        {
          exchange_id: 'nonce-1',
          role_tag: 'ASKED',
          counterparty: null,
          mine: { state: 'present', capsule_id: 'a'.repeat(64) },
          theirs: { state: 'absent' }
        }
      ] as never,
      new Map()
    )
    render(<ExchangeStreamRow onToggleDetails={vi.fn()} rail={{ hasRail: false, isSegmentStart: false }} row={row!} />)
    expect(screen.getByRole('button', { name: 'A changed pack word ▸' })).toBeInTheDocument()
  })
})
