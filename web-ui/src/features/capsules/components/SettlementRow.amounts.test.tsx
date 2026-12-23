import { render } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { SettlementEntries } from '@/features/capsules/components/SettlementRow'

// Mesh-LLM/capsules-plugin#391 item 3: amounts are proportional with tabular
// figures; monospace is kept for ids and hashes.
describe('SettlementEntries amounts', () => {
  it('sets the amount in tabular figures, not monospace, and keeps the payment id monospace', () => {
    const book = {
      observed_by: 'payer',
      state: 'settled',
      terms_digests: [],
      entries: [
        {
          capsule_id: 's1',
          timestamp: null,
          phase: 'final_accounted',
          source: 'wallet_reported',
          segment: null,
          payment_hash: 'abcdef0123456789',
          amount_msat: 3100
        }
      ]
    }
    const { container } = render(<SettlementEntries settlement={book as never} />)
    const spans = Array.from(container.querySelectorAll('li span'))
    const amount = spans.find((el) => /3100 msat/.test(el.textContent ?? ''))
    expect(amount).toBeTruthy()
    expect(amount!.className).toContain('tabular-nums')
    expect(amount!.className).not.toContain('font-mono')
    const id = spans.find((el) => /^payment /.test(el.textContent ?? ''))
    expect(id!.className).toContain('font-mono')
  })
})

// The facts each case above drew, pinned as markup before the pane moves to a
// viewer module (#733): the module must reproduce it unchanged.
afterEach(() => expect(document.body).toMatchSnapshot())
