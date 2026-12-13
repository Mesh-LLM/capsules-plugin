import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ExchangeIdCell } from './ExchangeIdCell'

describe('ExchangeIdCell', () => {
  it.each([`digest:${'a'.repeat(64)}@${'b'.repeat(64)}`, 'f'.repeat(64)])(
    'offers no Logs link for %s, which no Logs row carries',
    (key) => {
      render(<ExchangeIdCell exchangeKey={key} />)
      expect(screen.queryByRole('button')).toBeNull()
    }
  )

  it('links a host request id to Logs', () => {
    render(<ExchangeIdCell exchangeKey="3585353a-8acf-8e09-9220-a0442e863dec" />)
    expect(screen.getByRole('button', { name: /in Logs/ })).toBeTruthy()
  })
})
