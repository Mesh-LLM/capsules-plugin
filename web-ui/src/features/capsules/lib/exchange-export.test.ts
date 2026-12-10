import { describe, expect, it } from 'vitest'
import { exchangeRowsToCsv } from '@/features/capsules/lib/exchange-export'
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'

function row(overrides: Partial<ExchangeLedgerRow>): ExchangeLedgerRow {
  return {
    exchangeKey: 'exch-1',
    timestamp: '2026-09-08T00:00:00Z',
    roleTag: 'ASKED',
    counterparty: 'node:aa11bb22',
    confirmed: true,
    localOnly: false,
    hasIssue: false,
    checksText: '—',
    rightCellState: { kind: 'closed', date: null },
    contentToggleState: { your: { kind: 'populated', date: null }, their: { kind: 'not_asked', date: null } },
    sessionId: null,
    twinBracketId: null,
    raw: {} as PaneCRow,
    ...overrides
  }
}

const named = (r: ExchangeLedgerRow) => r.counterparty

describe('exchangeRowsToCsv', () => {
  it('names the other side and your role as the row on screen does', () => {
    const csv = exchangeRowsToCsv(
      [row({ counterparty: 'key:0123456789abcdef', roleTag: 'ASKED' }), row({ roleTag: 'SERVED' })],
      (r) => (r.roleTag === 'ASKED' ? 'Ethans-Mac-Mini (b1746b6a33)' : null)
    )
    const [, asked, served] = csv.split('\n')
    expect(asked).toContain(',Ethans-Mac-Mini (b1746b6a33),You asked,')
    expect(served).toContain(',,You served,')
    expect(csv).not.toContain('key:')
  })

  it('keeps a self-reported name that looks like a formula as text', () => {
    for (const name of ['=HYPERLINK("x")', '+1', '-1', '@sum', '＝1', '＋1', '－1', '＠sum']) {
      const csv = exchangeRowsToCsv([row({})], () => name)
      const cell = csv.split('\n')[1]
      expect(cell).toContain(name.includes('"') ? `"'=HYPERLINK(""x"")"` : `,'${name},`)
    }
  })

  it('is a distinct view export — the header names the exported columns', () => {
    const csv = exchangeRowsToCsv([row({})], named)
    const [header] = csv.split('\n')
    expect(header).toBe('Time,Exchange ID,Counterparty,Your role,Confirmed')
  })

  // The plugin computes no checks for a row yet, so the file claims none (#507).
  it('has no Checks column', () => {
    const csv = exchangeRowsToCsv([row({ checksText: 'checkpoint signed' })], named)
    expect(csv).not.toContain('Checks')
    expect(csv).not.toContain('checkpoint signed')
  })

  it('quotes a field containing a comma', () => {
    const csv = exchangeRowsToCsv([row({})], () => 'a, b')
    expect(csv).toContain('"a, b"')
  })
})
