// The shared cases (crates/evidence-plugin/tests/fixtures/receipt-cases.json)
// run through the real "Save receipt page" entry. The plugin's `capsules
// receipt` command runs the same file through its own classifier, so a branch
// added on one side and not the other fails the other side's test.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { SaveReceiptPage } from '@/features/capsules/components/SaveReceiptPage'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { embeddedBundle } from '@/lib/test/open-saved-page'

type Case = {
  name: string
  row: unknown
  answer: { state: 'bundle' } | { state: 'refused'; why: string } | null
  expect: { kind: 'bundle' | 'no_record' | 'no_receipt_yet'; why?: string }
  /** The route and id the node is asked for; null when the row names none. */
  asks: { route: string; id: string } | null
}
const cases = JSON.parse(
  readFileSync(path.resolve(process.cwd(), '../crates/evidence-plugin/tests/fixtures/receipt-cases.json'), 'utf8')
) as Case[]
const BUNDLE = '{"served":"bytes"}\n'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('the shared receipt cases', () => {
  it.each(cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const fetchSpy = vi.fn(
      async () =>
        ({
          ok: true,
          status: 200,
          json: async () => (c.answer?.state === 'bundle' ? { state: 'bundle', bundle: BUNDLE } : c.answer)
        }) as unknown as Response
    )
    vi.stubGlobal('fetch', fetchSpy)
    let blob: Blob | undefined
    vi.stubGlobal(
      'URL',
      Object.assign(function () {}, {
        createObjectURL: (b: Blob) => ((blob = b), 'blob:x'),
        revokeObjectURL: () => {}
      })
    )
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(<SaveReceiptPage exchangeKey="ex-1" row={c.row as PaneCRow} />)
    await userEvent.click(screen.getByRole('button', { name: 'Save receipt page' }))
    await waitFor(() => expect(blob).toBeDefined())
    // The node is asked only when the row names a record.
    expect(fetchSpy).toHaveBeenCalledTimes(c.asks ? 1 : 0)
    if (c.asks) {
      // The route, the parameter name and the decoded id, exactly.
      // (`URL` is stubbed in this test, so the request is split by hand.)
      const [route, query = ''] = String((fetchSpy.mock.calls[0] as unknown[])[0]).split('?')
      const params = [...new URLSearchParams(query).entries()]
      const param = c.asks.route.endsWith('deal-receipt-bundle') ? 'capsule_id' : 'exchange_id'
      // The host's plugin API prefix, then exactly the route.
      expect(route).toBe(`/api/plugins/capsules/${c.asks.route}`)
      expect(params).toEqual([[param, c.asks.id]])
    }
    const embedded = Buffer.from(embeddedBundle(await blob!.text())).toString('utf8')
    if (c.expect.kind === 'bundle') expect(embedded).toBe(BUNDLE)
    else expect(JSON.parse(embedded)).toEqual({ source: 'dashboard', case: c.expect.kind, why: c.expect.why })
  })
})
