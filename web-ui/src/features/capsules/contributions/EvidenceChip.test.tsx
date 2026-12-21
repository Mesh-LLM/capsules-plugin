// The chat line, opened alone with no page providers (#389): what it says for
// a paid row, a row with no payment, a lookup miss and an over-cap agreement.
import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { EvidenceChip } from '@/features/capsules/contributions/EvidenceChip'
import type { MeshPluginUiHost } from '@/plugin-host/host-contract'

const NODE = 'c5e7af08d8aabbccddeeff00112233445566778899aabbccddeeff0011223344'

function host(routes: Record<string, unknown>) {
  const navigateTo = vi.fn()
  const fetchPlugin = vi.fn(async (path: string) => {
    const key = Object.keys(routes).find((k) => path.startsWith(k))
    return key
      ? ({ ok: true, status: 200, json: async () => routes[key] } as Response)
      : ({ ok: false, status: 404, json: async () => ({}) } as Response)
  })
  return { host: { network: { fetchPlugin }, navigation: { navigateTo } } as unknown as MeshPluginUiHost, navigateTo }
}

const subject = { slot: 'chat_message', messageId: 'm', clientNonce: 'n1' } as never
const found = { found: true, exchange_key: 'digest:ab', capsule_id: 'c' }
const paid = {
  exchange_key: 'digest:ab',
  mine: { capsule_id: 'c' },
  counterparty: `node:${NODE}`,
  settlement: {
    state: 'settled',
    terms_digests: [],
    entries: [{ source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 3100, segment: 0 }]
  }
}

afterEach(cleanup)

describe('the chat reply line', () => {
  it('says the amount paid and to whom, opened alone', async () => {
    const { host: h } = host({ 'http/lookup': found, 'http/panes/pane-c': { rows: [paid] } })
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByText('Paid 3.1 sats · 3,100 msat to c5e7af08d8 · Open the record')).toBeInTheDocument()
    expect(screen.queryByTestId('evidence-chip-over-cap')).not.toBeInTheDocument()
  })

  it('opens the right row when clicked', async () => {
    const { host: h, navigateTo } = host({ 'http/lookup': found, 'http/panes/pane-c': { rows: [paid] } })
    render(<EvidenceChip host={h} subject={subject} />)
    ;(await screen.findByTestId('evidence-chip')).click()
    expect(navigateTo).toHaveBeenCalledWith('/plugins/capsules/evidence?focusExchangeKey=digest%3Aab')
  })

  it('keeps the plain sealed line for a found row with no payment', async () => {
    const { host: h } = host({
      'http/lookup': found,
      'http/panes/pane-c': { rows: [{ exchange_key: 'digest:ab', mine: { capsule_id: 'c' } }] }
    })
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByText('Sealed on this node · Open the record')).toBeInTheDocument()
  })

  it('keeps the plain sealed line when the rows cannot be read and no record id was given', async () => {
    const { host: h } = host({ 'http/lookup': { ...found, capsule_id: null } })
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByText('Sealed on this node · Open the record')).toBeInTheDocument()
  })

  it('a Logs request names the counterparty the same way as the chat line', async () => {
    const { host: h } = host({ 'http/lookup?exchange_id': found, 'http/panes/pane-c': { rows: [paid] } })
    render(<EvidenceChip host={h} subject={{ slot: 'logs_request', requestId: 'r', exchangeId: 'ex-1' } as never} />)
    expect(await screen.findByText('Paid 3.1 sats · 3,100 msat to c5e7af08d8 · Open the record')).toBeInTheDocument()
  })

  it('picks the row of the record that was asked about when requests share a key', async () => {
    const other = {
      ...paid,
      mine: { capsule_id: 'other' },
      settlement: {
        ...paid.settlement,
        entries: [{ source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 9000, segment: 0 }]
      }
    }
    const { host: h } = host({
      'http/lookup': found,
      'http/panes/pane-c': { rows: [other, { ...paid, exchange_key: 'digest:ab#2' }] }
    })
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByText('Paid 3.1 sats · 3,100 msat to c5e7af08d8 · Open the record')).toBeInTheDocument()
    expect(screen.getByTestId('evidence-chip')).toHaveAttribute('href', expect.stringContaining('digest%3Aab%232'))
  })

  it('shows nothing, and links nowhere, when the record asked about is not in the rows', async () => {
    const { host: h } = host({
      'http/lookup': { ...found, capsule_id: 'second' },
      'http/panes/pane-c': { rows: [paid] }
    })
    const { container } = render(<EvidenceChip host={h} subject={subject} />)
    await waitFor(() => expect(h.network.fetchPlugin).toHaveBeenCalledTimes(3))
    expect(container).toBeEmptyDOMElement()
  })

  it('shows nothing when the forced re-read after a miss fails', async () => {
    const earlier = { ...paid, mine: { capsule_id: 'first' } }
    let reads = 0
    let failed = false
    const fetchPlugin = vi.fn(async (path: string) => {
      if (path.startsWith('http/lookup')) {
        return { ok: true, status: 200, json: async () => ({ ...found, capsule_id: 'second' }) } as Response
      }
      reads += 1
      if (reads === 1) return { ok: true, status: 200, json: async () => ({ rows: [earlier] }) } as Response
      failed = true
      return { ok: false, status: 500, json: async () => ({}) } as Response
    })
    const h = { network: { fetchPlugin }, navigation: { navigateTo: vi.fn() } } as unknown as MeshPluginUiHost
    const { container } = render(<EvidenceChip host={h} subject={subject} />)
    await waitFor(() => expect(failed).toBe(true))
    // Let the failed read's rejection and the state update land.
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)))
    expect(reads).toBe(2)
    expect(container).toBeEmptyDOMElement()
  })

  it('links the row of the record asked about once the forced re-read finds it', async () => {
    const earlier = { ...paid, mine: { capsule_id: 'first' } }
    const later = { ...paid, exchange_key: 'digest:ab#2', mine: { capsule_id: 'c' } }
    let reads = 0
    const fetchPlugin = vi.fn(async (path: string) => {
      const body = path.startsWith('http/lookup') ? found : { rows: ++reads === 1 ? [earlier] : [earlier, later] }
      return { ok: true, status: 200, json: async () => body } as Response
    })
    const h = { network: { fetchPlugin }, navigation: { navigateTo: vi.fn() } } as unknown as MeshPluginUiHost
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByTestId('evidence-chip')).toHaveAttribute('href', expect.stringContaining('digest%3Aab%232'))
  })

  it('never shows a signing key as the node it paid', async () => {
    const keyed = { ...paid, counterparty: 'key:0123456789abcdef' }
    const { host: h } = host({ 'http/lookup': found, 'http/panes/pane-c': { rows: [keyed] } })
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByText('Paid 3.1 sats · 3,100 msat · Open the record')).toBeInTheDocument()
  })

  it('shows nothing for a lookup miss', async () => {
    const { host: h } = host({ 'http/lookup': { found: false } })
    const { container } = render(<EvidenceChip host={h} subject={subject} />)
    await waitFor(() => expect(h.network.fetchPlugin).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('carries the over-cap warning when the agreement spend passed its cap', async () => {
    const over = {
      ...paid,
      agreement: {
        coverage: 'over_cap',
        side: 'requester',
        spend: {
          observed_msat: 26100,
          lower_bound: false,
          spend_cap_msat: 3000,
          basis: 'agent_origin_assertion',
          observed_by: 'x'
        }
      }
    }
    const { host: h } = host({ 'http/lookup': found, 'http/panes/pane-c': { rows: [over] } })
    render(<EvidenceChip host={h} subject={subject} />)
    expect(await screen.findByTestId('evidence-chip-over-cap')).toHaveTextContent(
      "Spent 26,100 msat against a 3,000 msat cap (the agreement's own cap, not this node's overall spending limit). This plugin does not stop spending at the cap."
    )
  })
})
