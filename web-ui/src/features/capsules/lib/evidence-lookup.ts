// The console's chat and Logs views each give this plugin's contribution the
// host's ids for one exchange; this asks the plugin whether this node sealed
// it (`http/lookup`) and says so in one line. Nothing is guessed: no ids, no
// lookup; no match, nothing shown (see EvidenceChip).
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { overCapText } from '@/features/capsules/lib/agreement-view'
import { headlineAmount } from '@/features/capsules/lib/amounts'
import { NO_PEER_NAMES, peerName } from '@/features/capsules/lib/peer-names'
import type { MeshPluginUiContributionSubject } from '@/plugin-host/host-contract'
import { PLUGIN_NAME } from '@/plugin-host/standalone-host'

export type LookupResult =
  | {
      found: true
      exchange_key: string | null
      capsule_id: string | null
      role?: string
    }
  | { found: false }

/** The plugin route for this subject, or null when the host gave no id to
 *  look it up by. */
export function lookupPath(subject: MeshPluginUiContributionSubject): string | null {
  if (subject.slot === 'logs_request') {
    return subject.exchangeId ? `http/lookup?exchange_id=${encodeURIComponent(subject.exchangeId)}` : null
  }
  return subject.clientNonce ? `http/lookup?client_nonce=${encodeURIComponent(subject.clientNonce)}` : null
}

/** Where "see the record" goes: the Evidence page, focused on that row. */
export function recordPath(result: LookupResult): string | null {
  if (!result.found || !result.exchange_key) return null
  return `/plugins/${PLUGIN_NAME}/evidence?focusExchangeKey=${encodeURIComponent(result.exchange_key)}`
}

export const SEALED_LINE = 'Sealed on this node · Open the record'

/** What the chat line says about the row it found: the amount and whom, with
 *  the over-cap warning when this agreement's spend passed its cap (#389). A
 *  row with no wallet payment keeps the plain sealed line. The chat has no
 *  status feed, so the counterparty is named the way the page names a node it
 *  has no hostname for. */
export function chatLine(
  row: Pick<PaneCRow, 'settlement' | 'provider_settlement' | 'counterparty' | 'agreement'> | undefined
): {
  text: string
  warning: string | null
} {
  const money = row ? headlineAmount(row) : null
  if (!row || !money) return { text: SEALED_LINE, warning: null }
  const who = row.counterparty
    ? ` ${money.kind === 'paid' ? 'to' : 'from'} ${peerName(row.counterparty, NO_PEER_NAMES)}`
    : ''
  const spend = row.agreement?.spend
  const warning =
    money.kind === 'paid' && row.agreement?.coverage === 'over_cap' && spend && row.agreement.side !== 'provider'
      ? overCapText(spend)
      : null
  return {
    text: `${money.kind === 'paid' ? 'Paid' : 'Received'} ${money.text}${who} · Open the record`,
    warning
  }
}

/** The pane's rows, read once per short while however many chat lines ask. */
const listCache = new WeakMap<object, { at: number; rows: Promise<readonly PaneCRow[]> }>()
const LIST_TTL_MS = 10_000

export function fetchRows(host: {
  network: { fetchPlugin: (path: string) => Promise<Response> }
}): Promise<readonly PaneCRow[]> {
  const cached = listCache.get(host.network)
  if (cached && Date.now() - cached.at < LIST_TTL_MS) return cached.rows
  const rows = host.network
    .fetchPlugin('http/panes/pane-c')
    .then(async (response) => {
      if (!response.ok) throw new Error(String(response.status))
      const body = (await response.json()) as { rows?: PaneCRow[] }
      return body.rows ?? []
    })
    .catch(() => {
      listCache.delete(host.network)
      return [] as readonly PaneCRow[]
    })
  listCache.set(host.network, { at: Date.now(), rows })
  return rows
}
