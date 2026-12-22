// Fetches the capsule ledger from this plugin's own routes, through the
// console host's plugin-scoped fetch (`host.network.fetchPlugin`). The page
// reads the ledger the plugin writes; it never joins into mesh-llm's own log
// store, and it never calls a host-private route.
//
// Ported from the fork tab, which read the same files through a fork-only host
// route (`/api/capsules/ledger/*`). Plugin HTTP routes answer JSON only, so
// the jsonl ledger, the PEM key, and the COSE bytes arrive wrapped in JSON
// (`PLUGIN_ROUTES` below). Exported names and return shapes are unchanged, so
// every caller and test from the fork reads the same.
import type { CapsuleLedger, CapsuleRecord, DisclosurePreimage } from '@/features/capsules/api/types'
import { decodeSignedStatementB64 } from '@/features/capsules/api/peerLedgerFetchClient'
import { PluginRouteError, getPluginJson } from '@/plugin-host/host'

/** The plugin-relative routes this client reads. The plugin serves them; see
 *  `web-ui/DATA-ROUTES.md`. */
export const PLUGIN_ROUTES = {
  ledger: 'http/ledger',
  signedStatement: (capsuleId: string) => `http/ledger/signed-statement?capsule_id=${encodeURIComponent(capsuleId)}`,
  disclosure: (capsuleId: string) => `http/ledger/disclosure?capsule_id=${encodeURIComponent(capsuleId)}`,
  historyPage: 'http/history-page',
  settlementReport: 'http/settlement-report',
  settlementReportStatus: 'http/settlement-report/status'
} as const

type LedgerBody = { records?: unknown; node_pub_key_pem?: unknown; ml_dsa_keys?: unknown }

function isRecord(value: unknown): value is CapsuleRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** This node's ML-DSA public keys (hex): `[]` from a node that sends no field (an older
 *  one has none). Entries that are not non-empty strings are skipped, as malformed
 *  records are; but a list that lost an entry, or a field that is not a list, is
 *  flagged unreadable: the keys are then unknown, not none, so a file written from
 *  them leaves its key fields out. */
export function mlDsaKeysFrom(value: unknown): Pick<CapsuleLedger, 'mlDsaKeys' | 'mlDsaKeysUnreadable'> {
  if (value === undefined) return { mlDsaKeys: [] }
  if (!Array.isArray(value)) return { mlDsaKeys: [], mlDsaKeysUnreadable: true }
  const keys = value.filter((k): k is string => typeof k === 'string' && k.length > 0)
  return keys.length === value.length ? { mlDsaKeys: keys } : { mlDsaKeys: keys, mlDsaKeysUnreadable: true }
}

export async function fetchCapsuleLedger(): Promise<CapsuleLedger> {
  let body: LedgerBody
  try {
    body = await getPluginJson<LedgerBody>(PLUGIN_ROUTES.ledger)
  } catch (error) {
    // No ledger yet (nothing sealed) reads as an empty ledger, as before.
    if (error instanceof PluginRouteError && error.status === 404) return { records: [], nodePubKeyPem: null, mlDsaKeys: [] }
    throw error
  }
  // Skip a malformed entry rather than failing the whole ledger view.
  const records = Array.isArray(body.records) ? body.records.filter(isRecord) : []
  const nodePubKeyPem = typeof body.node_pub_key_pem === 'string' ? body.node_pub_key_pem : null
  return { records, nodePubKeyPem, ...mlDsaKeysFrom(body.ml_dsa_keys) }
}

/** Fetches capsule_id's detached COSE_Sign1 signed statement, or null if none exists. */
export async function fetchSignedStatement(capsuleId: string): Promise<Uint8Array | null> {
  try {
    const body = await getPluginJson<{ signed_statement_b64?: unknown }>(PLUGIN_ROUTES.signedStatement(capsuleId))
    return typeof body.signed_statement_b64 === 'string' ? decodeSignedStatementB64(body.signed_statement_b64) : null
  } catch {
    return null
  }
}

/**
 * Fetches capsule_id's OPTIONAL local disclosure preimage (the request+
 * response TEXT the plugin keeps next to the ledger), or null when none
 * exists. Most capsules have none: the signed capsule commits to
 * request/response by digest only, and this file is a separate, out-of-band
 * attachment.
 */
export async function fetchDisclosurePreimage(capsuleId: string): Promise<DisclosurePreimage | null> {
  try {
    const body = await getPluginJson<{ disclosure?: unknown }>(PLUGIN_ROUTES.disclosure(capsuleId))
    return isRecord(body.disclosure) ? (body.disclosure as DisclosurePreimage) : null
  } catch {
    return null
  }
}

/** The node's sharing settings when the page was saved, for the page's
 *  "What this node shares" block. */
export type HistorySharing = {
  /** Absent under a node key that serves no Service History: the page then
   *  names no one who gets it. */
  standard_history?: boolean
  history_segments: 'counterparties' | 'peers' | 'off'
  record_at_completion: 'counterparty' | 'off'
  adjudications: 'deliver_to_subjects' | 'off'
  exchange_corroboration: boolean
  witnesses?: string[]
  own_witnesses?: number[]
  /** Set by the page from the owned witness's URL, never sent by the node (#679). */
  own_witness_domain?: string
}

export type ServedHistory = {
  replyText: string
  outcome: 'answered' | 'refused'
  form: 'history_card' | 'service_history'
  /** The key the node signs its answers with. */
  nodeKeyId: string
  sharing: HistorySharing
  /** The directory's own witness key (hex): marks a time stamp as its own. */
  ownWitnessKey?: string
}

/** What this node answers a stranger who asks for its history: the reply's
 *  bytes as text, unchanged, for the History page (`saved-pages.ts`). */
export async function fetchServedHistory(): Promise<ServedHistory> {
  return servedHistoryFrom(await getPluginJson<unknown>(PLUGIN_ROUTES.historyPage))
}

/** The `history-page` route's body as the History page takes it. Throws for
 *  a body that is not a history, or a card signed under another key. */
export function servedHistoryFrom(raw: unknown): ServedHistory {
  const body = (isRecord(raw) ? raw : {}) as { reply?: unknown; outcome?: unknown; node_key_id?: unknown; form?: unknown; sharing?: unknown; own_witness_key?: unknown }
  if (typeof body.reply !== 'string' || (body.outcome !== 'answered' && body.outcome !== 'refused')) {
    throw new Error('this node did not give its history')
  }
  // A card signed under another key is not this node's: save nothing.
  if (body.outcome === 'answered') {
    const responder = (JSON.parse(body.reply) as { responder?: unknown }).responder
    if (typeof body.node_key_id !== 'string' || responder !== body.node_key_id) {
      throw new Error('the history it gave is signed under another key')
    }
  }
  if (typeof body.node_key_id !== 'string') throw new Error('this node did not give its history')
  const sharing = isRecord(body.sharing) ? body.sharing : {}
  const { standard_history, history_segments, record_at_completion, adjudications, exchange_corroboration } = sharing
  // An empty list means the node names no witness; absent (an older node) means it did not say. A mark outside the list is no mark.
  const witnesses = Array.isArray(sharing.witnesses) ? sharing.witnesses.filter((w): w is string => typeof w === 'string') : []
  const ownWitnesses = (Array.isArray(sharing.own_witnesses) ? sharing.own_witnesses : []).filter(
    (i): i is number => Number.isInteger(i) && (i as number) >= 0 && (i as number) < witnesses.length
  )
  if (
    (standard_history !== undefined && typeof standard_history !== 'boolean') ||
    typeof exchange_corroboration !== 'boolean' ||
    (history_segments !== 'counterparties' && history_segments !== 'peers' && history_segments !== 'off') ||
    (record_at_completion !== 'counterparty' && record_at_completion !== 'off') ||
    (adjudications !== 'deliver_to_subjects' && adjudications !== 'off')
  ) {
    throw new Error('this node did not say what it shares')
  }
  return {
    replyText: body.reply,
    outcome: body.outcome,
    form: body.form === 'service_history/3' ? 'service_history' : 'history_card',
    nodeKeyId: body.node_key_id,
    sharing: {
      ...(standard_history === undefined ? {} : { standard_history }),
      history_segments,
      record_at_completion,
      adjudications,
      exchange_corroboration,
      ...(Array.isArray(sharing.witnesses) ? { witnesses } : {}),
      ...(ownWitnesses.length ? { own_witnesses: ownWitnesses } : {})
    },
    ...(typeof body.own_witness_key === 'string' ? { ownWitnessKey: body.own_witness_key } : {})
  }
}

export type SettlementReport =
  | { kind: 'report'; page: string; sealedAt: string | null; date: string | null }
  | { kind: 'refused'; why: string }

/** The node's latest sealed settlement report, checked against its seal when
 *  the node handed it over (`settlement_report.rs`), or its reason for having
 *  none. Throws for a body that is neither. */
export async function fetchSettlementReport(): Promise<SettlementReport> {
  return settlementReportFrom(await getPluginJson<unknown>(PLUGIN_ROUTES.settlementReport))
}

export function settlementReportFrom(raw: unknown): SettlementReport {
  const body = (isRecord(raw) ? raw : {}) as { state?: unknown; page?: unknown; why?: unknown; sealed_at?: unknown; date?: unknown }
  const text = (v: unknown) => (typeof v === 'string' ? v : null)
  if (body.state === 'report' && typeof body.page === 'string') {
    return { kind: 'report', page: body.page, sealedAt: text(body.sealed_at), date: text(body.date) }
  }
  if (body.state === 'refused' && typeof body.why === 'string') return { kind: 'refused', why: body.why }
  throw new Error('this node did not answer for its settlement report')
}

/** What the report button can say before it is pressed
 *  (`settlement-report/status`): the node reads its reporting book's folder
 *  and runs no check. `ready` is not a promise; pressing still checks the page
 *  against its seal. `unknown` when the node does not serve the route (an
 *  older plugin, fixtures) or answers something else: the button then
 *  behaves as before. */
export type SettlementReportStatus =
  | { kind: 'ready'; sealedAt: string | null; date: string | null }
  | { kind: 'not_ready'; why: string }
  | { kind: 'unknown' }

export async function fetchSettlementReportStatus(): Promise<SettlementReportStatus> {
  try {
    return settlementReportStatusFrom(await getPluginJson<unknown>(PLUGIN_ROUTES.settlementReportStatus))
  } catch {
    return { kind: 'unknown' }
  }
}

export function settlementReportStatusFrom(raw: unknown): SettlementReportStatus {
  const body = (isRecord(raw) ? raw : {}) as { state?: unknown; why?: unknown; sealed_at?: unknown; date?: unknown }
  const text = (v: unknown) => (typeof v === 'string' ? v : null)
  if (body.state === 'ready') return { kind: 'ready', sealedAt: text(body.sealed_at), date: text(body.date) }
  if (
    (body.state === 'not_set_up' || body.state === 'no_report_yet' || body.state === 'unreadable') &&
    typeof body.why === 'string'
  ) {
    return { kind: 'not_ready', why: body.why }
  }
  return { kind: 'unknown' }
}
