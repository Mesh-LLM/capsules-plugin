// Settlement on the Evidence tab: this node's own sealed records of the
// payer-side payment lifecycle, as the host joins them to exchanges
// (`capsule_panes_settlement.rs`). Everything here reads those records; it
// never adds amounts up, never shows a balance, and never says "unpaid" for an
// exchange that simply has no payment records.
import { dealingSay } from '@action-state-group/capsule-viewer/dealing-wording'
import type {
  PaneCRow,
  PayerBook, UnmatchedPayment,
  PaymentsPresence,
  PeerSettlementCounts,
  SettlementEntry
} from '@/features/capsules/api/sidecarTypes'
import { billedTokenText } from '@/features/capsules/lib/serving-provenance'
import { shortId } from '@/features/capsules/lib/short-id'
import {
  SETTLEMENT_PROVIDER_SOURCE_TOOLTIPS,
  SETTLEMENT_PROVIDER_STATE_TOOLTIPS,
  SETTLEMENT_SOURCE_TOOLTIPS,
  SETTLEMENT_STATE_TOOLTIPS
} from '@/features/capsules/lib/tooltip-copy'

/** Said wherever settlement appears, until the provider side emits its own
 *  observations: only the payer's records exist on this node. */
export const PROVIDER_BOOK_NOT_AVAILABLE_TEXT = 'provider’s book: not available'

export type SettlementStateKey = keyof typeof SETTLEMENT_STATE_TOOLTIPS

const STATE_LABEL: Record<SettlementStateKey, string> = {
  settled: 'settled · your wallet',
  settled_without_reference: 'settled · your wallet · no reference',
  no_settlement_seen: 'unmatched invoice',
  outcome_not_reported: 'outcome not reported',
  terms_only: 'terms only',
  unmatched_settlement: 'payment names no invoice'
}

const STATE_TONE: Record<SettlementStateKey, 'good' | 'warn' | 'bad' | 'muted'> = {
  settled: 'good',
  settled_without_reference: 'good',
  no_settlement_seen: 'warn',
  outcome_not_reported: 'warn',
  terms_only: 'muted',
  unmatched_settlement: 'bad'
}

function isStateKey(state: string): state is SettlementStateKey {
  return Object.hasOwn(STATE_LABEL, state)
}

export type SettlementRowView = {
  /** `paid` once an invoice exists; `terms` for terms accepted with no
   *  invoice. */
  chip: 'paid' | 'terms'
  /** The chip's words. */
  chipLabel: string
  stateKey: SettlementStateKey | 'unrecognised'
  label: string
  tooltip: string
  tone: 'good' | 'warn' | 'bad' | 'muted'
  providerBook: string
  /** Said when the records disagree on the terms they name. */
  termsNote: string | null
  /** What this node's wallet paid for this exchange: each payment its
   *  wallet reported in this exchange's own book, in order, never summed
   *  (#410). Deposits for the seller's other models are other books. */
  walletPaid: string | null
  /** The payer's own final amount, as recorded (`final_accounted`): the
   *  metered bill, or `null` when there is none. Never a sum made here,
   *  never a balance. */
  finalAmount: string | null
  /** The bill against the amount the signed deal states was agreed, when the
   *  bill is below it (`unbilledText`). */
  unbilled: string | null
}

function msatText(n: number): string {
  return `${n.toLocaleString('en-US')} msat`
}

/** The payer's metered bill, as it recorded it (Sherlock2's wording, #410). */
function finalAmountText(settlement: PayerBook): string | null {
  return typeof settlement.final_accounted_msat === 'number'
    ? `metered bill, as you recorded it: ${msatText(settlement.final_accounted_msat)}`
    : null
}

/** The payments this node's wallet reported settled in this exchange's book. */
function walletPayments(settlement: PayerBook): number[] {
  return settlement.entries
    .filter(
      (entry) =>
        entry.source === 'wallet_reported' &&
        entry.phase.endsWith('_settlement_observed') &&
        typeof entry.amount_msat === 'number'
    )
    .map((entry) => entry.amount_msat as number)
}

/** What this node's wallet received as the provider, one figure per payment:
 *  the amount it credited when it says so, else the amount recorded (#386).
 *  The routing fee is the wallet's own note, shown beside, never subtracted
 *  here. */
function walletReceivedPayments(book: PayerBook): number[] {
  return book.entries
    .filter(
      (entry) =>
        entry.source === 'wallet_reported' &&
        entry.phase.endsWith('_settlement_observed') &&
        (typeof entry.credited_msat === 'number' || typeof entry.amount_msat === 'number')
    )
    .map((entry) => (typeof entry.credited_msat === 'number' ? entry.credited_msat : (entry.amount_msat as number)))
}

/** "990 msat, then 24 msat": what the provider's wallet credited. */
export function walletReceivedText(book: PayerBook): string | null {
  const received = walletReceivedPayments(book)
  return received.length > 0 ? received.map(msatText).join(', then ') : null
}

/** The total the provider's wallet credited for one book. */
export function walletReceivedMsat(book: PayerBook): number {
  return walletReceivedPayments(book).reduce((acc, n) => acc + n, 0)
}

/** Each wallet-reported payment of one book with the time its own record
 *  carries (`null` when it carries none), the amount credited on a provider
 *  book and paid on a payer book: so a deposit and a final payment on two
 *  days are two payments on two days. */
export function walletPaymentsTimed(
  book: PayerBook,
  side: 'paid' | 'received'
): { key: string; at: string | null; msat: number; hash: string | null }[] {
  return book.entries.flatMap((entry, index) => {
    if (entry.source !== 'wallet_reported' || !entry.phase.endsWith('_settlement_observed')) return []
    const msat =
      side === 'received' && typeof entry.credited_msat === 'number' ? entry.credited_msat : entry.amount_msat
    if (typeof msat !== 'number') return []
    return [{ key: entry.capsule_id ?? entry.payment_hash ?? `entry:${index}`, at: entry.timestamp, msat, hash: entry.payment_hash ?? null }]
  })
}

/** A payment this node made that no request is known for, in one sentence. */
export function unmatchedPaymentText(payment: UnmatchedPayment, when: string | null): string {
  const at = when === null ? 'at an unknown time' : `at ${when}`
  return `${msatText(payment.amount_msat)} paid to ${payment.peer_id.slice(0, 10)} ${at}; no request on this device matches it.`
}

/** The total this node's wallet paid in one book (#389). */
export function walletPaidMsat(book: PayerBook): number {
  return walletPayments(book).reduce((acc, n) => acc + n, 0)
}

/** One request's book, counted once however many rows the host attaches it to:
 *  by its exchange ids, else by the row. */
export function bookKey(book: PayerBook, row: { exchange_key: string }): string {
  const ids = book.exchange_ids
  return ids && ids.length > 0 ? `ids:${[...ids].sort().join(' ')}` : `row:${row.exchange_key}`
}

/** A wallet reported money moving for the row: it paid, or received as the
 *  provider. */
export function walletMoved(row: { settlement?: PayerBook | null; provider_settlement?: PayerBook | null }): boolean {
  return [row.settlement, row.provider_settlement].some((book) => book != null && walletPayments(book).length > 0)
}

/** What a row is called: "Payment" only when a wallet reported money moving
 *  for it (paid, or received as the provider); an invoice or accepted terms
 *  alone is no payment. Everything else, a failed row included, is a
 *  "Request" (Sherlock2, #504). */
export function rowNoun(
  row: { settlement?: PayerBook | null; provider_settlement?: PayerBook | null },
  failed: boolean
): { title: string; lower: string } {
  return !failed && walletMoved(row)
    ? { title: dealingSay('noun.payment'), lower: dealingSay('noun.payment.lower') }
    : { title: 'Request', lower: 'request' }
}

/** "1,000 msat, then 24 msat": the wallet's own payments in a book. */
export function walletPaymentsText(settlement: PayerBook): string | null {
  const paid = walletPayments(settlement)
  return paid.length > 0 ? paid.map(msatText).join(', then ') : null
}

/** "your wallet made this payment: 1,000 msat, then 24 msat". */
function walletPaidText(settlement: PayerBook): string | null {
  const paid = walletPaymentsText(settlement)
  return paid ? dealingSay('wallet_paid.payment', { amounts: paid }) : null
}

export const NOT_REFUNDABLE_TEXT = 'The terms mark this payment as not refundable.'

/** What the signed records say about an amount the bill didn't use: the bill
 *  against the amount agreed, and `refundable` where the terms state it. No
 *  record says who holds the rest (capsules-plugin#828), so none is named.
 *  `null` without both figures, or when the bill is not below the agreement.
 *  Where the row shows what the wallet paid, it is not said to be unknown
 *  (capsules-plugin#853). */
function unbilledText(settlement: PayerBook): string | null {
  const billed = settlement.final_accounted_msat
  const agreed = settlement.agreed_msat
  if (typeof billed !== 'number' || typeof agreed !== 'number' || billed >= agreed) return null
  const unsaid = walletPayments(settlement).length > 0 ? '' : 'how much was paid, or '
  const said = `Billed ${billed.toLocaleString('en-US')} msat of the ${agreed.toLocaleString('en-US')} msat agreed. This record does not say ${unsaid}what happens to any amount not billed.`
  return settlement.refundable === false ? `${said} ${NOT_REFUNDABLE_TEXT}` : said
}

/** The row face for a paid exchange, or `null` when the row has no payment
 *  records -- a free exchange, payments off, or a request that failed before
 *  it was invoiced. `null` renders nothing: no chip, and never "unpaid". */
export function settlementRowView(settlement: PayerBook | null | undefined): SettlementRowView | null {
  if (!settlement) return null
  const providerBook = PROVIDER_BOOK_NOT_AVAILABLE_TEXT
  const chip = settlement.state === 'terms_only' ? 'terms' : 'paid'
  // A `paid` chip's book holds an invoice; only a wallet report says it was paid.
  const chipLabel = chip === 'terms' ? 'terms accepted' : walletPayments(settlement).length > 0 ? 'paid' : 'invoiced'
  const termsNote = settlement.terms_digests.length > 1 ? 'these payment records name different terms' : null
  const finalAmount = finalAmountText(settlement)
  const walletPaid = walletPaidText(settlement)
  const unbilled = unbilledText(settlement)
  // Only the host's own states are read; the page's refinement of `settled`
  // is never accepted from the wire.
  if (!isStateKey(settlement.state) || settlement.state === 'settled_without_reference') {
    // A state this page doesn't know is shown as what it is, not mapped onto
    // a known one.
    return {
      chip,
      chipLabel,
      stateKey: 'unrecognised',
      label: settlement.state,
      tooltip: 'A payment state this page does not recognise, shown as recorded.',
      tone: 'muted',
      providerBook,
      termsNote,
      walletPaid,
      finalAmount,
      unbilled
    }
  }
  const state: SettlementStateKey =
    settlement.state === 'settled' && settlement.matched_by_segment_only
      ? 'settled_without_reference'
      : settlement.state
  return {
    chip,
    chipLabel,
    stateKey: state,
    label: STATE_LABEL[state],
    tooltip: SETTLEMENT_STATE_TOOLTIPS[state],
    tone: STATE_TONE[state],
    providerBook,
    termsNote,
    walletPaid,
    finalAmount,
    unbilled
  }
}

export type ProviderStateKey = keyof typeof SETTLEMENT_PROVIDER_STATE_TOOLTIPS

const PROVIDER_STATE_LABEL: Record<ProviderStateKey, string> = {
  settled: 'received · your wallet',
  outcome_not_reported: 'outcome not reported',
  terms_only: 'terms only',
  unmatched_settlement: 'payment names no invoice'
}

const PROVIDER_STATE_TONE: Record<ProviderStateKey, 'good' | 'warn' | 'bad' | 'muted'> = {
  settled: 'good',
  outcome_not_reported: 'warn',
  terms_only: 'muted',
  unmatched_settlement: 'bad'
}

export type ProviderSettlementView = {
  stateKey: ProviderStateKey | 'unrecognised'
  label: string
  tooltip: string
  tone: 'good' | 'warn' | 'bad' | 'muted'
  /** Who paid: the node that requested the exchange, by its id. When the row
   *  records no counterparty, it says so rather than guessing. */
  whoPaid: string
  /** The delivered-token watermark this node recorded, or `null`. */
  delivered: string | null
  termsNote: string | null
}

/** The face of this node's own book as the provider of a paid exchange, or
 *  `null` when it has none. */
export function providerSettlementView(
  book: PayerBook | null | undefined,
  requester: string | null | undefined
): ProviderSettlementView | null {
  if (!book) return null
  const asked =
    book.state === 'terms_only' ? 'terms accepted by' : walletPayments(book).length > 0 ? 'paid by' : 'invoiced to'
  const unnamed = asked === 'paid by' ? 'payer not recorded' : 'requester not recorded'
  const whoPaid = requester ? `${asked} ${shortId(requester)}` : unnamed
  const delivered =
    typeof book.delivered_tokens === 'number' ? `${book.delivered_tokens} tokens delivered, as you recorded` : null
  const termsNote = book.terms_digests.length > 1 ? 'these payment records name different terms' : null
  if (!Object.hasOwn(PROVIDER_STATE_LABEL, book.state)) {
    return {
      stateKey: 'unrecognised',
      label: book.state,
      tooltip: 'A payment state this page does not recognise, shown as recorded.',
      tone: 'muted',
      whoPaid,
      delivered,
      termsNote
    }
  }
  const state = book.state as ProviderStateKey
  return {
    stateKey: state,
    label: PROVIDER_STATE_LABEL[state],
    tooltip: SETTLEMENT_PROVIDER_STATE_TOOLTIPS[state],
    tone: PROVIDER_STATE_TONE[state],
    whoPaid,
    delivered,
    termsNote
  }
}

/** The amount line of one entry. A `terms_accepted` amount is the payer node's
 *  daily spending limit when it accepted (or a lower cap), not this request's
 *  price (Sherlock, #503), and a provider's own `terms_accepted` states no
 *  limit, so it shows no amount. A usage phase's amount is a placeholder. */
function entryAmountText(
  entry: { phase: string; amount_msat?: number | null },
  perspective: 'payer' | 'provider'
): string | null {
  if (typeof entry.amount_msat !== 'number') return null
  if (entry.phase === 'terms_accepted') {
    return perspective === 'payer'
      ? `your node's overall spending limit then: ${msatText(entry.amount_msat)} (not what this request cost)`
      : null
  }
  return USAGE_PHASES.has(entry.phase) ? null : `recorded ${entry.amount_msat} msat`
}

/** Phases whose `amount_msat` is a placeholder next to token counts. */
const USAGE_PHASES: ReadonlySet<string> = new Set(['delivered', 'billed_usage'])

const PHASE_LABEL: Record<string, string> = {
  terms_accepted: 'Terms accepted',
  input_invoice_issued: 'Invoice for the request',
  input_settlement_observed: 'Request invoice paid',
  output_invoice_issued: 'Invoice for the answer',
  output_settlement_observed: 'Answer invoice paid',
  final_accounted: 'Final amount',
  delivered: 'Delivered',
  billed_usage: 'Billed tokens'
}

const SOURCE_LABEL: Record<keyof typeof SETTLEMENT_SOURCE_TOOLTIPS, string> = {
  payer_asserted: 'you recorded',
  provider_asserted: 'they stated',
  wallet_reported: 'your wallet reported'
}

/** On this node's own provider book, "they" and "you" swap for what each
 *  side asserted. */
const PROVIDER_SOURCE_LABEL: Record<keyof typeof SETTLEMENT_SOURCE_TOOLTIPS, string> = {
  payer_asserted: 'they recorded',
  provider_asserted: 'you stated',
  wallet_reported: 'your wallet reported'
}

export type SettlementEntryView = {
  key: string
  phase: string
  sourceKey: keyof typeof SETTLEMENT_SOURCE_TOOLTIPS | null
  sourceLabel: string
  sourceTooltip: string
  /** The recorded amount, as recorded -- `null` when the record carries none. */
  amount: string | null
  paymentHash: string | null
  /** Said when a payment step carries no payment reference to match on. */
  referenceNote: string | null
  /** The wallet's credited amount and fee, and a delivered watermark, as
   *  recorded -- `null` when the record carries none. */
  walletNote: string | null
  timestamp: string | null
}

/** The wallet's own numbers on a step: what it credited, and what routing
 *  the payment took from the payer (paid on top) or the provider (deducted). */
function walletNote(entry: SettlementEntry, perspective: 'payer' | 'provider'): string | null {
  const parts: string[] = []
  if (typeof entry.credited_msat === 'number') parts.push(`credited ${entry.credited_msat} msat`)
  if (typeof entry.fee_msat === 'number')
    parts.push(perspective === 'provider' ? `${entry.fee_msat} msat deducted` : `${entry.fee_msat} msat to route it`)
  if (typeof entry.tokens === 'number') parts.push(`${entry.tokens} tokens`)
  return parts.length > 0 ? parts.join(' · ') : null
}

function isSourceKey(source: string | null): source is keyof typeof SETTLEMENT_SOURCE_TOOLTIPS {
  return source !== null && Object.hasOwn(SOURCE_LABEL, source)
}

export function settlementEntryViews(
  entries: readonly SettlementEntry[],
  perspective: 'payer' | 'provider' = 'payer',
  /** The book's latest billed counts; an entry carries none of its own. */
  billedUsage: unknown = null
): SettlementEntryView[] {
  const labels = perspective === 'provider' ? PROVIDER_SOURCE_LABEL : SOURCE_LABEL
  const tooltips = perspective === 'provider' ? SETTLEMENT_PROVIDER_SOURCE_TOOLTIPS : SETTLEMENT_SOURCE_TOOLTIPS
  const billed = billedTokenText(billedUsage)
  const latestBilled = entries.map((entry) => entry.phase).lastIndexOf('billed_usage')
  return entries.map((entry, index) => {
    const source = typeof entry.source === 'string' ? entry.source : null
    const known = isSourceKey(source)
    return {
      key: entry.capsule_id ?? `${entry.phase}-${index}`,
      phase: PHASE_LABEL[entry.phase] ?? entry.phase,
      sourceKey: known ? source : null,
      sourceLabel: known ? labels[source] : (source ?? 'source not recorded'),
      sourceTooltip: known ? tooltips[source] : 'Who stated this value was not recorded.',
      // A `delivered` record is a token watermark and a `billed_usage` record
      // the seller's billed counts: the host requires an `amount_msat` on
      // every phase, and theirs is a placeholder, not an amount anyone
      // recorded (`settlement_channel.rs` ties it to `tokens` / the counts).
      amount: index === latestBilled && billed ? `latest counts: ${billed}` : entryAmountText(entry, perspective),
      paymentHash: entry.payment_hash,
      referenceNote:
        entry.payment_hash === null && entry.phase.endsWith('_settlement_observed')
          ? 'no payment reference recorded'
          : null,
      walletNote: walletNote(entry, perspective),
      timestamp: entry.timestamp
    }
  })
}

/** The Peers line: counts of this peer's paid exchanges, never amounts or a
 *  rate. The provider's own book is named as not available, never counted as
 *  zero. `null` when the peer has no paid exchange on record. */
export function peerSettlementText(counts: PeerSettlementCounts | undefined): string | null {
  if (!counts || counts.paid_exchanges === 0) return null
  const parts = [`${counts.paid_exchanges} invoiced`, `${counts.settled_payer_observed} paid by your wallet`]
  if (counts.no_settlement_seen > 0) parts.push(`${counts.no_settlement_seen} with an unmatched invoice`)
  if ((counts.outcome_not_reported ?? 0) > 0) parts.push(`${counts.outcome_not_reported} outcome not reported`)
  parts.push(PROVIDER_BOOK_NOT_AVAILABLE_TEXT)
  return parts.join(' · ')
}

export type SettlementCloseCounts = {
  exchanges: number
  closed: number
  paid: number
  /** Rows that read "settled · your wallet". */
  settled: number
  /** Rows that read "settled · your wallet · no reference". */
  settledWithoutReference: number
  /** Paid books the wallet reported at least one payment on, settled or not: a deposit paid and the final invoice still open counts. */
  walletPaid: number
  /** Served rows the wallet received a payment on, each request once (#386). */
  received: number
  /** What the wallet credited across those rows, msat. */
  earnedMsat: number
}

/** The Close card's counts over the pane's rows: CLOSED through the predicate
 *  passed in (Integrity passes the one its "Saved as confirmed" tile
 *  uses), paid and settled from each row's payer-book state, read through the
 *  row's own face so the card and the rows can never disagree. A row whose
 *  terms were accepted with no invoice is not paid. A book the host
 *  attaches to two rows (one exchange id on both) is counted once. */
export function settlementCloseCounts(
  rows: readonly PaneCRow[],
  isClosed: (row: PaneCRow) => boolean
): SettlementCloseCounts {
  let closed = 0
  let paid = 0
  let settled = 0
  let settledWithoutReference = 0
  let walletPaid = 0
  let received = 0
  let earnedMsat = 0
  const counted = new Set<string>()
  const countedReceived = new Set<string>()
  for (const row of rows) {
    if (isClosed(row)) closed += 1
    const served = row.provider_settlement
    if (served && walletReceivedPayments(served).length > 0) {
      const key = bookKey(served, row)
      if (!countedReceived.has(key)) {
        countedReceived.add(key)
        received += 1
        earnedMsat += walletReceivedMsat(served)
      }
    }
    const view = settlementRowView(row.settlement)
    if (view?.chip !== 'paid') continue
    const book = bookKey(row.settlement as PayerBook, row)
    if (counted.has(book)) continue
    counted.add(book)
    paid += 1
    if (
      view.stateKey === 'settled' ||
      view.stateKey === 'settled_without_reference' ||
      walletPayments(row.settlement as PayerBook).length > 0
    )
      walletPaid += 1
    if (view.stateKey === 'settled') settled += 1
    if (view.stateKey === 'settled_without_reference') settledWithoutReference += 1
  }
  return { exchanges: rows.length, closed, paid, settled, settledWithoutReference, walletPaid, received, earnedMsat }
}

/** The Close card's payment line, in the rows' own words. Payments off says
 *  so; unknown says so; neither ever reads as "0 settled". */
function receivedText(n: number): string {
  return `${n} ${n === 1 ? 'payment' : 'payments'} received by your wallet`
}

export function settlementCloseLine(counts: SettlementCloseCounts, payments: PaymentsPresence | undefined): string {
  if (payments === 'off' && counts.paid === 0 && counts.received === 0) return 'Payments: off on this node.'
  if (payments !== 'on' && counts.paid === 0 && counts.received === 0) return 'Payments: not known for this node.'
  // A node that only served: what its wallet received, as the rows say it.
  if (counts.paid === 0) return `${receivedText(counts.received)} · ${msatText(counts.earnedMsat)}`
  // A payment with no reference to match on was still made by the wallet.
  const parts = [`${counts.paid} invoiced`, `${counts.walletPaid} paid by your wallet`]
  if (counts.settledWithoutReference > 0) parts.push(`${counts.settledWithoutReference} settled · no reference`)
  if (counts.received > 0) parts.push(receivedText(counts.received), msatText(counts.earnedMsat))
  else parts.push(PROVIDER_BOOK_NOT_AVAILABLE_TEXT)
  return parts.join(' · ')
}

/** Settlement records the host could not join to any row -- by an exchange
 *  id no row carries, or with no exchange id at all -- are still records this
 *  node holds; they are counted, never dropped. */
/** What the wallet credited on requests no row lists (their record was never
 *  sealed, or is not yet). */
export function unlistedReceivedMsat(books: readonly PayerBook[] | undefined): number {
  return (books ?? []).reduce((acc, book) => acc + walletReceivedMsat(book), 0)
}

/** Sherlock2's line for that money (#540), in msat only. */
export function unlistedReceivedText(msat: number): string {
  return `${msatText(msat)} received that no request lists.`
}

/** This node's own records as the provider of a paid exchange. They are its
 *  book, not the payer's, so they are counted and never shown in a payer row. */
export function providerSettlementText(count: number | undefined): string | null {
  if (!count) return null
  return `${count} payment record${count === 1 ? '' : 's'} kept as the provider.`
}

export function unjoinedSettlementText(ids: readonly string[] | undefined, missingExchangeId = 0): string | null {
  const count = (ids?.length ?? 0) + missingExchangeId
  if (count === 0) return null
  return `${count} payment record${count === 1 ? '' : 's'} not matched to a request here.`
}
