// The Exchanges table's "Export view" (a CSV of the current table, exactly
// what's on screen), Integrity's range-wide evidence file, and the file-save
// helper. A row's evidence for an outside party is its receipt page
// (`SaveReceiptPage.tsx`, Mesh-LLM/capsules-plugin#96), not a dump of the row.
import type { PaneAJson } from '@/features/capsules/api/sidecarTypes'
import { describeRecordKeys, mlDsaRowsWithoutKey, recordAlgorithmLabel, type RecordKey } from '@/features/capsules/lib/producer-signature'
import { roleText, type ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'

const CSV_COLUMNS = ['Time', 'Exchange ID', 'Counterparty', 'Your role', 'Confirmed'] as const

/** Quoted where CSV needs it, and never read as a formula: a counterparty's
 *  name is what their node reports about itself, so a leading `=`, `+`, `-` or
 *  `@` (full-width forms too) gets a `'` that keeps a spreadsheet from running it. */
function csvCell(value: string): string {
  const text = /^[=+\-@＝＋－＠\t\r]/.test(value) ? `'${value}` : value
  if (!/[",\n\r]/.test(text)) return text
  return `"${text.replace(/"/g, '""')}"`
}

export function exchangeRowsToCsv(
  rows: readonly ExchangeLedgerRow[],
  /** The other side as the row on screen names it (`null` when none is known). */
  counterpartyName: (row: ExchangeLedgerRow) => string | null
): string {
  const lines = [CSV_COLUMNS.join(',')]
  for (const row of rows) {
    lines.push(
      [
        row.timestamp ?? '',
        row.exchangeKey,
        counterpartyName(row) ?? '',
        roleText(row.roleTag),
        row.confirmed
          ? 'confirmed'
          : row.roleTag === 'FAILED'
            ? 'failed'
            : row.localOnly
              ? 'this node only'
              : 'not yet confirmed'
      ]
        .map(csvCell)
        .join(',')
    )
  }
  return `${lines.join('\n')}\n`
}

/** Integrity's own "Save evidence file" (
 *  ledger-ux-from-the-user §7) -- covers the RANGE, not one exchange: this
 *  node's sealed chain plus the pane-a card facts (checkpoint/witnesses/
 *  continuity/owner) that back the registration copy and once-per-node
 *  facts rendered on the Integrity section. */
export function integrityEvidenceBundle(
  sealedRows: PaneAJson['rows'],
  card: PaneAJson['card'],
  /** A field left out says "not known", never "none": `[]` is written only for keys the node gave and reported empty. */
  keys: { mlDsaKeys?: readonly string[]; recordKeys?: readonly RecordKey[] } = {}
): string {
  return `${JSON.stringify(
    {
      schema: 'mesh-ledger-integrity-evidence/1',
      sealed: sealedRows,
      card: card ?? null,
      // This node's ML-DSA public keys (the `/ledger` `ml_dsa_keys` array, hex)
      // and, per key, the thumbprints a record's `key_id` names it by, so an
      // ML-DSA row in this file checks without this app.
      ...(keys.mlDsaKeys ? { ml_dsa_keys: keys.mlDsaKeys } : {}),
      ...(keys.recordKeys ? { record_keys: keys.recordKeys } : {})
    },
    null,
    2
  )}\n`
}

/** What the page knows of this node's ML-DSA keys when a file is asked for. */
export type EvidenceKeysState = { status: 'pending' | 'error' } | { status: 'ready'; mlDsaKeys: readonly string[] }

export type EvidenceFile = { ok: true; text: string } | { ok: false; message: string }

/** The evidence file, or why it is not written: never a file whose ML-DSA rows
 *  have no key to check them under (keys not loaded yet or not served, no
 *  thumbprint computable here, or a row's `key_id` that none of the node's keys
 *  carries). A file with no ML-DSA rows is unaffected by the keys. */
export async function buildIntegrityEvidenceFile(
  sealedRows: PaneAJson['rows'],
  card: PaneAJson['card'],
  keys: EvidenceKeysState
): Promise<EvidenceFile> {
  const hasMlDsaRows = sealedRows.some((row) => recordAlgorithmLabel(row.record)?.startsWith('ML-DSA'))
  if (keys.status !== 'ready') {
    if (!hasMlDsaRows) return { ok: true, text: integrityEvidenceBundle(sealedRows, card) }
    return {
      ok: false,
      message:
        keys.status === 'pending'
          ? 'The evidence file was not saved: this node’s keys are still loading, and some records need them. Try again in a moment.'
          : 'The evidence file was not saved: this node’s keys could not be read, and some records need them.'
    }
  }
  // A digest that fails (no WebCrypto, a rejected call) is the same as no digest here.
  const recordKeys = await describeRecordKeys(keys.mlDsaKeys).catch(() => undefined)
  if (recordKeys === undefined) {
    if (!hasMlDsaRows) return { ok: true, text: integrityEvidenceBundle(sealedRows, card, { mlDsaKeys: keys.mlDsaKeys }) }
    return { ok: false, message: 'The evidence file was not saved: this browser could not work out the key ids.' }
  }
  const missing = await mlDsaRowsWithoutKey(
    sealedRows.map((row) => row.record as Record<string, unknown>),
    keys.mlDsaKeys
  ).catch(() => undefined)
  if (missing === undefined) {
    return { ok: false, message: 'The evidence file was not saved: this browser could not work out the key ids.' }
  }
  if (missing > 0) {
    return {
      ok: false,
      message: `The evidence file was not saved: ${missing} ML-DSA signed record${missing === 1 ? '' : 's'} could not be tied to one key this node holds, so the file would not be enough to check ${missing === 1 ? 'it' : 'them'}.`
    }
  }
  return { ok: true, text: integrityEvidenceBundle(sealedRows, card, { mlDsaKeys: keys.mlDsaKeys, recordKeys }) }
}

export function saveTextFile(fileName: string, content: string, mediaType: string): boolean {
  if (
    typeof document === 'undefined' ||
    typeof URL === 'undefined' ||
    typeof URL.createObjectURL !== 'function' ||
    typeof URL.revokeObjectURL !== 'function'
  ) {
    return false
  }
  const url = URL.createObjectURL(new Blob([content], { type: mediaType }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = fileName
  anchor.rel = 'noopener'
  anchor.hidden = true
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
  return true
}
