// "Save receipt page" on an Exchanges row (Mesh-LLM/capsules-plugin#96,
// Steven's 10-29 ruling, item 1): this exchange's receipt as one .html page
// for an outside party, carrying the bundle the node served and checking it
// when it opens (`saved-pages.ts`). The page, not this button, checks the
// bundle. Fetching can make the node sign a checkpoint, so it runs on a click.
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { fetchReceipt } from '@/features/capsules/api/receiptClient'
import { walletMoved } from '@/features/capsules/lib/settlement-view'
import { saveTextFile } from '@/features/capsules/lib/exchange-export'
import { NO_PAYMENT_NOTED_WHY, receiptRequest, refusalView } from '@/features/capsules/lib/receipt-view'
import {
  NO_PAID_DEAL_WHY,
  UNNAMED_DEAL_WHY,
  UNNAMED_INVOICE_WHY,
  receiptPage,
  requestName,
  findAgain,
  type ReceiptSource
} from '@/features/capsules/lib/saved-pages'

/** The sentence under the button: what the page is, for whom. */
export const RECEIPT_PAGE_SENTENCE =
  'A page for anyone: this node’s receipt for this request. It checks itself when opened, offline, no account needed, and holds the receipt’s bytes unchanged. If this request has no receipt, the page says so and holds no evidence. Not included: the text, or proof the answer was right.'

/** An invoice was issued on this row, on either side: the node has a payment
 *  record for it even when the row cannot name it. */
function invoiced(row: PaneCRow): boolean {
  return [row.settlement, row.provider_settlement].some((book) => book != null && book.state !== 'terms_only')
}

/** Whether a row offers the page at all (#809): not one the dashboard already
 *  knows has no receipt, naming no record and showing no payment moved. A row
 *  that only learns it on saving (the node refuses) still saves the page that
 *  says so. */
export function receiptPageOffered(row: PaneCRow): boolean {
  return receiptRequest(row) !== null || walletMoved(row)
}

async function receiptSource(row: PaneCRow): Promise<ReceiptSource> {
  const request = receiptRequest(row)
  if (!request) {
    // A wallet payment can have no invoice record (no payment hash): the row
    // then reads terms only, and is not one that shows no payment.
    if (!invoiced(row) && !walletMoved(row)) return { kind: 'no_record', why: NO_PAID_DEAL_WHY }
    return { kind: 'no_receipt_yet', why: walletMoved(row) ? UNNAMED_DEAL_WHY : UNNAMED_INVOICE_WHY }
  }
  const fetched = await fetchReceipt(request)
  if (fetched.kind === 'unavailable') throw new Error(fetched.message)
  if (fetched.kind === 'bundle') return fetched
  // The wallet reported the payment this route says no record of: say the
  // deal's receipt is not named here, never that nothing was received.
  if (walletMoved(row) && fetched.why === NO_PAYMENT_NOTED_WHY) return { kind: 'no_receipt_yet', why: UNNAMED_DEAL_WHY }
  return refusalView(fetched.why)
}

export function SaveReceiptPage({ row, exchangeKey }: { row: PaneCRow; exchangeKey: string }) {
  const [saving, setSaving] = useState(false)
  const [note, setNote] = useState<string | null>(null)

  async function save() {
    setSaving(true)
    setNote(null)
    try {
      const savedAt = new Date().toISOString().replace(/\.\d+Z$/, 'Z')
      const page = receiptPage(await receiptSource(row), exchangeKey, savedAt, requestName(row), findAgain(row))
      if (!saveTextFile(page.fileName, page.html, 'text/html')) setNote('This browser could not save the page.')
    } catch (error) {
      setNote(`Could not save the page: ${error instanceof Error ? error.message : 'this node did not answer'}.`)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button
        className="ui-control h-7 gap-1 rounded-[var(--radius)] px-2 text-[length:var(--density-type-caption)]"
        disabled={saving}
        onClick={() => void save()}
        size="sm"
        type="button"
        variant="outline"
      >
        Save receipt page
      </Button>
      {note ? (
        <span className="text-xs text-fg-faint" role="status">
          {note}
        </span>
      ) : null}
    </div>
  )
}
