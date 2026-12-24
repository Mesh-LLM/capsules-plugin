// The receipt on an Exchanges row (Mesh-LLM/capsules-plugin#96, #134): the
// owner's own receipt bundle for a paid exchange, fetched from this node on a
// click (the node may sign a checkpoint to serve it), checked in this browser
// by the agent-action-capsule runtime, and placed in one of three cases.
// Read-only: no score, no amount, nothing beyond what the runtime verified.
import { receiptState } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, type PaneViews } from '@/features/capsules/components/ViewerTree'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { fetchReceipt } from '@/features/capsules/api/receiptClient'
import { saveTextFile } from '@/features/capsules/lib/exchange-export'
import { walletMoved } from '@/features/capsules/lib/settlement-view'
import {
  NO_PAYMENT_NOTED_WHY,
  RECEIPT_NOT_YET,
  paidNoReceiptLine,
  receiptLabel,
  receiptLines,
  receiptRequest,
  receiptView,
  type ReceiptView,
  rowReason
} from '@/features/capsules/lib/receipt-view'

type State = { phase: 'idle' } | { phase: 'checking' } | { phase: 'done'; view: ReceiptView }

const BUTTON_CLASS = 'ui-control h-7 w-fit gap-1 rounded-[var(--radius)] px-2 text-[length:var(--density-type-caption)]'

/** Hand the owner their own bundle as a file, the bytes the node served, to
 *  check it with a full verifier (the offline viewer). A click, a local Blob,
 *  nothing sent. */
function saveBundle(bundleText: string): void {
  saveTextFile('receipt-bundle.json', bundleText, 'application/json')
}

const VIEWS: PaneViews = {
  'receipt-label': styled('text-foreground'),
  'receipt-line': styled('text-fg-dim')
}

export function ReceiptPanel({ row }: { row: PaneCRow }) {
  const request = receiptRequest(row)
  const [state, setState] = useState<State>({ phase: 'idle' })
  if (!request) return null

  async function check() {
    if (!request) return
    setState({ phase: 'checking' })
    try {
      setState({ phase: 'done', view: await receiptView(await fetchReceipt(request)) })
    } catch (error) {
      setState({
        phase: 'done',
        view: { kind: 'error', message: error instanceof Error ? error.message : String(error) }
      })
    }
  }

  const view = state.phase === 'done' ? state.view : null
  // A row the wallet reports a payment for never reads "no record" (#387):
  // the payment is a fact the row already shows, so say what is held instead.
  const paidWithoutRecord =
    walletMoved(row) &&
    (view?.kind === 'no_record' || (view?.kind === 'no_receipt_yet' && view.why === NO_PAYMENT_NOTED_WHY))
  const label = view && !paidWithoutRecord ? receiptLabel(view) : null
  // The viewer's lines for the view (capsule-viewer's receipt words): for a
  // checked receipt the label line is drawn apart, then the rest.
  const lines = view ? receiptLines(view) : null
  const stateLines: { case: string | null; text: string | readonly string[] }[] = []
  if (view?.kind === 'checked') stateLines.push({ case: null, text: lines?.lines.slice(1).join(' ') ?? '' })
  if (paidWithoutRecord && (view?.kind === 'no_record' || view?.kind === 'no_receipt_yet'))
    stateLines.push({
      case: 'paid-no-record',
      text: paidNoReceiptLine(request.side, view.why === NO_PAYMENT_NOTED_WHY ? null : rowReason(view.why))
    })
  if (view?.kind === 'no_record' && !paidWithoutRecord) stateLines.push({ case: null, text: rowReason(view.why) })
  if (view?.kind === 'no_receipt_yet' && !paidWithoutRecord)
    stateLines.push({ case: 'no-receipt-yet', text: [RECEIPT_NOT_YET, ' ', rowReason(view.why)] })
  if (view?.kind === 'cannot_check' || view?.kind === 'not_drawn' || view?.kind === 'did_not_verify')
    stateLines.push({ case: view.kind.replace(/_/g, '-'), text: lines?.lines.join(' ') ?? '' })
  if (view?.kind === 'error')
    stateLines.push({ case: 'error', text: ['The receipt could not be loaded here: ', view.message] })
  return (
    <div
      aria-label="receipt"
      className="flex flex-wrap items-center gap-2 text-xs"
      data-receipt-side={request.side}
      role="group"
    >
      {/* The button stays mounted, so focus is not lost and the owner can ask again. */}
      <Button
        className={BUTTON_CLASS}
        disabled={state.phase === 'checking'}
        onClick={() => void check()}
        size="sm"
        type="button"
        variant="outline"
      >
        {state.phase === 'idle' ? 'Check receipt' : 'Check again'}
      </Button>
      <span aria-live="polite" className="contents" role="status">
        {state.phase === 'checking' ? <span className="text-fg-dim">Checking the receipt…</span> : null}
        <ViewerTree
          node={receiptState({
            label: label ? { case: label, text: ['Receipt: ', label] } : null,
            lines: stateLines
          })}
          views={VIEWS}
        />
      </span>
      {view?.kind === 'cannot_check' || view?.kind === 'did_not_verify' || view?.kind === 'not_drawn' ? (
        <Button
          className={BUTTON_CLASS}
          onClick={() => saveBundle(view.bundleText)}
          size="sm"
          type="button"
          variant="outline"
        >
          Save bundle
        </Button>
      ) : null}
    </div>
  )
}
