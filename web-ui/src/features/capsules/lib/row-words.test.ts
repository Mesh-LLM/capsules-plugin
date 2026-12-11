// What a Mesh page calls a row (#504): "Payment" only when a wallet reported
// money moving for it, "Request" otherwise, and never "exchange" or "deal".
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import type { PayerBook } from '@/features/capsules/api/sidecarTypes'
import { rowNoun, settlementRowView } from '@/features/capsules/lib/settlement-view'

const book = (state: string, entries: object[]) =>
  ({ state, entries, terms_digests: [], matched_by_segment_only: false }) as unknown as PayerBook

const walletPaid = book('settled', [
  { source: 'wallet_reported', phase: 'input_settlement_observed', amount_msat: 1000, segment: 0 }
])
const invoicedOnly = book('outcome_not_reported', [{ source: 'host', phase: 'input_invoice_observed', amount_msat: 1000 }])
const termsOnly = book('terms_only', [])

describe('rowNoun', () => {
  it.each([
    ['the wallet paid', { settlement: walletPaid }, false, 'Payment'],
    ['the wallet received, as provider', { provider_settlement: walletPaid }, false, 'Payment'],
    ['invoiced, no payment reported', { settlement: invoicedOnly }, false, 'Request'],
    ['invoiced as provider, nothing received', { provider_settlement: invoicedOnly }, false, 'Request'],
    ['terms only', { settlement: termsOnly }, false, 'Request'],
    ['free', {}, false, 'Request'],
    ['failed, though the wallet paid', { settlement: walletPaid }, true, 'Request']
  ])('%s', (_name, row, failed, title) => {
    expect(rowNoun(row, failed)).toEqual({ title, lower: title.toLowerCase() })
  })

  it("says the wallet's payment in the pack's words", () => {
    expect(settlementRowView(walletPaid)?.walletPaid).toBe('your wallet made this payment: 1,000 msat')
  })
})

/** Strings that name something other than a row, or are drawn on a receipt page. */
const NOT_A_ROW: Record<string, readonly string[]> = {
  // The saved receipt page, which #504 leaves alone.
  'lib/saved-pages.ts': ['This node’s own receipt for exchange ', 'Receipt for one exchange'],
  // The node's own error text, matched as sent.
  'lib/receipt-view.ts': ['this node holds no deal for that exchange', 'this node holds no single served record for that exchange'],
  // Protocol terms of a split stage record.
  'lib/split-stage.ts': [
    'stage-exchange fields here',
    'a stage-exchange record carries no hop fields or tokens',
    "stage 1's exchange carries the coordinator's downstream",
    "only stage 1's exchange carries the coordinator's downstream"
  ],
  // A record field, and CSV headers.
  'lib/security-checks-view.ts': ['exchange id'],
  'lib/exchange-export.ts': ['Exchange ID'],
  'lib/peer-export.ts': ['Exchanges'],
  // The verb.
  'components/DeclareBreakDialog.tsx': ['Other nodes you exchange with will be able to see that you declared a break here.']
}

const ROW_WORD = /\b(exchanges?|deals?)\b/i
const root = join(__dirname, '..')

/** Every piece of prose a source file can put on the page: string and template
 *  literals and JSX text that hold a space, or are the bare word. */
function prose(path: string): string[] {
  const source = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
  const found: string[] = []
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return
    if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node) || ts.isJsxText(node)) {
      const text = node.text.replace(/\s+/g, ' ').trim()
      if (ROW_WORD.test(text) && (text.includes(' ') || /^(Exchanges?|Deals?)$/.test(text))) found.push(text)
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return found
}

describe('the page never calls a row an exchange or a deal', () => {
  it('in any source string under features/capsules', () => {
    const files = readdirSync(root, { recursive: true, encoding: 'utf8' }).filter(
      (name) => /\.tsx?$/.test(name) && !/\.test\.|harness|fixture|__/i.test(name)
    )
    expect(files.length).toBeGreaterThan(50)
    const bad = files.flatMap((name) => {
      const path = join(root, name)
      const key = relative(root, path)
      return prose(path)
        .filter((text) => !(NOT_A_ROW[key] ?? []).some((allowed) => allowed.trim() === text))
        .map((text) => `${key}: ${text}`)
    })
    expect(bad).toEqual([])
  })
})
