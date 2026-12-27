// The receipt page the plugin's `capsules receipt` command writes comes from
// two templates this build generates from `saved-pages.ts` (one source for the
// page's shell and its inlined checker), plus three golden pages that the
// Rust tests fill the same inputs into and compare byte for byte. A change to
// the shell or the checker fails here until the committed copies are rewritten:
//
//   UPDATE_RECEIPT_TEMPLATES=1 pnpm vitest run src/features/capsules/lib/receipt-templates.test.ts
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  NO_PAID_DEAL_WHY,
  RECEIPT_TEMPLATE_SLOTS,
  receiptPage,
  receiptPageTemplate
} from '@/features/capsules/lib/saved-pages'

const crate = path.resolve(process.cwd(), '../crates/evidence-plugin')
const rewrite = process.env.UPDATE_RECEIPT_TEMPLATES === '1'

/** The committed file, rewritten first when asked to. */
function committed(file: string, expected: string): string {
  const where = path.join(crate, file)
  if (rewrite) writeFileSync(where, expected)
  return readFileSync(where, 'utf8')
}

/** The inputs the golden pages are cut from; the Rust test uses the same. */
export const GOLDEN = {
  exchangeKey: 'ex-1',
  request: 'request 5371a06b',
  savedAt: '2026-10-29T18:00:00Z',
  bundleFile: 'src/features/capsules/lib/receipt-fixtures/mesh-payer-deal.bundle.json',
  // A <, & and " in a reason: the note page escapes what the node said.
  noReceiptYetWhy: 'the deal has no report yet <b>&"'
}

describe('the receipt templates the terminal command embeds', () => {
  it('are the shells saved-pages.ts builds, with the three slots open', () => {
    for (const [kind, file] of [
      ['receipt', 'src/receipt-page.template.html'],
      ['receipt-note', 'src/receipt-note-page.template.html']
    ] as const) {
      const template = receiptPageTemplate(kind)
      for (const slot of Object.values(RECEIPT_TEMPLATE_SLOTS)) expect(template).toContain(slot)
      expect(committed(file, template)).toBe(template)
    }
  })

  // #799: a 64-hex id outside `code` must wrap on a phone.
  it('let long words wrap anywhere on the page', () => {
    for (const file of ['src/receipt-page.template.html', 'src/receipt-note-page.template.html']) {
      expect(readFileSync(path.join(crate, file), 'utf8')).toMatch(/body\{[^}]*overflow-wrap:anywhere/)
    }
  })

  it('inline the production checker for a bundle and none for a note', () => {
    expect(receiptPageTemplate('receipt')).toContain('<script>')
    expect(receiptPageTemplate('receipt').length).toBeGreaterThan(receiptPageTemplate('receipt-note').length)
  })
})

describe('the golden receipt pages', () => {
  const bundleText = readFileSync(path.resolve(process.cwd(), GOLDEN.bundleFile), 'utf8')
  const pages = {
    'receipt.golden.html': receiptPage({ kind: 'bundle', bundleText }, GOLDEN.exchangeKey, GOLDEN.savedAt, GOLDEN.request),
    'no_record.golden.html': receiptPage(
      { kind: 'no_record', why: NO_PAID_DEAL_WHY },
      GOLDEN.exchangeKey,
      GOLDEN.savedAt,
      GOLDEN.request
    ),
    'no_receipt_yet.golden.html': receiptPage(
      { kind: 'no_receipt_yet', why: GOLDEN.noReceiptYetWhy },
      GOLDEN.exchangeKey,
      GOLDEN.savedAt,
      GOLDEN.request
    )
  }

  for (const [name, page] of Object.entries(pages)) {
    it(`${name} is the page the web view saves for the same inputs`, () => {
      expect(page.fileName).toBe('mesh-receipt-ex-1-20261029T180000.html')
      // The receipt page inlines the whole checker (over a megabyte), so its
      // golden is the page's SHA-256; the two note pages are kept whole.
      if (name === 'receipt.golden.html') {
        const digest = `${createHash('sha256').update(page.html).digest('hex')}\n`
        expect(committed('tests/fixtures/receipt-pages/receipt.golden.sha256', digest)).toBe(digest)
      } else {
        expect(committed(`tests/fixtures/receipt-pages/${name}`, page.html)).toBe(page.html)
      }
    })
  }
})

describe('the receipt file name', () => {
  it('replaces each UTF-16 unit outside A-Za-z0-9_- and keeps 64 (the Rust command does the same)', () => {
    expect(receiptPage({ kind: 'no_record', why: 'x' }, 'ex-😀-12', GOLDEN.savedAt, GOLDEN.request).fileName).toBe(
      'mesh-receipt-ex----12-20261029T180000.html'
    )
    expect(receiptPage({ kind: 'no_record', why: 'x' }, 'a'.repeat(70), GOLDEN.savedAt, GOLDEN.request).fileName).toBe(
      `mesh-receipt-${'a'.repeat(64)}-20261029T180000.html`
    )
  })
})
