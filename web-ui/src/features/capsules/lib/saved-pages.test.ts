import { webcrypto } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import {
  NO_PAID_DEAL_WHY,
  historyPage,
  receiptPage,
  findAgain, requestName,
  sealedSettlementPage
} from '@/features/capsules/lib/saved-pages'
import composedAgree from '@/features/capsules/lib/receipt-fixtures/composed-agree.bundle.json'
import producerSelected from '@/features/capsules/lib/receipt-fixtures/producer-selected.bundle.json'
// A payer's deal receipt as the plugin's own route cuts it (see ReceiptPanel.test.tsx).
import meshPayerDeal from '@/features/capsules/lib/receipt-fixtures/mesh-payer-deal.bundle.json'
// A provider's own receipt as the plugin's own route cuts it (see ReceiptPanel.test.tsx).
import meshProviderSelected from '@/features/capsules/lib/receipt-fixtures/mesh-provider-selected.bundle.json'
// A provider paid for an exchange that failed, cut by the same route (#399).
import meshProviderFailed from '@/features/capsules/lib/receipt-fixtures/mesh-provider-failed.bundle.json'
import { NOT_DRAWN_PAGE_LINES } from '@/features/capsules/lib/receipt-view'
import { embeddedBundle as embedded, openSavedPage as open, savedBytes } from '@/lib/test/open-saved-page'

const fixture = JSON.parse(
  readFileSync(path.resolve(process.cwd(), '../crates/evidence-plugin/tests/fixtures/evidence_answers_5d2d102.json'), 'utf8')
) as Record<string, Record<string, unknown>>
// The bytes a node served: the reply as the node wrote it.
const served = `${JSON.stringify(fixture.history_card)}\n`
const SAVED = '2026-10-29T18:00:00Z'
const NODE = {
  nodeKeyId: 'a'.repeat(64),
  sharing: {
    standard_history: true,
    history_segments: 'counterparties',
    record_at_completion: 'counterparty',
    adjudications: 'deliver_to_subjects',
    exchange_corroboration: false
  } as const
}

// The witness check is async and redraws the page when it finishes; under load that takes longer than any fixed sleep.
const WAIT = 20_000
const shows = (doc: Document, text: string) =>
  vi.waitFor(() => expect(doc.querySelector('main')!.textContent).toContain(text), { timeout: WAIT, interval: 50 })
/** For the tests that wait on that check: room for two waits and the page, not vitest's 5 s. */
const WITNESS_TIMEOUT = 3 * WAIT

describe('the History page, opened offline', () => {
  it('verifies the embedded answer itself, draws it through the shared view, and hands back the JSON byte for byte', async () => {
    const { html } = historyPage(served, SAVED, NODE)
    expect(Buffer.from(embedded(html)).equals(Buffer.from(served, 'utf8'))).toBe(true)
    // capsule-viewer#1539: the page names the node it was saved from, in full, so two nodes' pages tell apart.
    expect(html).toContain(`Saved from the node with signing key <code>${NODE.nodeKeyId}</code>.`)

    const { dom, requested, text } = await open(html)
    expect(dom.window.document.querySelector('.cv-history')).not.toBeNull()
    expect(text).toContain('Locked as it happened.')
    expect(text).toContain('✓ passed: Every checkpoint is signed by the key that answered')
    // The checkpoint log is one trust row, never a list of rows (#448).
    expect(text).toContain("entries in this node's log, last sealed")
    expect(dom.window.document.querySelectorAll('.cvh-row')).toHaveLength(0)
    // This page checks no witness receipt, no reply signature, no node key.
    expect(text).toContain('○ A witness time-stamped these records')
    expect(text).toContain("○ The signing key is the node's published key")
    expect(text).not.toContain('Failed')
    expect(requested).toEqual([])

    expect((await savedBytes(dom)).equals(Buffer.from(served, 'utf8'))).toBe(true)
  })

  const WITNESS_KEY = 'd54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da'
  const witnessed = () =>
    readFileSync(path.resolve(process.cwd(), '../crates/evidence-plugin/tests/fixtures/history_card_2_witnessed.json'), 'utf8')
  const apply = (doc: Document, value: string) => {
    ;(doc.getElementById('witness-list') as HTMLTextAreaElement).value = value
    ;(doc.getElementById('witness-apply') as HTMLButtonElement).click()
  }
  const witnessList = (key = WITNESS_KEY) =>
    JSON.stringify({ witnesses: [{ name: 'my witness', keys: [`302a300506032b6570032100${key}`] }] })

  it('checks the witness receipts only under witnesses the reader pastes', async () => {
    const { dom, requested, text } = await open(historyPage(witnessed(), SAVED, NODE).html)
    // No list: the receipts are not checked, and the log's row names no witness.
    expect(text).toContain('○ A witness time-stamped these records')
    expect(text).toContain('A checkpoint taken shortly before this page was saved may show as not checked yet')
    const doc = dom.window.document
    expect(doc.getElementById('result')!.textContent).not.toContain('my witness')
    apply(doc, 'not a list')
    expect(doc.getElementById('witness-note')!.textContent).toContain('not a witness list')
    apply(doc, witnessList())
    await shows(doc, '✓ passed: A witness time-stamped these records')
    expect(doc.getElementById('witness-note')!.textContent).toContain('1 witness you named')
    await shows(doc, 'my witness')
    // No directory key was given: the witness is only the name the reader gave it.
    expect(doc.querySelector('main')!.textContent).not.toContain('your directory')
    // A key that does not verify the receipt fails it, and nothing was fetched.
    apply(doc, witnessList('11'.repeat(32)))
    await shows(doc, '✗ failed: A witness time-stamped these records')
    // The other checks still read as they did.
    expect(doc.querySelector('main')!.textContent).toContain('✓ passed: Every checkpoint is signed by the key that answered')
    expect(requested).toEqual([])
  }, WITNESS_TIMEOUT)

  it('marks the directory’s own witness by its key, and keeps the mark when the page is opened again (#443)', async () => {
    const { html } = historyPage(witnessed(), SAVED, { ...NODE, ownWitnessKey: WITNESS_KEY })
    for (let opened = 0; opened < 2; opened++) {
      const doc = (await open(html)).dom.window.document
      apply(doc, witnessList())
      await shows(doc, 'a witness your directory lists as its own')
    }
    // Another key under the same name is not marked.
    const other = historyPage(witnessed(), SAVED, { ...NODE, ownWitnessKey: '22'.repeat(32) })
    const doc = (await open(other.html)).dom.window.document
    apply(doc, witnessList())
    await shows(doc, '✓ passed: A witness time-stamped these records')
    expect(doc.querySelector('main')!.textContent).not.toContain('your directory')
  }, WITNESS_TIMEOUT * 2)

  it('does not say the records are time-stamped throughout when an earlier or the last checkpoint is open (#359)', async () => {
    const reply = JSON.parse(witnessed()) as { anchor: { digest: string }; witness_receipts: { checkpoint: string }[] }
    const middle = reply.witness_receipts.filter((r) => r.checkpoint !== reply.anchor.digest)[9]!.checkpoint
    for (const dropped of [reply.anchor.digest, middle]) {
      const cut = { ...reply, witness_receipts: reply.witness_receipts.filter((r) => r.checkpoint !== dropped) }
      const doc = (await open(historyPage(`${JSON.stringify(cut)}\n`, SAVED, NODE).html)).dom.window.document
      apply(doc, witnessList())
      await shows(doc, 'witness you named')
      await vi.waitFor(() => expect(doc.querySelector('main')!.textContent).toContain('○ A witness time-stamped these records'), {
        timeout: WAIT,
        interval: 50
      })
      expect(doc.querySelector('main')!.textContent).not.toContain('✓ passed: A witness time-stamped these records')
    }
  }, WITNESS_TIMEOUT)

  it('shows what this node shares, from the settings the node reported', async () => {
    const { text } = await open(historyPage(served, SAVED, NODE).html)
    expect(text).toContain('What this node shares')
    expect(text).toContain('With anyone: the Service History, how many exchanges it served in each closed week.')
    // The viewer 0.24 says what the node's settings leave unstated (these settings omit the witnesses and the referee setting).
    expect(text).toContain("This node's settings don't say")
    expect(text).toContain("Only with the other side of an exchange, when they ask: that exchange's record.")
    const off = { ...NODE, sharing: { ...NODE.sharing, standard_history: false, history_segments: 'off' as const } }
    const { text: offText } = await open(historyPage(served, SAVED, off).html)
    // #594: the sentence says the rule once, in plain words, without the old "(off for anyone else on this node)" aside.
    expect(offText).toContain('Only with the other side of an exchange: the Service History, how many exchanges it served in each closed week.')
    expect(offText).not.toContain('off for anyone else on this node')
    expect(offText).toContain("The other side of an exchange can't ask for its record (off on this node).")
  })

  // #591: a node that names no witness reports an empty list; the page says none is named, not that the settings don't say.
  it('says no witness is named when the node reports an empty witness list', async () => {
    const none = { ...NODE, sharing: { ...NODE.sharing, witnesses: [] as string[] } }
    const { text } = await open(historyPage(served, SAVED, none).html)
    expect(text).toContain("No witnesses named in this node's settings")
    expect(text).not.toContain('which witnesses get its checkpoints')
  })

  it('refers to nothing outside itself', () => {
    const { html } = historyPage(served, SAVED, NODE)
    expect(html).not.toMatch(/(?:src|href)\s*=\s*["']?(?:https?:)?\/\//i)
    expect(html).not.toMatch(/<link\b/i)
    expect(html).not.toMatch(/<script[^>]*\ssrc=/i)
  })

  it('shows none of a bundle that does not check', async () => {
    const tampered = served.replace(/"artifact_digest":"[0-9a-f]{4}/, '"artifact_digest":"0000')
    expect(tampered).not.toBe(served)
    const { text, dom } = await open(historyPage(tampered, SAVED, NODE).html)
    expect(text).toContain('This history didn\'t verify, so this page shows none of it.')
    expect(text).toContain("✗ failed: The answer's file is the bytes its digest names")
    expect(dom.window.document.querySelectorAll('.cvh-row').length).toBe(0)
  })

  it('shows a refusal as a refusal', async () => {
    const refusal = `${JSON.stringify(fixture.refused_unknown_pin)}\n`
    const { text } = await open(historyPage(refusal, SAVED, NODE).html)
    expect(text).toContain('The node declined to answer.')
    expect(text).toContain('coverage_unsatisfiable')
    expect(text).not.toContain('every checkpoint signature checks')
  })

  it('draws nothing from the bundle as markup', async () => {
    const hostile = `${JSON.stringify({ reason: '<img src=x onerror=alert(1)>' })}\n`
    const { dom } = await open(historyPage(hostile, SAVED, NODE).html)
    expect(dom.window.document.querySelector('#result img')).toBeNull()
  })
})

const serviceFixture = readFileSync(
  path.resolve(process.cwd(), '../crates/evidence-plugin/tests/fixtures/service_history_reply.json'),
  'utf8'
)

describe('the History page of a Service History, opened offline', () => {
  it('verifies the card inside, shows the counts as the node states them, and says what it did not check', async () => {
    const { html } = historyPage(serviceFixture, SAVED, NODE)
    expect(Buffer.from(embedded(html)).equals(Buffer.from(serviceFixture, 'utf8'))).toBe(true)
    const { text, requested } = await open(html)
    expect(text).toContain('Service History: exchanges served in each closed week')
    expect(text).toContain('all models: 12')
    expect(text).toContain('model a: withheld')
    expect(text).toContain('model b: fewer than 5')
    expect(text).toContain('A witness time-stamped these records')
    expect(requested).toEqual([])
  })

  // Re-encode an edited artifact as the node would have served it, digest recomputed.
  const reserve = async (edit: (artifact: Record<string, unknown>) => void) => {
    const reply = JSON.parse(serviceFixture) as Record<string, unknown>
    const artifact = JSON.parse(Buffer.from(reply.artifact as string, 'base64url').toString('utf8')) as Record<string, unknown>
    edit(artifact)
    const { createHash } = await import('node:crypto')
    const text = JSON.stringify(artifact)
    const out = { ...reply, artifact: Buffer.from(text).toString('base64url'), artifact_digest: createHash('sha256').update(text).digest('hex') }
    return JSON.stringify(out)
  }
  const jcsOf = (v: unknown): string =>
    Array.isArray(v)
      ? `[${v.map(jcsOf).join(',')}]`
      : v && typeof v === 'object'
        ? `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${jcsOf((v as Record<string, unknown>)[k])}`).join(',')}}`
        : JSON.stringify(v)

  it('shows none of a Service History whose embedded card was changed', async () => {
    const forged = await reserve((a) => {
      ;(a.history_card as Record<string, unknown>).evidence_stream = 'another-log'
    })
    const { text } = await open(historyPage(forged, SAVED, NODE).html)
    expect(text).toContain('This history didn\'t verify, so this page shows none of it.')
    expect(text).not.toContain('all models: 12')
  })

  it('names the anchor mismatch when the card and its digest were changed together', async () => {
    const { createHash } = await import('node:crypto')
    const forged = await reserve((a) => {
      const card = a.history_card as Record<string, unknown>
      card.evidence_stream = 'another-log'
      a.history_card_digest = createHash('sha256').update(jcsOf(card)).digest('hex')
    })
    const { text } = await open(historyPage(forged, SAVED, NODE).html)
    expect(text).toContain('This history didn\'t verify, so this page shows none of it.')
    expect(text).not.toContain('all models: 12')
  })

  it('refuses an artifact that is not declared a Service History for its card', async () => {
    const forged = await reserve((a) => {
      a.declared = ['history_card']
    })
    const { text } = await open(historyPage(forged, SAVED, NODE).html)
    expect(text).toContain('This history didn\'t verify, so this page shows none of it.')
  })

  it('does not call a cell without a stated reason withheld below the floor', async () => {
    const forged = await reserve((a) => {
      const periods = (a.period_counts as { periods: { cells: Record<string, unknown>[] }[] }).periods
      delete periods[0].cells[1].suppressed
    })
    const { text } = await open(historyPage(forged, SAVED, NODE).html)
    expect(text).toContain('no count stated')
  })
})

describe('the sealed Settlement page', () => {
  it('is the page the node served, byte for byte', () => {
    const page = '<!doctype html><html><body><script type="application/json">{"a":1}</script></body></html>'
    const saved = sealedSettlementPage(page, SAVED)
    expect(saved.html).toBe(page)
    expect(saved.fileName).toBe('mesh-settlement-20261029T180000.html')
  })
})

// Bundles as the node serves them: JSON text. `provider` is the plugin's own
// provider route's bundle; `oneSided` and `both` are agent-action-capsule's
// strict vector (a producer-selected bundle) and composed/v1 vector (two
// copies that agree), which verify but which no viewer receipt module draws.
const provider = JSON.stringify(meshProviderSelected)
const oneSided = JSON.stringify(producerSelected)
const both = JSON.stringify(composedAgree)

/** WebCrypto with Ed25519 import refused, as a browser without it. */
const withoutEd25519 = {
  subtle: {
    digest: webcrypto.subtle.digest.bind(webcrypto.subtle),
    importKey: async () => {
      throw Object.assign(new Error('Ed25519 is not supported'), { name: 'NotSupportedError' })
    }
  },
  getRandomValues: webcrypto.getRandomValues.bind(webcrypto)
}

describe('the receipt page, opened offline', () => {
  it('checks the embedded receipt itself, draws the provider\'s receipt with the viewer\'s module and hands back the JSON byte for byte (#398)', async () => {
    const { html, fileName } = receiptPage({ kind: 'bundle', bundleText: provider }, 'ex-1', SAVED, 'request 5371a06b')
    expect(fileName).toBe('mesh-receipt-ex-1-20261029T180000.html')
    // A saved page's time stays UTC, with the zone said (#408).
    expect(html).toContain('Saved Oct 29, 2026, 18:00 UTC.')
    expect(Buffer.from(embedded(html)).equals(Buffer.from(provider, 'utf8'))).toBe(true)

    const { dom, requested, text } = await open(html)
    const doc = dom.window.document
    expect(doc.querySelector('#result p.warn')?.textContent).toBe("Receipt: this node's receipt only")
    expect(text).toMatch(/\d+ of 3 records in the receipt are tied to a signed checkpoint\./)
    expect(text).not.toContain('stamped by both')
    // The viewer's provider module draws it under the lines (capsule-viewer#390):
    // its own half, the amounts received and the time served, with no owner's title.
    const drawn = doc.querySelector('#result .receipt [data-module="capsuleviewer.receipt.provider/v0"]')
    expect(drawn?.querySelector('[data-provider="own-half"]')?.textContent).toContain(
      "This is this node's own record of its half of the exchange."
    )
    expect(drawn?.textContent).toContain('1,990 msat')
    expect(drawn?.textContent).toContain('Oct 30, 2026, 19:50 UTC')
    // Closure depth 0 (#679): the walk the file does not ask for is counted as not run, never as passed.
    expect(text).toContain('whether the records they link to are included, because this receipt does not follow links.')
    expect(drawn?.textContent).toContain('✓ 3 passed · 2 reported by this node · 2 not checked here')
    expect(doc.querySelector('#result .receipt h1, #result .receipt h2')).toBeNull()
    // A page for anyone: no owner's words.
    for (const owner of ['PRIVATE', 'Do not forward', 'your receipt']) expect(text).not.toContain(owner)
    expect(requested).toEqual([])
    expect((await savedBytes(dom)).equals(Buffer.from(provider, 'utf8'))).toBe(true)
  })

  it('draws a failed exchange\'s provider receipt as failed with the viewer\'s module, carrying its bundle (#399)', async () => {
    const failed = JSON.stringify(meshProviderFailed)
    const { html } = receiptPage({ kind: 'bundle', bundleText: failed }, 'ex-9', SAVED, 'request 5371a06b')
    expect(Buffer.from(embedded(html)).equals(Buffer.from(failed, 'utf8'))).toBe(true)

    const { dom, requested, text } = await open(html)
    const doc = dom.window.document
    expect(doc.querySelector('#result p.warn')?.textContent).toBe("Receipt: this node's receipt only")
    expect(text).toMatch(/\d+ of 3 records in the receipt are tied to a signed checkpoint\./)
    // The viewer's provider module draws the failed record (capsule-viewer#465):
    // not served, with the payment received listed.
    const drawn = doc.querySelector('#result .receipt [data-module="capsuleviewer.receipt.provider/v0"]')
    expect(drawn?.textContent).toContain('the exchange failed')
    expect(drawn?.textContent).toContain('It was not served.')
    expect(drawn?.textContent).toContain('1,990 msat')
    expect(requested).toEqual([])
    expect((await savedBytes(dom)).equals(Buffer.from(failed, 'utf8'))).toBe(true)
  })

  it('draws a payer\'s deal receipt with the viewer\'s receipt, its top line once and first (#376)', async () => {
    const bundleText = JSON.stringify(meshPayerDeal)
    const { dom, requested, text } = await open(receiptPage({ kind: 'bundle', bundleText }, 'ex-5', SAVED, 'request 5371a06b').html)
    const doc = dom.window.document
    expect(doc.querySelector('#result p.warn')?.textContent).toBe("Receipt: this node's receipt only")
    // The viewer's receipt is drawn under the lines, its L0 region first.
    const top = doc.querySelector('#result .receipt [data-region="L0"]')?.textContent ?? ''
    // The count, then each check in words (capsule-viewer 0.51.0, which adds the signatures).
    expect(top).toContain(
      "Checked in this browser by the page's verifier (agent-action-capsule): ✓ 3 passed · 2 not checked here."
    )
    expect(top).toContain(
      "Linked records were not followed, so this page did not check whether every record another record links to is included, No record is missing from the period shown: not checked here, Each record is in the log the checkpoint covers (verified), The log's checkpoint verifies (verified), The records' signatures verify, against keys supplied with the records: this shows the bytes are unaltered since signing, not who signed them (verified)"
    )
    expect(text.split("Checked in this browser by the page's verifier").length - 1).toBe(1)
    // actionstate#3783: the steps' records are not in the file, and no line says each was checked.
    expect(text).toContain('not carried')
    expect(text).not.toContain("each step's sealed record is checked")
    // Closure depth 0 (#679): the closure walk is not checked, and no line says it passed.
    expect(text).toContain('✓ 3 passed · 2 not checked here')
    expect(text).toContain('graph closure (not checked)')
    expect(text).not.toContain('every record another record links to is included (verified)')
    expect(text).not.toContain('Every record another record links to is included (verified)')
    // A page for anyone: the viewer's "page" carrier, not the owner's copy
    // (capsule-viewer#395, #396; Sherlock2 on #378).
    expect(text).toContain(
      "This node's own record of this exchange, saved as a page for anyone to check. It is not the other side's copy."
    )
    for (const owner of ['PRIVATE', 'Do not forward', 'Tell your agent', 'your receipt']) {
      expect(text).not.toContain(owner)
    }
    expect(text).not.toContain('did not re-check')
    // No signed field carries the Mesh payer deal's amount, so no Amount card (capsule-viewer#391).
    expect(top).not.toContain('NOT PRESENT')
    // The plugin seals every deal on rail `lightning` (deal_records.rs RAIL), so
    // the viewer says no test money: it does only when every rail is simulated.
    expect(text).not.toContain('Test money')
    expect(doc.getElementById('cv-kit-css')).not.toBeNull()
    expect(requested).toEqual([])
    expect((await savedBytes(dom)).equals(Buffer.from(bundleText, 'utf8'))).toBe(true)
  })

  it.each([
    ['a producer-selected bundle', oneSided],
    ['two agreeing copies', both]
  ])('draws no receipt for %s no receipt module draws, and says so in the not-drawn lines', async (_name, bundleText) => {
    const { dom, text } = await open(receiptPage({ kind: 'bundle', bundleText }, 'ex-6', SAVED, 'request 5371a06b').html)
    const lines = [...dom.window.document.querySelectorAll('#result p')].map((p) => p.textContent)
    expect(lines).toEqual([...NOT_DRAWN_PAGE_LINES])
    expect(dom.window.document.querySelector('#result p.muted')?.textContent).toBe(NOT_DRAWN_PAGE_LINES[0])
    expect(dom.window.document.querySelector('#result .warn, #result .bad')).toBeNull()
    expect(dom.window.document.querySelector('#result .receipt')).toBeNull()
    expect(text).not.toContain('Receipt:')    // The lines name the page's own button, as the row's do (Sherlock2 on #398).
    expect(dom.window.document.getElementById('save-json')?.textContent).toBe('Save bundle')
  })

  it('shows none of a receipt that does not check', async () => {
    const tampered = JSON.parse(oneSided)
    tampered.records[0].capsule_id = 'f'.repeat(64)
    const { text } = await open(receiptPage({ kind: 'bundle', bundleText: JSON.stringify(tampered) }, 'ex-1', SAVED, 'request 5371a06b').html)
    expect(text).toContain('the receipt did not verify: do not rely on it')
    expect(text).not.toContain('Receipt:')
    expect(text).not.toContain('tied to a signed checkpoint')
  })

  it('draws none of a deal receipt that does not check', async () => {
    const tampered = JSON.parse(JSON.stringify(meshPayerDeal))
    tampered.records[0].capsule_id = 'f'.repeat(64)
    const { dom, text } = await open(receiptPage({ kind: 'bundle', bundleText: JSON.stringify(tampered) }, 'ex-7', SAVED, 'request 5371a06b').html)
    expect(text).toContain('the receipt did not verify: do not rely on it')
    expect(dom.window.document.querySelector('#result [data-region]')).toBeNull()
  })

  it('gives no verdict in a browser that cannot check Ed25519', async () => {
    const { text } = await open(receiptPage({ kind: 'bundle', bundleText: oneSided }, 'ex-1', SAVED, 'request 5371a06b').html, {
      crypto: withoutEd25519
    })
    expect(text).toContain("this browser can't check the receipt")
    expect(text).not.toContain('Receipt:')
  })

  it('refers to nothing outside itself', () => {
    const { html } = receiptPage({ kind: 'bundle', bundleText: oneSided }, 'ex-1', SAVED, 'request 5371a06b')
    expect(html).not.toMatch(/(?:src|href)\s*=\s*["']?(?:https?:)?\/\//i)
    expect(html).not.toMatch(/<link\b/i)
    expect(html).not.toMatch(/<script[^>]*\ssrc=/i)
  })

  it('says "no record" with the reason when there is no receipt, and holds no evidence', async () => {
    const { html } = receiptPage({ kind: 'no_record', why: NO_PAID_DEAL_WHY }, 'ex-3', SAVED, 'request 5371a06b')
    const { text, dom } = await open(html)
    expect(text).toContain('Receipt: no record')
    expect(text).toContain(`Its reason: ${NO_PAID_DEAL_WHY}`)
    expect(text).toContain('This page holds no evidence from the node.')
    expect(html).not.toContain('CapsulesSavedPage=')
    // Headed and introduced as a page with no receipt (#813).
    expect(dom.window.document.querySelector('h1')?.textContent).toBe('No receipt for this exchange')
    expect(dom.window.document.querySelector('main > p.muted')?.textContent).toMatch(/^Saved from this node for request 5371a06b, /)
    expect(html).not.toContain('own receipt for')
    const note = JSON.parse((await savedBytes(dom)).toString('utf8'))
    expect(note).toEqual({ source: 'dashboard', case: 'no_record', why: NO_PAID_DEAL_WHY })
  })

  it('says "no receipt yet" with the node\'s own reason, drawn as text', async () => {
    const { dom, text } = await open(
      receiptPage({ kind: 'no_receipt_yet', why: '<img src=x onerror=alert(1)>' }, 'ex-4', SAVED, 'request 5371a06b').html
    )
    expect(text).toContain('No receipt yet')
    expect(text).toContain('Its reason: <img src=x onerror=alert(1)>')
    expect(dom.window.document.querySelector('#result img')).toBeNull()
  })

  it('names the request as the command does, with the exchange ids this node knows (#819)', () => {
    const mine = (exchange_id: string) => ({
      state: 'present',
      capsule_id: 'c',
      record: {
        model_attestation: { compute_attestation: { 'x-mesh-poc-v1': { serving_provenance: { exchange_id } } } }
      }
    })
    const book = (...exchange_ids: string[]) => ({ state: 'settled', exchange_ids }) as never
    for (const [row, name, again] of [
      [
        { exchange_key: 'digest:aa#2@cap', subject_id: '5371a06b', local_alias: 'digest:aa#2@cap', mine: mine('ex-1') },
        'request 5371a06b (exchange ex-1)',
        ''
      ],
      [
        { exchange_key: 'digest:aa', mine: mine('ex-1'), settlement: book('ex-1', 'ex-2') },
        'the request with digest aa (exchanges ex-1, ex-2)',
        ''
      ],
      [
        { exchange_key: 'digest:aa', mine: mine('unknown') },
        'the request with digest aa',
        ''
      ],
      [
        { exchange_key: 'digest:aa@cap', subject_id: '5371a06b' },
        'request 5371a06b',
        ''
      ],
      [{ exchange_key: 'host-ex-7', provider_settlement: book('ex-9') }, 'the request this node calls host-ex-7 (exchange ex-9)', ''],
      [{ exchange_key: '5371a06b', subject_id: '5371a06b' }, 'request 5371a06b', 'capsules receipt 5371a06b'],
      [{ exchange_key: 'digest:aa@cap', mine: mine('unknown') }, 'the request this node calls digest:aa@cap', 'capsules receipt digest:aa@cap']
    ] as const) {
      expect(requestName(row)).toBe(name)
      expect(findAgain(row)).toBe(again)
    }
  })

  it('names the file after a hostile exchange key only by its safe characters', () => {
    expect(receiptPage({ kind: 'no_record', why: 'x' }, '../a b<c>', SAVED, 'request 5371a06b').fileName).toBe(
      'mesh-receipt----a-b-c--20261029T180000.html'
    )
  })
})
