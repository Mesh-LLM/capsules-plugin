// The pages the Exchanges tab saves for an outside party (the History and
// Settlement pages, and each exchange's receipt page): one .html file each,
// opened with no account, no server and no network (Mesh-LLM/capsules-plugin#96,
// Steven's 10-29 ruling).
//
// Each page embeds the bundle it shows as base64 of the exact bytes the node
// served (`#mesh-bundle`), so a verifier can take the bytes out unchanged: the
// page's "Save the JSON" link ("Save bundle" on a receipt page) does it, and so does reading the base64 by hand.
// The page checks its own bundle when it opens, with the same code the tests
// run (`history-page-entry.ts` or `receipt-page-entry.ts`, inlined), and shows
// its content only from a bundle that checked. Whatever the page could not
// check, it lists as not checked.
import { historyViewStyles } from '@action-state-group/capsule-viewer/history-view'
import type { HistorySharing } from '@/features/capsules/api/client'
import type { HistoryPageContext } from '@/features/capsules/lib/history-view-input'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { formatUtcTimestamp } from '@/features/capsules/lib/local-time'
import verifierSource from '@/features/capsules/lib/history-page-entry.ts?iife'
import receiptVerifierSource from '@/features/capsules/lib/receipt-page-entry.ts?iife'

/** The id of the script that holds the bundle, base64 of the served bytes. */
export const BUNDLE_ELEMENT_ID = 'mesh-bundle'

/** The id of the script that holds what the History page needs besides the
 *  bundle: the node's key, its sharing settings and when they were read. */
export const CONTEXT_ELEMENT_ID = 'mesh-context'

/** The tool named in the History page's "How this was checked". */
export const BUILT_BY = 'capsules-plugin web-ui'

export type SavedPage = { fileName: string; html: string }

const escapeHtml = (text: string): string =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

export const toBase64 = (text: string): string => {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(binary)
}

// `</script` inside the inlined verifier would end its script element early.
const inlineScript = (code: string): string => code.replace(/<\/script/gi, '<\\/script')

const STYLE = `
:root{color-scheme:light dark;--fg:#1b1d21;--muted:#5b616b;--bg:#fff;--line:#d9dce1;--ok:#14663b;--bad:#a4281d;--warn:#7a5200}
@media (prefers-color-scheme:dark){:root{--fg:#e8eaee;--muted:#a3a9b3;--bg:#16181c;--line:#33373e;--ok:#5fcf90;--bad:#ff8f84;--warn:#e6b85c}}
body{margin:0;padding:24px 16px;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:46rem;margin:0 auto}h1{font-size:1.4rem;margin:0 0 .25rem}h2{font-size:1rem;margin:1.5rem 0 .5rem}
p,li{margin:.25rem 0}.muted{color:var(--muted)}.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
ul{padding-left:1.25rem}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:.25rem .5rem;text-align:left}
button{font:inherit;padding:.25rem .75rem}code{font-family:ui-monospace,monospace;font-size:.9em;overflow-wrap:anywhere}
.receipt{margin:1rem 0}
`

// Styles only the History page uses (the receipt templates stay as they are).
const HISTORY_SHELL_STYLE = `
/* The History page's own sections sit at the card's text inset, not its outer edge (capsule-viewer#1539), and the file name stays whole on its own line under the button when the window is narrow. */
.below{padding:0 16px}.below details>summary{padding:0;margin:0}.save{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .75rem}.save code{white-space:nowrap}
`

// Styles only the receipt page uses.
const RECEIPT_SHELL_STYLE = `
/* The page's own headline and lines sit at the inset of the viewer's title (Mesh-LLM/capsules-plugin#844). Direct children only: the embedded viewer keeps its own. */
main>:is(h1,h2,p),#result>p{padding-inline:13px}
`

// The reader's own witnesses: this page trusts no witness the saved bytes name,
// so a reader who wants the node's witness receipts checked says which witnesses
// they accept ({"witnesses": [{"name": ..., "keys": [hex DER SubjectPublicKeyInfo]}]}).
// The list lives in this page's memory only: nothing stores it.
const WITNESS_FORM = `<details>
<summary>Check the witness receipts with witnesses you accept</summary>
<p class="muted">This page checks a witness receipt only under keys you give it here, never a key the saved answer names. Paste a list like <code>{"witnesses":[{"name":"my witness","keys":["302a300506032b6570032100…"]}]}</code> (each key as hex of its DER SubjectPublicKeyInfo).</p>
<p class="muted">A checkpoint taken shortly before this page was saved may show as not checked yet: the witness may not have registered it yet.</p>
<p><textarea id="witness-list" rows="4" style="width:100%" spellcheck="false"></textarea></p>
<p><button id="witness-apply" type="button">Check with these witnesses</button></p>
<p id="witness-note" class="muted"></p>
</details>`

// The page's own script: reads the embedded bytes, checks them, and draws the
// result with textContent only (nothing from the bundle is ever parsed as HTML).
const RUNTIME = `
(function(){
  var bytes=Uint8Array.from(atob(document.getElementById('${BUNDLE_ELEMENT_ID}').textContent.trim()),function(c){return c.charCodeAt(0)});
  var text=new TextDecoder().decode(bytes);
  var out=document.getElementById('result');
  function el(tag,cls,t){var e=document.createElement(tag);if(cls)e.className=cls;if(t!==undefined)e.textContent=t;return e}
  document.getElementById('save-json').addEventListener('click',function(){
    var url=URL.createObjectURL(new Blob([bytes],{type:'application/json'}));
    var a=document.createElement('a');a.href=url;a.download=document.body.getAttribute('data-json-name');document.body.appendChild(a);a.click();a.remove();
    setTimeout(function(){URL.revokeObjectURL(url)},0)});
  var kind=document.body.getAttribute('data-kind');
  if(kind==='receipt'){
    var receipt=el('div','receipt');
    CapsulesSavedPage.receiptPage(text,receipt).then(function(r){
      r.lines.forEach(function(line,i){out.appendChild(el('p',i===0?r.tone:'muted',line))});
      if(receipt.childNodes.length)out.appendChild(receipt)},
      function(){out.appendChild(el('p','bad','This page could not check its receipt, so it shows none of it.'))});
    return}
  if(kind==='receipt-note'){
    var note;try{note=JSON.parse(text)}catch(e){note=null}
    if(note&&note.source==='dashboard'&&(note.case==='no_record'||note.case==='no_receipt_yet')&&typeof note.why==='string'){
      out.appendChild(el('p','warn',note.case==='no_record'?'Receipt: no record':'No receipt yet'));
      out.appendChild(el('p',null,'Its reason: '+note.why));
      out.appendChild(el('p','muted','This page holds no evidence from the node.'))}
    else out.appendChild(el('p','bad','This page could not read its own note, so it shows nothing.'));
    return}
  var context=JSON.parse(document.getElementById('${CONTEXT_ELEMENT_ID}').textContent);
  var latest=0;
  function draw(verdict){out.textContent='';CapsulesSavedPage.renderHistoryView(CapsulesSavedPage.historyViewInput(verdict,context),out)}
  function run(readerWitnesses){var mine=++latest;CapsulesSavedPage.verifyHistoryReply(text,readerWitnesses,context.ownWitnessKey).then(function(v){if(mine===latest)draw(v)},function(){if(mine===latest)draw({kind:'unreadable',verified:false,checks:[{id:'readable',status:'fail',detail:''}],checkpoints:[]})})}
  run();
  var apply=document.getElementById('witness-apply');
  if(apply)apply.addEventListener('click',function(){
    var note=document.getElementById('witness-note'),list;
    try{list=CapsulesSavedPage.parseReaderWitnesses(JSON.parse(document.getElementById('witness-list').value))}catch(e){list=null}
    if(!list){note.textContent='That is not a witness list, so it was not used. Nothing was checked with it.';return}
    note.textContent='Checking with '+list.witnesses.length+' witness'+(list.witnesses.length===1?'':'es')+' you named. This page keeps them until you close it.';
    run(list)});
})();
`

type Shell = {
  title: string
  kind: 'history' | 'receipt' | 'receipt-note'
  intro: string
  /** The command that finds the request again, or '' for none. */
  again?: string
  bundleText: string
  jsonName: string
  /** What the saved bytes are, in a sentence. */
  inside: string
  /** The History page's context; the Settlement page has none. */
  context?: HistoryPageContext
}

/** The checker a page inlines: the one for the bundle it carries; a note
 *  carries no evidence and needs none. */
function verifierFor(kind: Shell['kind']): string {
  if (kind === 'history') return verifierSource
  if (kind === 'receipt') return receiptVerifierSource
  return ''
}

/** What a page's shell takes from the bundle it carries: each already escaped
 *  for HTML, so the same shell serves a page (`shell`) and the receipt
 *  templates the plugin's terminal command embeds (`receiptPageTemplate`). */
type Slots = { intro: string; again: string; jsonName: string; bundleBase64: string }

function shellWith(
  { title, kind, inside, context }: Pick<Shell, 'title' | 'kind' | 'inside' | 'context'>,
  { intro, again, jsonName, bundleBase64 }: Slots
): string {
  const evidence = kind === 'history' || kind === 'receipt'
  const verifier = verifierFor(kind)
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>${STYLE}${kind === 'history' ? historyViewStyles + HISTORY_SHELL_STYLE : ''}${kind === 'receipt' ? RECEIPT_SHELL_STYLE : ''}</style>
</head>
<body data-kind="${kind}" data-json-name="${jsonName}">
<main>
${kind === 'history' ? '' : `<h1>${escapeHtml(title)}</h1>\n<p class="muted">${intro}</p>${again}`}
<div id="result"></div>${kind === 'history' ? '\n<div class="below">' : ''}
${kind === 'history' ? WITNESS_FORM : ''}
<h2>${evidence ? 'The file inside' : 'The note inside'}</h2>
<p class="muted">${escapeHtml(inside)}</p>${kind === 'history' && context ? `\n<p class="muted">Saved from the node with signing key <code>${escapeHtml(context.nodeKeyId)}</code>.</p>` : ''}
<p${kind === 'history' ? ' class="save"' : ''}><button id="save-json" type="button">${kind === 'receipt' ? 'Save bundle' : evidence ? 'Save the JSON' : 'Save the note'}</button> <code>${jsonName}</code></p>${kind === 'history' ? '\n</div>' : ''}
</main>
<script type="application/octet-stream" id="${BUNDLE_ELEMENT_ID}" data-encoding="base64">${bundleBase64}</script>
${kind === 'history' ? `<script type="application/json" id="${CONTEXT_ELEMENT_ID}">${JSON.stringify(context).replace(/</g, '\\u003c')}</script>` : ''}
${verifier ? `<script>${inlineScript(verifier)}</script>` : ''}
<script>${RUNTIME}</script>
</body>
</html>
`
}

function shell(page: Shell): string {
  return shellWith(page, {
    intro: escapeHtml(page.intro),
    again: againHtml(page.again ?? ''),
    jsonName: escapeHtml(page.jsonName),
    bundleBase64: toBase64(page.bundleText)
  })
}

/** The sentence that says how to find the request again, the command on its
 *  own line (#819); nothing when there is no command. */
function againHtml(command: string): string {
  return command ? `\n<p class="muted">To find it again on this node, run:<br><code>${escapeHtml(command)}</code></p>` : ''
}

/** The placeholders in a receipt template, each replaced by the HTML-escaped
 *  (or, for the bundle, base64) value the plugin's `capsules receipt` command
 *  writes in its place. */
export const RECEIPT_TEMPLATE_SLOTS = { intro: '{{INTRO}}', again: '{{AGAIN}}', jsonName: '{{JSON_NAME}}', bundleBase64: '{{BUNDLE_BASE64}}' } as const

/** The receipt page's shell with its four slots left open: the one source of
 *  `crates/evidence-plugin/src/receipt-page.template.html` (a receipt bundle)
 *  and `receipt-note-page.template.html` (a note saying why there is none),
 *  which the terminal command embeds. `receipt-templates.test.ts` fails when a
 *  committed copy is stale and rewrites it under UPDATE_RECEIPT_TEMPLATES=1. */
export function receiptPageTemplate(kind: 'receipt' | 'receipt-note'): string {
  return shellWith({ ...RECEIPT_SHELL[kind] }, RECEIPT_TEMPLATE_SLOTS)
}

const stamp = (when: string): string => when.replace(/[^0-9TZ]/g, '').slice(0, 15)

/** The History page: what this node answers a stranger who asks for its
 *  history, as the node served it (`replyText`, unchanged). */
export function historyPage(
  replyText: string,
  savedAt: string,
  node: { nodeKeyId: string; sharing: HistorySharing; ownWitnessKey?: string }
): SavedPage {
  const name = `mesh-history-${stamp(savedAt)}`
  return {
    fileName: `${name}.html`,
    html: shell({
      title: 'This node’s history',
      kind: 'history',
      intro: '',
      bundleText: replyText,
      jsonName: `${name}.json`,
      inside: 'This page carries the exact bytes the node served, below. Save them to check them with your own tools.',
      context: {
        nodeKeyId: node.nodeKeyId,
        savedAt,
        sharing: node.sharing,
        builtBy: BUILT_BY,
        ...(node.ownWitnessKey ? { ownWitnessKey: node.ownWitnessKey } : {})
      }
    })
  }
}

/** The node's sealed EvidenceBook settlement report, as `settlement-report`
 *  served it after `book report check` said it matches its seal: capsulectl's
 *  own page, which embeds its bundle, renders only from the verified bundle,
 *  and gives the bundle back from its JSON element. Handed over unchanged. */
export function sealedSettlementPage(page: string, savedAt: string): SavedPage {
  return { fileName: `mesh-settlement-${stamp(savedAt)}.html`, html: page }
}

/** What the receipt page carries: the bundle the node served, or the reason
 *  there is none (the node's refusal, word for word, or that the dashboard
 *  names no paid deal for the exchange). */
export type ReceiptSource =
  | { kind: 'bundle'; bundleText: string }
  | { kind: 'no_record' | 'no_receipt_yet'; why: string }

/** Why a receipt page holds no record for an exchange whose record shows no
 *  invoice and no wallet payment (a free exchange, or terms only, among
 *  others). It never says none was made. */
export const NO_PAID_DEAL_WHY = "this node's record of this request shows no payment"

/** Why a paid exchange's page holds no receipt yet when the row cannot name
 *  its deal (`receiptRequest` gives none: a provider book over more than one
 *  exchange, or a payer row without its own record). */
export const UNNAMED_DEAL_WHY = 'this request was paid, but this node cannot yet name the one payment record it belongs to'

/** The same, for a row that was invoiced and no wallet reported paid. */
export const UNNAMED_INVOICE_WHY = 'this request was invoiced, but this node cannot yet name the one record it belongs to'

/** One exchange's receipt page (Steven's 10-29 ruling, item 1): the receipt
 *  bundle as the node served it, checked by the page when it opens, or a
 *  note saying why there is none. */
const RECEIPT_SHELL = {
  receipt: {
    title: 'Receipt for one exchange',
    kind: 'receipt',
    inside: 'This page carries the exact bytes the node served, below. Save them to check them with your own tools.'
  },
  'receipt-note': {
    title: 'No receipt for this exchange',
    kind: 'receipt-note',
    inside: 'Written when this page was saved, not by the node. It holds no evidence.'
  }
} as const

type NamedRow = Pick<
  PaneCRow,
  'exchange_key' | 'subject_id' | 'local_alias' | 'mine' | 'settlement' | 'provider_settlement'
>

/** The exchange ids this node knows for a row: its own record's, then those of
 *  the payment books joined to it. */
function exchangeIds(row: Partial<NamedRow>): string[] {
  const record = row.mine?.record as
    | { model_attestation?: { compute_attestation?: { 'x-mesh-poc-v1'?: { serving_provenance?: { exchange_id?: unknown } } } } }
    | undefined
  const own = record?.model_attestation?.compute_attestation?.['x-mesh-poc-v1']?.serving_provenance?.exchange_id
  const ids = [own, ...(row.settlement?.exchange_ids ?? []), ...(row.provider_settlement?.exchange_ids ?? [])]
  // "unknown" is what a record carries when it has no exchange id.
  return [...new Set(ids.filter((id): id is string => typeof id === 'string' && id !== '' && id !== 'unknown'))]
}

/** How a receipt page names its request (#819): the id `capsules receipt`
 *  prints it by, never called an exchange, then the exchange ids this node
 *  knows. */
export function requestName(row: Partial<NamedRow> & { exchange_key: string }): string {
  const alias = row.local_alias ?? row.exchange_key
  // A bare digest only: one with a position or record id is this node's own name.
  const digest = /^digest:([^#@]+)$/.exec(alias)
  const name = row.subject_id
    ? `request ${row.subject_id}`
    : digest
      ? `the request with digest ${digest[1]}`
      : `the request this node calls ${alias}`
  const ids = exchangeIds(row)
  if (ids.length === 0) return name
  return `${name} (${ids.length === 1 ? 'exchange' : 'exchanges'} ${ids.join(', ')})`
}

/** The command that finds this request again, for a page that knows no
 *  exchange id: `capsules receipt` with the value the page shows. '' where
 *  that value would not select this row: a bare digest (shown without its
 *  prefix) and a shared id that is not the row's key (a reused nonce). */
export function findAgain(row: Partial<NamedRow> & { exchange_key: string }): string {
  if (exchangeIds(row).length > 0) return ''
  const alias = row.local_alias ?? row.exchange_key
  const shown = row.subject_id || (/^digest:[^#@]+$/.test(alias) ? '' : alias)
  return shown && (!row.subject_id || row.exchange_key === shown) ? `capsules receipt ${shown}` : ''
}

/** `exchangeKey` names the file; `request` (`requestName`) names it on the page. */
export function receiptPage(
  source: ReceiptSource,
  exchangeKey: string,
  savedAt: string,
  request: string,
  again = ''
): SavedPage {
  const name = `mesh-receipt-${exchangeKey.replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 64)}-${stamp(savedAt)}`
  if (source.kind === 'bundle') {
    const intro = `This node’s own receipt for ${request}. Saved ${formatUtcTimestamp(savedAt)}.`
    return {
      fileName: `${name}.html`,
      html: shell({ ...RECEIPT_SHELL.receipt, intro, again, bundleText: source.bundleText, jsonName: `${name}.json` })
    }
  }
  const note = `${JSON.stringify({ source: 'dashboard', case: source.kind, why: source.why })}\n`
  // A page with no receipt never calls itself one (#813).
  const intro = `Saved from this node for ${request}, ${formatUtcTimestamp(savedAt)}.`
  return {
    fileName: `${name}.html`,
    html: shell({ ...RECEIPT_SHELL['receipt-note'], intro, again, bundleText: note, jsonName: `${name}.json` })
  }
}
