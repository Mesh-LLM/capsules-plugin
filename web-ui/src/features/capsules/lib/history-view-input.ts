// The saved History page's check result, as the shared History view takes it
// (`history-view/v0`, capsule-viewer docs/design/history-view.md). The view
// draws and never verifies: everything it shows comes from what
// `verifyHistoryReply` established, and a slot it cannot fill stays "not
// checked". Pure data in, data out, so the page script and the tests share it.
import type { HistoryVerdict, WitnessSlot } from '@/features/capsules/lib/history-verify'
import type { HistorySharing } from '@/features/capsules/api/client'

export type HistoryPageContext = {
  /** The key the node signed its answer with (the route's `node_key_id`). */
  nodeKeyId: string
  /** When the page was saved, RFC 3339: the sharing settings are read then. */
  savedAt: string
  sharing: HistorySharing
  /** The tool that built the page, named in the view's "How this was checked". */
  builtBy: string
  /** The directory's own witness key (hex), for the mark on a time stamp. */
  ownWitnessKey?: string
}

type CheckStatus = 'pass' | 'fail' | 'not_run'

// The verifier's check ids, under the view's closed list.
export const CHECK_ID: Record<string, string> = {
  readable: 'readable',
  refusal: 'refusal',
  artifact_digest: 'artifact_digest',
  card_digest: 'card_digest',
  checkpoints: 'checkpoint_signatures',
  chain: 'checkpoint_chain',
  consistency: 'consistency',
  anchor: 'anchor',
  period_counts: 'period_counts',
  envelope_signature: 'envelope_signature',
  key_is_nodes: 'key_is_node',
  request_binding: 'reply_bound',
  witness_receipts: 'witness'
}

// The view's limits on node-supplied text (it refuses longer input).
const clamp = (text: string, max: number): string => (text.length > max ? text.slice(0, max) : text)

// A count under the floor is the view's `withheld`. A count withheld only so
// that another cannot be worked out (`complementary`) may itself be 5 or more,
// so it is not drawn as "fewer than" anything.
function cell(what: string, value: string) {
  if (value.startsWith('withheld (below')) return { what: clamp(what, 200), withheld: true as const }
  return { what: clamp(what, 200), value: clamp(value.startsWith('withheld') ? 'withheld' : value, 40) }
}

const NOT_CHECKED = { state: 'not_checked' } as const

// The row's slot, without the verifier's own `unregistered` note: the view takes only a state and what a pass says.
function slotOf(slot: WitnessSlot | undefined) {
  if (!slot || slot.state === 'not_checked') return NOT_CHECKED
  return slot
}

// One witness name, as the view compares them when it asks whether two spellings carry the same mark.
const witnessName = (name: string): string =>
  name.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[./]+$/, '')

/** The host of the one witness the node's own list marks as the directory's
 *  (#679): the page says it beside "a witness your directory lists as its own", so a reader is
 *  told which witness that is. None when no listed own witness has a parseable
 *  host, or when the own witnesses sit on more than one host (a mark we are not
 *  sure of is not made). */
// The view's own rule for a domain (history-view readDomain): at most 253 characters of these.
const PLAIN_DOMAIN = /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/

function ownWitnessDomain(sharing: HistorySharing): string | undefined {
  const hosts = new Set<string>()
  for (const i of sharing.own_witnesses ?? []) {
    const name = sharing.witnesses?.[i]
    if (!name) return undefined
    try {
      const host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(name) ? name : `https://${name}`).hostname
      // The view refuses a whole page over a domain that is not a plain one (a
      // trailing dot, an IPv6 address, one over 253 characters): then no domain is named.
      if (host.length > 253 || !PLAIN_DOMAIN.test(host)) return undefined
      hosts.add(host.toLowerCase())
    } catch {
      return undefined
    }
  }
  return hosts.size === 1 ? [...hosts][0] : undefined
}

/** The chain's witness slot and the sharing settings, with a name marked "own"
 *  in both or in neither: the view refuses a page that marks one spelling of a
 *  witness and not another, and a mark we are not sure of is not made. */
function withOwnMarks(witness: ReturnType<typeof slotOf>, all: HistorySharing) {
  // The view refuses a whole page over one witness name past 300 characters:
  // the list is left out rather than the history.
  const listed = (all.witnesses ?? []).every((name) => name.length <= 300)
  const { witnesses: _all, own_witnesses: _own_all, ...bare } = all
  const sharing: HistorySharing = listed ? all : bare
  const marked = new Set(sharing.own_witnesses ?? [])
  const names = (sharing.witnesses ?? []).map(witnessName)
  const unmarked = new Set(names.filter((_, i) => !marked.has(i)))
  const ownInSharing = new Set(names.filter((_, i) => marked.has(i)))
  let slot = witness
  const by = witness.state === 'passed' ? witnessName(witness.by) : null
  let dropped: string | null = null
  if (by !== null && witness.state === 'passed') {
    if (witness.own && unmarked.has(by)) {
      const { own: _own, ...rest } = witness
      slot = rest
      dropped = by
    } else if (!witness.own && ownInSharing.has(by)) {
      dropped = by
    }
  }
  const own = [...marked].filter((i) => names[i] !== dropped && !unmarked.has(names[i]!))
  const { own_witnesses: _marks, ...rest } = sharing
  const kept: HistorySharing = { ...rest, ...(own.length ? { own_witnesses: own } : {}) }
  const domain = ownWitnessDomain(kept)
  return {
    witness: domain && 'own' in slot && slot.own ? { ...slot, own_witness_domain: domain } : slot,
    sharing: domain ? { ...kept, own_witness_domain: domain } : kept
  }
}

export function historyViewInput(verdict: HistoryVerdict, context: HistoryPageContext) {
  // A witness check that fails is drawn in its slots, never as a reason to hide the chain.
  const onlyWitnessFailed = verdict.kind === 'answered' && !verdict.checks.some((c) => c.status === 'fail' && c.id !== 'witness_receipts')
  const drawn = verdict.verified || onlyWitnessFailed
  const checks: { id: string; status: CheckStatus }[] = []
  for (const check of verdict.checks) {
    const id = CHECK_ID[check.id]
    // A check the view has no words for would be refused; the verifier's own
    // ids are all mapped (see the test), so this only guards a future id.
    if (!id) continue
    // A later failure of a check that passed before (a Service History's card
    // shape after its digest) wins.
    const seen = checks.find((c) => c.id === id)
    if (!seen) checks.push({ id, status: check.status })
    else if (check.status === 'fail') seen.status = 'fail'
  }
  // The chain check covers the consistency proofs it runs.
  if (drawn && !checks.some((c) => c.id === 'consistency')) checks.push({ id: 'consistency', status: 'pass' })
  // The node's checkpoint log is one trust row, never a list: its last
  // checkpoint, whose time stamp is the witness slot.
  const last = drawn && verdict.kind === 'answered' ? verdict.checkpoints.at(-1) : undefined
  const marks = withOwnMarks(slotOf(last?.witness), context.sharing)
  const chain = last
    ? { entries: last.entries, last_sealed_at: last.time, anchor: last.anchor, witness: marks.witness }
    : undefined
  const periods = drawn
    ? verdict.counts?.map((p) => ({
        from: p.from,
        to: p.to,
        cells: p.cells.map((c) => cell(c.what, c.value))
      }))
    : undefined
  return {
    view: 'history-view/v0' as const,
    kind: 'deal' as const,
    surface: 'neutral' as const,
    reader: 'recipient' as const,
    holder: { node: verdict.keyId ?? context.nodeKeyId },
    audience: { kind: 'anyone' as const },
    built_at: context.savedAt,
    checked: { where: 'page' as const, by: context.builtBy },
    outcome:
      verdict.kind === 'answered'
        ? { kind: 'answered' as const }
        : verdict.kind === 'refused'
          ? { kind: 'refused' as const, reason: clamp(verdict.reason || 'unknown', 200) }
          : { kind: 'unreadable' as const },
    // A history card holds no exchanges, and a node shows a stranger none.
    rows: [],
    rows_shared: false,
    ...(chain ? { chain } : {}),
    checks,
    ...(periods && periods.length ? { periods } : {}),
    sharing: marks.sharing
  }
}
