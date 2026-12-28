// The three attack cards at the top of the Evidence tab (Steven's "Evidence Tab Redesign"): the three
// ways a stranger can cheat, how each would show up here, and whether any did. Pure: every number is
// one the page already reads (pane A rows and card, pane C rows, their right-cell states, the twin
// facts); a number with no source today reads "not checked", never a guess.
import type { PaneCRow, RefereeVerdictBucketKey, RefereeVerdictCounts } from '@/features/capsules/api/sidecarTypes'
import { deriveRightCellState } from '@/features/capsules/lib/exchange-row-state'
import { parseVerdict } from '@/features/capsules/lib/adjudication-view'
import type { WitnessState } from '@/features/capsules/lib/integrity-view'
import type { PageRole } from '@/features/capsules/lib/tooltip-copy'

export type AttackTone = 'good' | 'warn' | 'bad' | 'muted'

export type AttackRow = {
  label: string
  value: string
  tone?: AttackTone
  /** The honest sentence behind the row, shown on an (i). */
  tip?: string
  /** Verdict records the row's count is made of, each openable. */
  recordIds?: readonly string[]
  /** A line under the row, when part of its count has no link here. */
  note?: string
}

export type AttackCard = {
  id: 'rewrote' | 'left_out' | 'swapped'
  title: string
  summary: string
  badge: string
  /** A tooltip for the badge, when it says only part of the story. */
  badgeNote?: string
  tone: AttackTone
  rows: readonly AttackRow[]
  /** The link under the rows, and where it goes. */
  action: { label: string; target: 'integrity' | 'peers' | 'exchanges' } | null
}

export type AttackCardInputs = {
  records: number
  /** Records an own checkpoint covers; `null` when the node reports no coverage. */
  covered: number | null
  witness: WitnessState
  /** `receiptCheckLine`: a witness receipt held that does not count. */
  receiptCheck?: string | null
  rows: readonly PaneCRow[]
  /** The page's role (#388): a node that only sells reads the swapped-model
   *  card from the seller's side. */
  role?: PageRole | null
  /** The referee verdicts this node holds about itself (pane A card's `verdicts_about_this_node`); `null`
   *  when the plugin does not report them, so no row is shown rather than a guessed "none". */
  aboutThisNode?: RefereeVerdictCounts | null
}

// Sherlock2's wording and limits (Buzz, 2026-12-15: buzz://message?channel=0d760ea3-529d-4dec-b309-24184967f8e0&id=eead37ae122f10609600a1f62d704a474a8108dd4b2265369988cf5f654019f2 for the row, id=d9bff64ada11d7ad9602578e85f96212127d5e7485a5f25f128db121097c674c for the link cap).
const ABOUT_THIS_NODE_LINK_CAP = 3
const ABOUT_THIS_NODE_MORE = 'The others are in this node’s records.'
const ABOUT_THIS_NODE_LABEL = 'Referee verdicts on your answers'
const ABOUT_THIS_NODE_INCONCLUSIVE = 'Inconclusive: the referee couldn’t decide between the two answers.'
const ABOUT_THIS_NODE_NONE = 'none received'
const ABOUT_THIS_NODE_TIP =
  'A referee compared this node’s answer with another node’s answer to the same request. Each verdict is about one pair of answers; it doesn’t prove this node swapped its model. A verdict that wasn’t delivered here doesn’t show.'
const ABOUT_BUCKETS: ReadonlyArray<readonly [RefereeVerdictBucketKey, string]> = [
  ['contradicted', 'contradicted'],
  ['corroborated', 'corroborated'],
  ['inconclusive', 'inconclusive'],
  ['not_comparable', 'not comparable']
]

function aboutThisNodeRow(counts: RefereeVerdictCounts | null | undefined): AttackRow | null {
  if (!counts) return null
  const shown = ABOUT_BUCKETS.filter(([key]) => (counts[key]?.count ?? 0) > 0)
  if (shown.length === 0) {
    return { label: ABOUT_THIS_NODE_LABEL, value: ABOUT_THIS_NODE_NONE, tone: 'muted', tip: ABOUT_THIS_NODE_TIP }
  }
  const ids = shown.flatMap(([key]) => counts[key].verdict_capsule_ids)
  return {
    label: ABOUT_THIS_NODE_LABEL,
    value: shown.map(([key, word]) => `${counts[key].count} ${word}`).join(' · '),
    tone: (counts.contradicted?.count ?? 0) > 0 ? 'bad' : undefined,
    tip: ABOUT_THIS_NODE_TIP,
    // At most three links, contradicted first; the rest are counted from this node's own records (a Requests row keeps only the last verdict per half).
    recordIds: ids.slice(0, ABOUT_THIS_NODE_LINK_CAP),
    note:
      [
        (counts.inconclusive?.count ?? 0) > 0 ? ABOUT_THIS_NODE_INCONCLUSIVE : null,
        ids.length > ABOUT_THIS_NODE_LINK_CAP ? ABOUT_THIS_NODE_MORE : null
      ]
        .filter(Boolean)
        .join(' ') || undefined
  }
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`
}

function witnessValue(
  state: WitnessState,
  receiptCheck: string | null
): { value: string; tone: AttackTone; note?: string } {
  // The sentence goes under the row: beside the label it breaks into ragged lines.
  if (receiptCheck && state === 'earlier') {
    return { value: 'held up to an earlier checkpoint', tone: 'warn', note: receiptCheck }
  }
  if (receiptCheck && state !== 'latest') return { value: 'receipt does not count', tone: 'warn', note: receiptCheck }
  switch (state) {
    case 'latest':
      return { value: 'held', tone: 'good' }
    case 'earlier':
      return { value: 'held up to an earlier checkpoint', tone: 'warn' }
    case 'pending':
      return { value: 'on · none held yet', tone: 'warn' }
    case 'off':
    case 'unknown':
      return { value: 'off · only you can check', tone: 'warn' }
  }
}

/** One entry per pair (the two rows of a pair carry the same bracket id): the verdict THIS node asked for and
 *  holds as a sealed record, or `null`. Another node's ask (a verdict delivered to this node) and a verdict this
 *  node issued as a referee are never read here, and no mismatch is inferred from the two answers. */
function askedVerdicts(rows: readonly PaneCRow[]): ReadonlyMap<string, string | null> {
  const pairs = new Map<string, string | null>()
  for (const row of rows) {
    const bracket = row.twin?.bracket_id
    // The pair id travels with the request, so a half this node served carries it too: not one it sent.
    if (!bracket || row.role_tag !== 'ASKED') continue
    const recorded = row.twin?.referee_row
    const verdict = recorded?.state === 'adjudicated' ? recorded.verdict : null
    if (!pairs.has(bracket) || (pairs.get(bracket) === null && verdict !== null)) pairs.set(bracket, verdict)
  }
  return pairs
}

export function buildAttackCards(input: AttackCardInputs): readonly AttackCard[] {
  const { records, covered, witness, rows, role = null, aboutThisNode = null } = input
  const derived = rows.map((row) => deriveRightCellState(row))
  const states = derived.map((state) => state.kind)
  // Rows with a counterparty by the page's own right-cell state: a half the door refused is one even though no record arrived.
  const withCounterparty = states.filter((kind) => kind !== 'open_not_asked').length
  const closed = states.filter((kind) => kind === 'closed').length
  const differ = states.filter((kind) => kind === 'contradicted').length
  // Confirmed rows whose weights were compared, not only the request and answer.
  const weightsMatched = derived.filter((state) => state.kind === 'closed' && state.weights === 'matched').length
  const received = states.filter((kind) => kind === 'closed' || kind === 'contradicted').length

  const pairs = askedVerdicts(rows)
  const verdicts = [...pairs.values()].map((wire) => parseVerdict(wire))
  // Checked: a ruling on the answers. "Inconclusive" is checked, not caught; "not comparable" is no check at all.
  const checked = verdicts.filter((verdict) => verdict && verdict.kind !== 'not_comparable').length
  const caught = verdicts.filter((verdict) => verdict?.kind === 'contradicted').length
  const checkedLine = checked === 0 ? 'not checked' : `${caught} caught · ${checked} checked`
  // The badge and the first two rows count only what this node asked for; say so beside the third row, which does not.
  const checkedBadge = `your checks: ${checked === 0 ? 'none yet' : checkedLine}`

  const witnessRow = witnessValue(witness, input.receiptCheck ?? null)
  const rewrote: AttackCard = {
    id: 'rewrote',
    title: 'Rewrote the record',
    summary: 'Someone changes what was said after the fact.',
    // A result, not a search (Sherlock2): the records a signed checkpoint covers, out of all sealed.
    // Records not yet in a checkpoint are not checked, never "changed": say how
    // many a checkpoint covers so far, not "unchanged" for the whole count (#519).
    badge:
      records === 0 || covered === null
        ? 'not checked'
        : covered === records
          ? `${covered}/${records} unchanged`
          : `${covered} of ${records} covered by a checkpoint so far`,
    badgeNote:
      covered !== null && records > 0 && covered < records
        ? 'The rest wait for the next checkpoint.'
        : undefined,
    tone: records === 0 || covered === null ? 'muted' : covered === records ? 'good' : 'muted',
    rows: [
      { label: 'Sealed when it happened', value: `${records}` },
      {
        label: 'In a signed checkpoint',
        value: covered === null ? 'not reported' : `${covered}/${records}`,
        tone: covered === null ? 'muted' : covered === records ? 'good' : 'muted'
      },
      { label: 'Held by an outside witness', ...witnessRow }
    ],
    action: witness === 'off' || witness === 'unknown' ? { label: 'Turn on a witness', target: 'integrity' } : null
  }

  const leftOut: AttackCard = {
    id: 'left_out',
    title: 'Left something out',
    summary: 'A peer’s story of a request differs from yours, or skips it.',
    badge:
      differ > 0
        ? `${differ} of ${withCounterparty} differ`
        : withCounterparty === 0
          ? 'no peer record yet'
          : `${closed}/${withCounterparty} matched`,
    tone: differ > 0 ? 'bad' : withCounterparty === 0 ? 'muted' : closed === withCounterparty ? 'good' : 'warn',
    rows: [
      {
        label: 'Their signed record received',
        value: `${received}/${withCounterparty}`,
        tone: received === withCounterparty && withCounterparty > 0 ? 'good' : 'muted'
      },
      {
        label: 'Confirmed requests',
        value: `${closed}/${withCounterparty}`,
        tone: closed === withCounterparty && withCounterparty > 0 ? 'good' : 'muted'
      },
      {
        label: 'Confirmed with model weights compared',
        value: `${weightsMatched}/${closed}`,
        tone: weightsMatched === closed && closed > 0 ? 'good' : 'muted'
      },
      { label: 'Their full history compared', value: 'not checked', tone: 'muted' }
    ],
    action: { label: 'Ask a peer for their history', target: 'peers' }
  }

  const aboutRow = aboutThisNodeRow(aboutThisNode)
  const swapped: AttackCard = {
    id: 'swapped',
    title: 'Swapped the model',
    summary:
      role === 'selling'
        ? 'A buyer’s referee compares your answers with its own answer to the same request.'
        : 'A peer serves a cheaper model or quant than it advertised.',
    badge: checkedBadge,
    tone: caught > 0 ? 'bad' : checked === 0 ? 'muted' : 'good',
    rows: [
      { label: 'Requests you sent to two machines', value: plural(pairs.size, 'pair'), tone: pairs.size > 0 ? undefined : 'muted' },
      { label: 'Referee checks you asked for', value: checkedLine, tone: caught > 0 ? 'bad' : checked === 0 ? 'muted' : 'good' },
      ...(aboutRow ? [aboutRow] : [])
    ],
    action: caught > 0 ? { label: 'Open the verdict', target: 'exchanges' } : null
  }

  return [rewrote, leftOut, swapped]
}
