// "How we checked", regrouped under the four questions a stranger's record
// has to answer. Pure derivation over the checks the panel already runs
// (`security-checks-view.ts`), so a reader sees the same results grouped by
// the question each one answers, never a second set of checks.
//
// Rules held here: every count carries its denominator; a value with no
// source is "not checked", never a guess; the referee line follows the same
// rule as the "Swapped the model" card (only a ruling this node asked for and
// holds sealed); no score or grade is produced.
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import type { ChecksRow, ChecksSideCell, CommitsToRow } from '@/features/capsules/lib/security-checks-view'
import { TEE_COPY } from '@/features/capsules/lib/security-checks-view'
import type { WeightsStanding } from '@/features/capsules/lib/tooltip-copy'
import { askedVerdict, pairRulingMarks, rowNodeIds } from '@/features/capsules/lib/twin-bracket'

/** Where a result came from: redone in this browser, taken from the node,
 *  failed, not set up on this node, or nothing to check yet. */
export type CheckMark = 'here' | 'node' | 'failed' | 'not_set_up' | 'none'

export const CHECK_MARK_GLYPH: Record<CheckMark, string> = {
  here: '✓',
  node: '◐',
  failed: '✗',
  not_set_up: '○',
  none: '○'
}

export type LineSide =
  | { kind: 'cell'; cell: ChecksSideCell; propertyKey: string; factKey?: 'binding' }
  | { kind: 'text'; text: string; mark: CheckMark }
  /** A 64-hex digest: short in the readable view, whole in the raw one. */
  | { kind: 'digest'; value: string; compared?: { text: 'same' | 'differs'; mark: CheckMark } }

export type CheckLine = {
  /** The property key the row's chips jump to, when the line has one. */
  propertyKey: string | null
  id: string
  name: string
  mark: CheckMark
  yours: LineSide | null
  theirs: LineSide | null
}

export type CheckGroup = {
  key: 'rewritten' | 'same_story' | 'advertised_model' | 'stands_behind'
  question: string
  lines: CheckLine[]
}

export function markOfCell(cell: ChecksSideCell | null): CheckMark {
  if (!cell) return 'none'
  if (cell.state === 'FAIL') return 'failed'
  if (cell.state === 'PASS') return cell.recomputed ? 'here' : 'node'
  if (cell.state === 'NOT_PRESENT') return 'not_set_up'
  return 'none'
}

/** The one rule for a line made of parts (#424): it is passed only when every
 *  part was recomputed here. Any failure fails it; short of that, a part this
 *  node reported makes it reported, and any other part leaves it unchecked. */
function combine(...marks: CheckMark[]): CheckMark {
  if (marks.includes('failed')) return 'failed'
  if (marks.length > 0 && marks.every((mark) => mark === 'here')) return 'here'
  for (const mark of ['node', 'not_set_up'] as const) if (marks.includes(mark)) return mark
  return 'none'
}

/** The line's mark from the sides it has; a column it lacks is not a part. */
function lineMark(...sides: (LineSide | null)[]): CheckMark {
  return combine(...sides.filter((side): side is LineSide => side !== null).map(sideMark))
}

function sideMark(side: LineSide | null): CheckMark {
  if (!side) return 'none'
  if (side.kind === 'cell') return markOfCell(side.cell)
  if (side.kind === 'text') return side.mark
  return side.compared?.mark ?? 'none'
}

function propertyLine(rows: readonly ChecksRow[], key: string, name: string): CheckLine | null {
  const row = rows.find((r) => r.key === key)
  if (!row) return null
  const yours: LineSide | null = row.yours ? { kind: 'cell', cell: row.yours, propertyKey: key } : null
  const theirs: LineSide | null = row.theirs ? { kind: 'cell', cell: row.theirs, propertyKey: key } : null
  return { propertyKey: key, id: key, name, mark: lineMark(yours, theirs), yours, theirs }
}

const SAME_NOTE = '✓ same'
const DIFFERS_NOTE = '✕ differs'

function comparedLine(commits: readonly CommitsToRow[], label: string, id: string, name: string): CheckLine {
  const row = commits.find((r) => r.label === label)
  const digestShaped = row !== undefined && /^[0-9a-f]{64}$/i.test(row.yours)
  const yours: LineSide = !row
    ? { kind: 'text', text: 'not checked here', mark: 'none' }
    : digestShaped
      ? { kind: 'digest', value: row.yours }
      : { kind: 'text', text: row.yours === 'unavailable' ? 'not recorded' : row.yours, mark: 'none' }
  let theirs: LineSide | null = null
  if (row?.theirs) {
    const value = row.theirs.value
    const compared =
      row.theirs.note === SAME_NOTE
        ? ({ text: 'same', mark: 'here' } as const)
        : row.theirs.note === DIFFERS_NOTE
          ? ({ text: 'differs', mark: 'failed' } as const)
          : null
    // Nothing of ours to compare against: not a difference.
    if (!compared || row.yours === 'unavailable') theirs = { kind: 'text', text: 'not checked here', mark: 'none' }
    else if (/^[0-9a-f]{64}$/i.test(value)) theirs = { kind: 'digest', value, compared }
    else theirs = { kind: 'text', text: compared.text === 'same' ? 'same' : `differs: ${value}`, mark: compared.mark }
  }
  return { propertyKey: null, id, name, mark: theirs ? sideMark(theirs) : 'none', yours, theirs }
}

/** The weights digest each record names, where it names exactly one. */
export type WeightsDigests = { yours?: string; theirs?: string }

/** Each record's own digest in its column, and the comparison where "same" and
 *  "differs" are said: theirs. */
function weightsLine(weights: WeightsStanding, digests: WeightsDigests): CheckLine {
  const side = (value: string | undefined): LineSide =>
    value ? { kind: 'digest', value } : { kind: 'text', text: 'not named', mark: 'none' }
  const mark: CheckMark = weights === 'matched' ? 'here' : 'none'
  const yours: LineSide =
    weights === 'yours_differ' ? { kind: 'text', text: 'two different ones', mark: 'none' } : side(digests.yours)
  const theirs: LineSide =
    weights === 'yours_differ'
      ? { kind: 'text', text: 'not compared', mark: 'none' }
      : weights === 'matched' && digests.yours
        ? { kind: 'digest', value: digests.yours, compared: { text: 'same', mark } }
        : side(digests.theirs)
  return { propertyKey: null, id: 'model_weights', name: 'Same model weights', mark, yours, theirs }
}

function teeSide(text: string | undefined): LineSide | null {
  if (text === undefined || text === '—') return null
  if (text === TEE_COPY.bound) return { kind: 'text', text: 'quote bound to this request', mark: 'node' }
  if (text === TEE_COPY.absent) return { kind: 'text', text: 'none', mark: 'not_set_up' }
  return { kind: 'text', text: 'quote failed a check', mark: 'failed' }
}

const REFEREE_WORDS = {
  corroborated: 'agreed',
  inconclusive: 'inconclusive',
  not_comparable: 'not comparable'
} as const

/** The coverage cell's own state: a failed or unchecked cell is never counted
 *  as checked just because it has a sentence. */
function captureMark(state: string | undefined): CheckMark {
  if (state === 'PASS') return 'node'
  if (state === 'FAIL') return 'failed'
  if (state === undefined || state === 'NOT_PRESENT') return 'not_set_up'
  return 'none'
}

/** `ownIds`/`otherIds` are the ledger rows' counterparties (Pane B), which the
 *  group card also matches on, so panel and card decide alike. */
function refereeLine(
  row: PaneCRow,
  otherRow: PaneCRow | undefined,
  ownIds: readonly (string | null | undefined)[],
  otherIds: readonly (string | null | undefined)[]
): CheckLine {
  const asked = askedVerdict([row])
  let yours: LineSide
  if (!asked) {
    yours = { kind: 'text', text: row.twin ? 'not checked here' : 'not a pair', mark: 'none' }
  } else if (asked.verdict.kind === 'contradicted') {
    // The ruling names one node. This row reads did not match only when it
    // names that node, and agreed only when the other row of the pair does;
    // a party neither row carries marks no one.
    const [mark] = pairRulingMarks(row, ownIds, otherRow ?? null, otherIds, asked.verdict.party)
    yours =
      mark === 'wrong'
        ? { kind: 'text', text: 'did not match', mark: 'failed' }
        : mark === 'agreed'
          ? { kind: 'text', text: 'agreed', mark: 'node' }
          : rowNodeIds(row, ownIds).length === 0
            ? { kind: 'text', text: 'not checked here', mark: 'none' }
            : { kind: 'text', text: 'contradicted · not matched to a machine', mark: 'none' }
  } else {
    const kind = asked.verdict.kind
    yours = {
      kind: 'text',
      text: REFEREE_WORDS[kind],
      mark: kind === 'not_comparable' ? 'none' : 'node'
    }
  }
  return {
    propertyKey: null,
    id: 'referee_verdict',
    name: 'Referee verdict on this pair',
    mark: sideMark(yours),
    yours,
    theirs: null
  }
}

export function buildCheckGroups(input: {
  row: PaneCRow
  /** The other row of the pair, when the caller has it. */
  otherRow?: PaneCRow
  /** The ledger rows' counterparties for this row and the other one. */
  counterparty?: string | null
  otherCounterparty?: string | null
  checks: readonly ChecksRow[]
  commits: readonly CommitsToRow[]
  /** A confirmed row's weights standing; absent on any other row. */
  weights?: WeightsStanding
  weightsDigests?: WeightsDigests
}): CheckGroup[] {
  const { row, otherRow, counterparty, otherCounterparty, checks, commits, weights, weightsDigests = {} } = input
  const present = (lines: (CheckLine | null)[]): CheckLine[] => lines.filter((l): l is CheckLine => l !== null)

  const coverage = checks.find((r) => r.key === 'capture_coverage')
  const captured = captureMark(row.properties?.capture_coverage?.state)
  const captureLine: CheckLine | null = coverage
    ? {
        propertyKey: 'capture_coverage',
        id: 'capture_coverage',
        name: 'Captured in full',
        mark: captured,
        yours: { kind: 'text', text: coverage.singleLine ?? 'not checked here', mark: captured },
        theirs: null
      }
    : null

  const served = commits.find((r) => r.label === 'served by')
  const servedLine: CheckLine = {
    propertyKey: null,
    id: 'served_by',
    name: 'Served by (as the record names it)',
    mark: served && served.yours !== 'not recorded' ? 'node' : 'none',
    yours: { kind: 'text', text: served?.yours ?? 'not checked here', mark: 'none' },
    theirs: null
  }

  const tee = commits.find((r) => r.label === 'TEE quote')
  const teeYours = teeSide(tee?.yours)
  const teeTheirs = teeSide(tee?.theirs?.value)
  const teeLine: CheckLine = {
    propertyKey: null,
    id: 'hardware_attestation',
    name: 'Hardware attestation',
    mark: tee ? lineMark(teeYours, teeTheirs) : 'none',
    yours: tee ? teeYours : { kind: 'text', text: 'not checked here', mark: 'none' },
    theirs: teeTheirs
  }

  const identity = checks.find((r) => r.key === 'identity_authority')
  const bindingFact = identity?.facts?.find((f) => f.factLabel === 'binding')
  const factLine = (fact: typeof bindingFact, factKey: 'binding', name: string): CheckLine | null =>
    fact
      ? {
          propertyKey: 'identity_authority',
          id: `identity_authority:${factKey}`,
          name,
          mark: markOfCell(fact.cell),
          yours: { kind: 'cell', cell: fact.cell, propertyKey: 'identity_authority', factKey },
          theirs: null
        }
      : null

  return [
    {
      key: 'rewritten',
      question: 'Could anyone have rewritten this?',
      lines: present([
        propertyLine(checks, 'content_binding', 'Contents match the record’s id'),
        propertyLine(checks, 'producer_signature', 'Signed with the node’s key'),
        propertyLine(checks, 'local_inclusion', 'Covered by a signed checkpoint'),
        propertyLine(checks, 'checkpoint_signature', 'The checkpoint’s signature'),
        propertyLine(checks, 'continuity', 'Checkpoint builds on the one before'),
        propertyLine(checks, 'external_registration', 'Checkpoint held by an outside witness'),
        captureLine
      ])
    },
    {
      key: 'same_story',
      question: 'Do both sides tell the same story?',
      lines: present([
        propertyLine(checks, 'outcome_corroboration', 'Their signed record received'),
        comparedLine(commits, 'request digest', 'request_digest', 'Same request digest'),
        comparedLine(commits, 'response digest', 'response_digest', 'Same answer digest'),
        propertyLine(checks, 'task_binding', 'Record tied to the request')
      ])
    },
    {
      key: 'advertised_model',
      question: 'Was it the model they advertised?',
      lines: [
        comparedLine(commits, 'model identity', 'model_identity', 'Same model identity'),
        ...(weights ? [weightsLine(weights, weightsDigests)] : []),
        servedLine,
        refereeLine(row, otherRow, [counterparty], [otherCounterparty]),
        teeLine
      ]
    },
    {
      key: 'stands_behind',
      question: 'Who stands behind it?',
      lines: present([
        factLine(bindingFact, 'binding', 'Signing key bound to an owner')
      ])
    }
  ]
}

export type MarkCounts = Record<CheckMark, number> & {
  /** Unchecked lines where one side was recomputed here and passed; also counted under its mark. */
  oneRecord: number
  total: number
}

export function countMarks(lines: readonly CheckLine[]): MarkCounts {
  const counts: MarkCounts = { here: 0, node: 0, failed: 0, not_set_up: 0, none: 0, oneRecord: 0, total: lines.length }
  for (const line of lines) {
    counts[line.mark] += 1
    const unchecked = line.mark === 'none' || line.mark === 'not_set_up'
    if (unchecked && (sideMark(line.yours) === 'here' || sideMark(line.theirs) === 'here')) counts.oneRecord += 1
  }
  return counts
}

/** What a set of checks found, in the four check states (#424), every count
 *  over its total: "2/16 passed · 2/16 passed on one record only ·
 *  4/16 reported, not checked here · 7/16 not checked here · 1/16 failed".
 *  A ○ line is one or the other: passed on one record only, or not checked
 *  here (whether or not this node has it set up). */
export function summarizeMarks(counts: MarkCounts): string {
  const notChecked = counts.not_set_up + counts.none - counts.oneRecord
  const parts = [`${counts.here}/${counts.total} passed`]
  if (counts.oneRecord > 0) parts.push(`${counts.oneRecord}/${counts.total} passed on one record only`)
  if (counts.node > 0) parts.push(`${counts.node}/${counts.total} reported, not checked here`)
  if (notChecked > 0) parts.push(`${notChecked}/${counts.total} not checked here`)
  if (counts.failed > 0) parts.push(`${counts.failed}/${counts.total} failed`)
  return parts.join(' · ')
}
