// Toggle ② the security view (v3 §4) --
// renders INLINE under the row, keeping the two-sided columns, never a
// modal (v3 §4 "Where"). The headline carries the count and the legend once;
// the checks sit in four groups, one per question they answer, each opening
// on its own; the record itself (identity, header, what it commits to, and
// the raw bytes behind a readable/raw switch) is one click further.
import { CHECK_SOURCE_LEGEND, CHECK_SOURCE_WORDS } from '@/features/capsules/lib/tooltip-copy'
import { useEffect, useState, type MouseEvent } from 'react'
import { checkList, type CheckSide } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, type PaneViews } from '@/features/capsules/components/ViewerTree'
import {
  buildCheckGroups,
  CHECK_MARK_GLYPH,
  countMarks,
  summarizeMarks,
  type CheckGroup,
  type CheckMark,
  type LineSide
} from '@/features/capsules/lib/check-groups'
import { Button } from '@/components/ui/button'
import { StatusBadge, type StatusBadgeTone } from '@/components/ui/StatusBadge'
import { cn } from '@/lib/cn'
import type { CapsuleRecord } from '@/features/capsules/api/types'
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import type { WeightsStanding } from '@/features/capsules/lib/tooltip-copy'
import { weightsClaims } from '@/features/capsules/lib/exchange-row-state'
import { checkRowDomId } from '@/features/capsules/lib/exchange-pages'
import type { PeerRecomputeState, RecomputedIdentity } from '@/features/capsules/lib/recompute-identity'
import { toneForState } from '@/features/capsules/lib/assurance-tone'
import {
  buildChecksRows,
  buildCommitsToRows,
  buildHeaderRows,
  buildIdentityRow,
  sharedTheirsDetail,
  theirsFetchable,
  type ChecksRow,
  type ChecksSideCell
} from '@/features/capsules/lib/security-checks-view'
import { ChipExplanationPopover } from '@/features/capsules/components/ChipExplanationPopover'
import { RECEIPT_PAGE_SENTENCE, SaveReceiptPage, receiptPageOffered } from '@/features/capsules/components/SaveReceiptPage'

/** A pass is coloured only when it was recomputed here (#424); a failure keeps
 *  its colour whoever found it. */
function badgeToneFor({ state, recomputed }: ChecksSideCell): StatusBadgeTone {
  if (!recomputed && state !== 'FAIL') return 'muted'
  const tone = toneForState(state)
  return tone === 'neutral' ? 'muted' : (tone as StatusBadgeTone)
}

/** One grid for the column header and every check line, so the two record
 *  columns line up (#665). */
const CHECK_COLUMNS = 'grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)]'

const MARK_TONE: Record<CheckMark, StatusBadgeTone> = {
  here: 'good',
  node: 'muted',
  failed: 'bad',
  not_set_up: 'muted',
  none: 'muted'
}

/** A digest in the readable view: the first and last few characters, with
 *  the whole one a hover away. */
function shortDigest(value: string): string {
  return value.length > 16 ? `${value.slice(0, 8)}…${value.slice(-4)}` : value
}

/** What the page needs to make one chip open its explanation. */
type Chip = {
  cell: ChecksSideCell
  propertyKey: string
  factKey?: 'binding'
  /** Left out when this sentence is already the column note (said once). */
  detail?: string
}

/** A line's side as the pane module takes it; a cell's chip is kept by name. */
function paneSide(
  side: LineSide | null,
  name: string,
  chips: Map<string, Chip>,
  theirsColumnNote: string | null
): CheckSide {
  if (!side) return { kind: 'none', text: '—' }
  if (side.kind === 'text') return { kind: 'text', text: side.text, tone: MARK_TONE[side.mark] }
  if (side.kind === 'digest') {
    return {
      kind: 'digest',
      short: shortDigest(side.value),
      whole: side.value,
      compared: side.compared ? { text: side.compared.text, tone: MARK_TONE[side.compared.mark] } : null
    }
  }
  const { cell } = side
  chips.set(name, {
    cell,
    propertyKey: side.propertyKey,
    factKey: side.factKey,
    detail: theirsColumnNote === null || cell.detail !== theirsColumnNote ? cell.detail : undefined
  })
  return {
    kind: 'cell',
    chip: name,
    label: cell.label,
    tone: badgeToneFor(cell),
    recomputed: cell.recomputed,
    detail: cell.detail ?? null,
    source:
      cell.state === 'PASS' || cell.state === 'FAIL'
        ? ['· ', cell.recomputed ? CHECK_SOURCE_WORDS.here : CHECK_SOURCE_WORDS.node]
        : null
  }
}

/** A press on the toggle that is this box's own, not one further in. */
const onOwnToggle = (toggle: () => void) => (event: MouseEvent<HTMLElement>) => {
  if ((event.target as Element).closest('button')?.parentElement === event.currentTarget) toggle()
}

/** `yours` is never a fact of the page's alone: a result is said to be
 *  recomputed here or taken from the node, and the two never look alike. */
const VIEWS: PaneViews = {
  'checks-head': styled('flex flex-col gap-1.5'),
  'block-heading': styled('type-caption font-mono uppercase tracking-wide text-fg-faint'),
  'checks-headline': styled('text-xs text-foreground'),
  'checks-legend': styled('type-caption text-fg-faint'),
  'check-columns': styled(cn('grid gap-x-3 px-[calc(0.5rem+1px)]', CHECK_COLUMNS)),
  'check-column': styled('min-w-0'),
  'check-column-label': styled('type-caption block font-mono uppercase tracking-wide text-fg-faint'),
  'check-column-id': styled('type-caption text-fg-faint'),
  'check-column-id-text': styled('break-all font-mono text-foreground'),
  'check-column-note': styled('type-caption text-fg-faint'),
  'check-groups': styled('flex flex-col gap-2'),
  'check-group-head': styled('ui-control-ghost flex flex-wrap items-baseline justify-between gap-x-3 text-left'),
  'check-question': styled('text-xs font-medium text-foreground'),
  'check-summary': styled('type-caption text-fg-faint'),
  'check-line': ({ attrs, props, children }) => (
    <div
      className={cn(
        'grid items-baseline gap-x-3 rounded',
        CHECK_COLUMNS,
        attrs['data-highlighted'] && 'ring-1 ring-accent/60 bg-accent/10'
      )}
      {...props}
    >
      {children}
    </div>
  ),
  'check-name': styled('type-caption text-fg-faint'),
  'check-mark': styled('mr-1 font-mono'),
  'check-side': styled('min-w-0'),
  'check-cell': ({ props, children }) => (
    // No coloured bar (it read as a selection cursor); the source is said in
    // words beside any result. flex-wrap: at 393 px the chip and its source
    // words are wider than the column, so the words drop under the chip instead
    // of painting over the next column, and below 640 px the chip's own padding
    // is trimmed so a short chip such as "passed" fits a ~70 px column (#670).
    <p
      className={cn(
        'flex min-w-0 flex-wrap items-baseline gap-x-1.5 text-xs',
        props['data-recomputed'] === 'true' ? 'text-foreground' : 'text-fg-dim'
      )}
      {...props}
    >
      {children}
    </p>
  ),
  'check-source': styled('type-caption text-fg-faint'),
  'check-none': styled('text-xs text-fg-faint'),
  // #672: a text side can carry a whole 64-hex id; the pill must break inside
  // its column instead of running past the Checks box.
  'check-text': ({ attrs, children }) => (
    <StatusBadge className="max-w-full min-w-0 wrap-anywhere" size="caption" tone={attrs['data-tone'] as StatusBadgeTone}>
      {children}
    </StatusBadge>
  ),
  'check-digest': styled('inline-flex flex-wrap items-baseline gap-1.5'),
  'check-digest-value': styled('font-mono text-xs text-foreground'),
  badge: ({ attrs, children }) => (
    <StatusBadge size="caption" tone={attrs['data-tone'] as StatusBadgeTone}>
      {children}
    </StatusBadge>
  ),
  'record-head': styled('ui-control-ghost text-left text-xs font-medium text-foreground'),
  'record-raw': styled('max-h-64 overflow-auto rounded border border-border-soft bg-background p-2 font-mono text-xs text-fg-dim'),
  'record-block': styled('flex flex-col gap-1.5'),
  'record-pair': styled('grid grid-cols-2 gap-x-3'),
  'record-side': styled('min-w-0'),
  'record-identity': styled('wrap-anywhere font-mono text-xs text-foreground'),
  'record-identity-note': styled('block text-fg-faint'),
  'record-row': styled('flex flex-col gap-0.5'),
  'record-label': styled('type-caption text-fg-faint'),
  'record-value': styled('wrap-anywhere text-xs text-foreground'),
  'record-note-after': styled('ml-1 text-fg-faint'),
  'record-digest': styled('truncate font-mono text-xs text-foreground'),
  'checks-save': styled('flex flex-col gap-1.5 border-t border-border-soft pt-2'),
  'checks-save-note': styled('text-xs text-fg-faint')
}

/** The one weights digest a record names; `undefined` for none or two. */
function soleWeights(record: unknown): string | undefined {
  const claims = [...weightsClaims(record as Record<string, unknown> | null | undefined)]
  return claims.length === 1 ? claims[0] : undefined
}

export type SecurityChecksViewProps = {
  /** A confirmed row's weights standing, the one its verdict words use. */
  weights?: WeightsStanding
  row: ExchangeLedgerRow
  identity: RecomputedIdentity
  localRecord: CapsuleRecord | null
  /** Lifted to `ExchangeStreamRow` (mounted for every visible row, not just
   *  an expanded one) so a fetch this panel triggers can also flip that
   *  row's always-visible status badge once it resolves -- see
   *  `exchange-row-state.ts`'s `deriveRightCellState`. Optional only so a
   *  caller that hasn't wired a live fetch degrades to "not fetched" (never
   *  a fabricated match) -- `ExchangeStreamRow` always supplies a real one. */
  theirsRecompute?: PeerRecomputeState
  /** The property key the row's chip strip just jumped to -- rings the
   *  matching line, and opens the group it sits in so the jump lands.
   *  `null`/absent when no chip jump is pending. */
  highlightedPropertyKey?: string | null
  /** The row's check results, computed once by `ExchangeStreamRow` and
   *  shared with its chip strip so the two can never disagree (look finding
   *  1). Computed here only when a caller doesn't supply them. */
  checksRows?: readonly ChecksRow[]
  /** The other row of this row's twin pair, when the caller has it. */
  otherRow?: ExchangeLedgerRow | null
}

const NOT_FETCHED_DEFAULT: PeerRecomputeState = {
  status: 'not_fetched',
  idMatch: null,
  signatureOk: null,
  peerRecord: null,
  fetch: () => {}
}

export function SecurityChecksView({
  row,
  identity,
  localRecord,
  theirsRecompute = NOT_FETCHED_DEFAULT,
  highlightedPropertyKey = null,
  checksRows: suppliedChecksRows,
  otherRow = null,
  weights
}: SecurityChecksViewProps) {
  const [rawMode, setRawMode] = useState(false)
  const [recordOpen, setRecordOpen] = useState(false)
  // Every group starts closed, except one holding a failed check: a failure
  // is never left behind a closed group. The reader's own toggle wins.
  const [chosen, setChosen] = useState<Readonly<Record<string, boolean>>>({})
  const canFetchTheirs = theirsFetchable(row.raw) !== null

  const identityRow = buildIdentityRow(row.raw, identity, theirsRecompute)
  const headerRows = buildHeaderRows(row.raw, localRecord, theirsRecompute)
  const commitsToRows = buildCommitsToRows(row.raw, localRecord, theirsRecompute)
  const checksRows = suppliedChecksRows ?? buildChecksRows(row.raw, identity, theirsRecompute)
  const theirsColumnNote = sharedTheirsDetail(checksRows)
  const groups = buildCheckGroups({ row: row.raw, otherRow: otherRow?.raw,
    counterparty: row.counterparty,
    otherCounterparty: otherRow?.counterparty,
    checks: checksRows, commits: commitsToRows, weights,
    weightsDigests: {
      yours: soleWeights(localRecord ?? row.raw.mine.record),
      theirs: soleWeights(theirsRecompute.status === 'found' ? theirsRecompute.peerRecord : null)
    } })
  const headline = summarizeMarks(countMarks(groups.flatMap((group) => group.lines)))

  const isOpen = (group: CheckGroup) => chosen[group.key] ?? group.lines.some((line) => line.mark === 'failed')
  const openKeys = groups.filter(isOpen).map((group) => group.key).join(',')

  // A chip jump opens the group holding its line, then scrolls to it.
  useEffect(() => {
    if (!highlightedPropertyKey) return
    const group = groups.find((g) => g.lines.some((line) => line.propertyKey === highlightedPropertyKey))
    if (group) setChosen((prev) => (prev[group.key] ? prev : { ...prev, [group.key]: true }))
    // eslint-disable-next-line react-hooks/exhaustive-deps -- re-run only when the jump target changes
  }, [highlightedPropertyKey])
  useEffect(() => {
    if (!highlightedPropertyKey) return
    document
      .getElementById(checkRowDomId(row.exchangeKey, highlightedPropertyKey))
      ?.scrollIntoView?.({ block: 'center' })
    // eslint-disable-next-line react-hooks/exhaustive-deps -- scroll once the target's group is open
  }, [highlightedPropertyKey, openKeys])

  function toggleGroup(group: CheckGroup) {
    setChosen((prev) => ({ ...prev, [group.key]: !isOpen(group) }))
  }

  async function copyBoth() {
    const payload = JSON.stringify({ mine: row.raw.mine, theirs: row.raw.theirs }, null, 2)
    try {
      await navigator.clipboard.writeText(payload)
    } catch {
      // clipboard access denied/unavailable -- no crash, nothing else to do here.
    }
  }

  const chips = new Map<string, Chip>()
  const tree = checkList({
    label: `Security checks for ${row.exchangeKey}`,
    heading: 'checks',
    headline,
    legend: CHECK_SOURCE_LEGEND,
    columns: {
      yours: 'your record',
      yoursId: identityRow.yours.value,
      theirs: 'their record',
      // Which record these checks are about, so a record an ask brought is
      // never mistaken for the one the pane named.
      theirsId: identityRow.theirs ? identityRow.theirs.value : null,
      theirsNote: theirsColumnNote
    },
    groups: groups.map((group) => ({
      key: group.key,
      open: isOpen(group),
      question: [isOpen(group) ? '▾' : '▸', ' ', group.question],
      summary: summarizeMarks(countMarks(group.lines)),
      lines: group.lines.map((line) => ({
        anchor: line.propertyKey !== null ? checkRowDomId(row.exchangeKey, line.propertyKey) : null,
        name: line.name,
        mark: line.mark,
        glyph: CHECK_MARK_GLYPH[line.mark],
        highlighted: line.propertyKey !== null && highlightedPropertyKey === line.propertyKey,
        yours: paneSide(line.yours, `${group.key}:${line.id}:yours`, chips, null),
        theirs: paneSide(line.theirs, `${group.key}:${line.id}:theirs`, chips, theirsColumnNote)
      }))
    })),
    record: {
      title: [recordOpen ? '▾' : '▸', ' The record itself'],
      open: recordOpen,
      raw: recordOpen && rawMode ? JSON.stringify({ mine: row.raw.mine, theirs: row.raw.theirs }, null, 2) : null,
      identity: {
        heading: 'identity',
        yours: identityRow.yours,
        theirs: identityRow.theirs
      },
      header: {
        heading: 'header',
        rows: headerRows.map((headerRow) => ({
          label: headerRow.label,
          yours: headerRow.yours.value,
          theirs: headerRow.theirs
            ? { value: headerRow.theirs.value, note: headerRow.theirs.note ?? null }
            : null
        }))
      },
      commits: {
        heading: 'what it commits to',
        rows: commitsToRows.map((commitsRow) => ({
          label: commitsRow.label,
          yours: commitsRow.yours,
          theirs: commitsRow.theirs
            ? { ...commitsRow.theirs, whole: `${commitsRow.theirs.value} ${commitsRow.theirs.note}` }
            : null
        }))
      }
    },
    saveNote: RECEIPT_PAGE_SENTENCE
  })

  const toggleStyle = (pressed: boolean) => (pressed ? 'outline' : 'ghost')

  return (
    <ViewerTree
      node={tree}
      views={{
        ...VIEWS,
        checks: ({ props, children }) => (
          <div
            className="flex flex-col gap-3 rounded border border-border-soft bg-panel px-3 py-3"
            onClick={(event) => event.stopPropagation()}
            {...props}
          >
            {children}
          </div>
        ),
        'check-group': ({ attrs, props, children }) => (
          <div
            className="flex flex-col gap-1.5 rounded border border-border-soft px-2 py-1.5"
            onClick={onOwnToggle(() => {
              const group = groups.find((each) => each.key === attrs['data-check-group'])
              if (group) toggleGroup(group)
            })}
            {...props}
          >
            {children}
          </div>
        ),
        record: ({ props, children }) => (
          <div
            className="flex flex-col gap-2 rounded border border-border-soft px-2 py-1.5"
            onClick={onOwnToggle(() => setRecordOpen((open) => !open))}
            {...props}
          >
            {children}
          </div>
        ),
        // v3 §4: every chip opens the four-part explanation; the chip stands
        // alone and its sentence is in its tooltip.
        'check-chip': ({ attrs, children }) => {
          const chip = chips.get(attrs['data-chip'])!
          return (
            <ChipExplanationPopover
              cell={chip.cell}
              detail={chip.detail}
              factKey={chip.factKey}
              propertyKey={chip.propertyKey}
            >
              <StatusBadge className="max-sm:px-1.5" size="caption" tone={attrs['data-tone'] as StatusBadgeTone}>
                {children}
              </StatusBadge>
            </ChipExplanationPopover>
          )
        },
        // A real peer-asserted join key exists but this browser has not fetched
        // it yet: an explicit action, never an automatic background fetch (a
        // mesh call is not a free local read).
        'slot:fetch': () =>
          canFetchTheirs && theirsRecompute.status !== 'fetching' ? (
            <Button
              className="ui-control h-6 w-fit gap-1 px-2 text-[length:var(--density-type-caption)]"
              data-peer-fetch-action="mesh_ledger_fetch"
              onClick={() => theirsRecompute.fetch()}
              size="sm"
              type="button"
              variant="outline"
            >
              Get their record and check it here
            </Button>
          ) : null,
        'slot:record-tools': () => (
          <div className="flex items-center justify-end gap-2">
            <div className="flex overflow-hidden rounded border border-border-soft" role="group">
              <Button
                aria-pressed={!rawMode}
                className="ui-control h-6 rounded-none px-2 text-[length:var(--density-type-caption)]"
                onClick={() => setRawMode(false)}
                size="sm"
                type="button"
                variant={toggleStyle(!rawMode)}
              >
                readable
              </Button>
              <Button
                aria-pressed={rawMode}
                className="ui-control h-6 rounded-none px-2 text-[length:var(--density-type-caption)]"
                onClick={() => setRawMode(true)}
                size="sm"
                type="button"
                variant={toggleStyle(rawMode)}
              >
                raw
              </Button>
            </div>
            <Button
              className="ui-control h-6 gap-1 px-2 text-[length:var(--density-type-caption)]"
              onClick={copyBoth}
              size="sm"
              type="button"
              variant="outline"
            >
              ⧉ copy both
            </Button>
          </div>
        ),
        // "Save receipt page": this exchange's receipt as a page for an outside
        // party (Steven's 10-29 ruling, item 1).
        'slot:save': () => <SaveReceiptPage exchangeKey={row.exchangeKey} row={row.raw} />,
        // A row known to have no receipt offers none, sentence included (#809).
        ...(receiptPageOffered(row.raw) ? {} : { 'checks-save': () => null })
      }}
    />
  )
}
