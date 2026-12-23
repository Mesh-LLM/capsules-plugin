// Row-level chip strip (design §3A):
// `content · sig · inclusion · registered · theirs`, a condensed three-mark
// summary of five named properties -- distinct from the `▸ checks` panel's
// own five-state detail (`assurance-tone.ts`'s CHIP_GLYPH/CHIP_TONE), which
// this strip links into rather than duplicates.
import type { WitnessCoverage } from '@/features/capsules/lib/integrity-view'
import type { ChecksRow } from '@/features/capsules/lib/security-checks-view'

export type EntryRowChipKey = 'content' | 'sig' | 'inclusion' | 'registered' | 'theirs'
/** `◐`: reported by this node (a result, or checkpoint or witness coverage by
 *  its count), not checked here. */
export type EntryRowChipMark = '✓' | '✗' | '○' | '◐'

export const ENTRY_ROW_CHIP_ORDER: readonly EntryRowChipKey[] = ['content', 'sig', 'inclusion', 'registered', 'theirs']

/** The words each chip shows on the row face: plain, never the property's
 *  engineer name (UX §7.6-2). Console copy. */
export const ENTRY_ROW_CHIP_LABEL: Record<EntryRowChipKey, string> = {
  content: 'contents match',
  sig: 'signed',
  inclusion: 'in a checkpoint',
  registered: 'Witnessed',
  theirs: 'their record'
}

// The one property each chip names, verbatim design §3A -- never re-derive
// this mapping ad hoc at a call site.
const CHIP_PROPERTY_KEY: Record<EntryRowChipKey, string> = {
  content: 'content_binding',
  sig: 'producer_signature',
  inclusion: 'local_inclusion',
  registered: 'external_registration',
  theirs: 'outcome_corroboration'
}

/** The `security-checks-view.ts` `ChecksRow.key` (== the nine/ten-property
 *  map's key) this chip is a link into -- also the id fragment
 *  `checkRowDomId` (`exchange-pages.ts`) targets for the jump. */
export function entryRowChipPropertyKey(chip: EntryRowChipKey): string {
  return CHIP_PROPERTY_KEY[chip]
}

/** PASS recomputed here -> green check, a reported PASS -> neutral ◐, FAIL -> red cross, everything else (NOT_PRESENT /
 *  NOT_CHECKED / INCONCLUSIVE, or a property the checks don't carry) -> the
 *  neutral ○. Finding 1 (look 2026-09-26): the strip reads the SAME check
 *  results the `▸ checks` panel renders (`buildChecksRows`, this node's side)
 *  -- never the pane's `properties` map, which the native pane leaves null,
 *  so the strip read all ○ while the panel below it said passed. */
/** `checkpointCovered` is the row's coverage from the node's count (the same
 *  figure the checks panel's "a checkpoint covers this record" reads): with
 *  it, an otherwise unchecked checkpoint chip reads `◐` (covered), never the
 *  ○ that also means "not covered". */
/** `witnessCoverage` does the same for the witnessed chip (#411): a record
 *  the latest witnessed checkpoint covers, by the node's count, reads `◐`. */
export function entryRowChipMark(
  checks: readonly ChecksRow[],
  chip: EntryRowChipKey,
  checkpointCovered: boolean | null = null,
  witnessCoverage: WitnessCoverage | null = null
): EntryRowChipMark {
  const cell = checks.find((row) => row.key === CHIP_PROPERTY_KEY[chip])?.yours
  if (cell?.state === 'PASS') return cell.recomputed ? '✓' : '◐'
  if (cell?.state === 'FAIL') return '✗'
  if (chip === 'inclusion' && checkpointCovered === true) return '◐'
  if (chip === 'registered' && witnessCoverage?.kind === 'covered') return '◐'
  return '○'
}
