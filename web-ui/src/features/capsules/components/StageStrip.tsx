// The stage strip under a split request's row (design §7.2): one cell per
// stage, the hand-offs line, and the request's terminal state beside it.
// It is added beneath the row and never replaces the row's own state.
import { stageStrip } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, tipped, type PaneViews } from '@/features/capsules/components/ViewerTree'
import { InfoHover } from '@/features/capsules/components/InfoHover'
import type { SplitRowJson } from '@/features/capsules/lib/split-stage'
import { splitView, stageRowHeadline } from '@/features/capsules/lib/split-stage'
import { HANDOFF_TOOLTIPS, SPLIT_TOOLTIPS, STAGE_CELL_TOOLTIPS } from '@/features/capsules/lib/tooltip-copy'

const HANDOFF_TONE: Record<string, string> = {
  agree: 'text-foreground',
  gap: 'text-fg-dim',
  break: 'text-[var(--color-danger)]',
  malformed: 'text-[var(--color-danger)]'
}

const VIEWS: PaneViews = {
  'stage-row': styled('type-caption font-mono text-fg-dim'),
  stages: styled('flex flex-col gap-1 rounded border border-border-soft px-3 py-2 font-mono text-xs'),
  'stages-headline': styled('text-fg-dim'),
  'stage-cells': styled('inline-flex flex-wrap items-center gap-x-2 text-foreground'),
  'stages-faint': styled('text-fg-faint'),
  'stage-cell': tipped(({ props, children }) => <span {...props}>{children}</span>),
  'stage-cell-words': styled('text-fg-dim'),
  'stage-handoffs': styled('inline-flex flex-wrap items-center gap-x-2'),
  'stage-handoff': tipped(({ attrs, props, children }) => (
    <span className={HANDOFF_TONE[attrs['data-tone']]} {...props}>
      {children}
    </span>
  )),
  'slot:cells-info': () => (
    <InfoHover census="split:stage_cell" describes="the stage cells" label={SPLIT_TOOLTIPS.stageCell} />
  ),
  'slot:handoffs-info': () => (
    <InfoHover census="split:handoffs" describes="the hand-offs line" label={SPLIT_TOOLTIPS.handoffs} />
  )
}

export function StageStrip({ split }: { split: SplitRowJson }) {
  if (split.viewer === 'stage') {
    return (
      <ViewerTree node={stageStrip({ view: 'stage', headline: stageRowHeadline(split.stage_block) })} views={VIEWS} />
    )
  }
  const view = splitView(split)
  if (view === null) return null
  return (
    <ViewerTree
      node={stageStrip({
        view: 'requester',
        label: 'Split stages',
        headline: view.headline,
        // Each cell's node is the coordinator's assignment, not a node the
        // stage record itself is linked to: the strip says so on its face.
        cellsSource: 'per coordinator:',
        cells: view.cells.map((cell) => ({
          state: cell.state,
          text: [cell.nodeId, ' ', cell.layers, cell.mark ? ` ${cell.mark}` : ''],
          words: cell.state !== 'ok' ? cell.words : null,
          tip: { key: `split:cell:${cell.state}`, text: STAGE_CELL_TOOLTIPS[cell.state] }
        })),
        handoffsLabel: 'hand-offs:',
        handoffs: view.handoffs.map((item) => ({
          state: item.state,
          text: [item.label, ' ', item.words, item.state === 'agree' ? ' ✓' : ''],
          tip: { key: `split:handoff:${item.state}`, text: HANDOFF_TOOLTIPS[item.state] }
        })),
        terminalState: view.terminalState,
        terminalText: ['request: ', view.terminalState.replace(/_/g, ' ')]
      })}
      views={VIEWS}
    />
  )
}
