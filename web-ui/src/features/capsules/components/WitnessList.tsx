// One line per witness the operator named (and any that holds a receipt):
// its name, what it holds, and why a receipt does not count yet. A witness
// counts only once its receipt checked; the plugin never names a default
// witness and contacts none until the operator adds one.
import { witnessList } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, type PaneViews } from '@/features/capsules/components/ViewerTree'
import type { WitnessRow } from '@/features/capsules/lib/integrity-view'

const TONE_COLOR: Record<WitnessRow['tone'], string> = {
  good: 'var(--color-good-text)',
  pending: 'var(--color-warn)',
  bad: 'var(--color-bad-text)',
  muted: 'var(--color-fg-faint)'
}

const WITNESS_VIEWS: PaneViews = {
  'witness-list': styled('flex flex-col gap-1.5'),
  'witness-heading': styled('type-label text-fg-faint'),
  'witness-rows': styled('flex flex-col gap-1'),
  'witness-row': styled('flex min-w-0 flex-wrap items-baseline gap-x-2'),
  'witness-name': styled('font-medium text-foreground'),
  'witness-status': ({ attrs, props, children }) => (
    <span {...props} style={{ color: TONE_COLOR[attrs['data-tone'] as WitnessRow['tone']] }}>
      {children}
    </span>
  ),
  'witness-detail': styled('type-caption text-fg-faint'),
  'witness-key': styled('type-caption text-fg-faint'),
  'witness-note': styled('type-caption text-fg-faint'),
  'witness-problem': ({ props, children }) => (
    <p className="type-caption" {...props} style={{ color: TONE_COLOR.bad }}>
      {children}
    </p>
  )
}

export function WitnessList({
  rows,
  note,
  problems = []
}: {
  rows: WitnessRow[]
  note?: string | null
  problems?: readonly string[]
}) {
  return <ViewerTree node={witnessList({ heading: 'Witnesses', rows, note, problems })} views={WITNESS_VIEWS} />
}
