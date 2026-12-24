import { useState, type ReactNode } from 'react'
import { attackCards } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, type PaneViews } from '@/features/capsules/components/ViewerTree'
import { VerdictRecordDialog } from '@/features/capsules/components/VerdictRecordDialog'
import { InfoHover } from '@/features/capsules/components/InfoHover'
import { Card } from '@/components/ui/card'
import { cn } from '@/lib/cn'
import type { AttackCard, AttackTone } from '@/features/capsules/lib/attack-cards'

const TONE_TEXT: Record<AttackTone, string> = {
  good: 'text-good',
  warn: 'text-warn',
  bad: 'text-bad',
  muted: 'text-fg-dim'
}

const TONE_BADGE: Record<AttackTone, string> = {
  good: 'border-good/30 bg-good/10 text-good',
  warn: 'border-warn/30 bg-warn/10 text-warn',
  bad: 'border-bad/30 bg-bad/10 text-bad',
  muted: 'border-border-soft bg-panel-strong text-fg-dim'
}

/** The three ways a stranger can cheat, each with how it would show up and whether it did. */
export function AttackCards({
  cards,
  onAction
}: {
  cards: readonly AttackCard[]
  onAction: (target: NonNullable<AttackCard['action']>['target']) => void
}) {
  const slots: Record<string, () => ReactNode> = {}
  for (const card of cards) {
    if (card.badgeNote) {
      const note = card.badgeNote
      slots[`slot:badge-info:${card.id}`] = () => <InfoHover describes={card.badge} label={note} />
    }
    card.rows.forEach((row, n) => {
      if (row.tip) {
        const rowTip = row.tip
        slots[`slot:fact-info:${card.id}:${n}`] = () => <InfoHover describes={row.label} label={rowTip} />
      }
      if (row.recordIds && row.recordIds.length > 0) {
        const ids = row.recordIds
        slots[`slot:records:${card.id}:${n}`] = () => <VerdictLinks ids={ids} />
      }
    })
    const action = card.action
    if (action)
      slots[`slot:action:${card.id}`] = () => (
        <button
          className="mt-auto self-start pt-1 text-sm text-accent underline underline-offset-2"
          onClick={() => onAction(action.target)}
          type="button"
        >
          {action.label}
        </button>
      )
  }
  return (
    <ViewerTree
      node={attackCards({
        label: 'Three ways a stranger could cheat you',
        cards: cards.map((card) => ({
          id: card.id,
          tone: card.tone,
          title: card.title,
          badge: card.badge,
          badgeNote: card.badgeNote,
          summary: card.summary,
          factsHeading: 'Would show up as',
          facts: card.rows.map((row) => ({
            label: row.label,
            value: row.value,
            tone: row.tone,
            tip: row.tip,
            note: row.note,
            records: row.recordIds?.length
          })),
          hasAction: Boolean(card.action)
        }))
      })}
      views={{ ...ATTACK_VIEWS, ...slots }}
    />
  )
}

const ATTACK_VIEWS: PaneViews = {
  attacks: styled('grid gap-3 md:grid-cols-3'),
  attack: ({ attrs, props, children }) => (
    <Card
      className={cn(
        'flex flex-col gap-2 rounded-[var(--radius-lg)] border-border bg-panel p-4 shadow-none',
        attrs['data-tone'] === 'bad' && 'border-bad/40'
      )}
      {...props}
    >
      {children}
    </Card>
  ),
  'attack-head': styled('flex items-center justify-between gap-2'),
  'attack-title': styled('type-panel-title text-foreground'),
  'attack-badge-group': styled('inline-flex items-center gap-1'),
  'attack-badge': ({ attrs, props, children }) => (
    <span className={cn('rounded-full border px-2 py-0.5 text-xs', TONE_BADGE[attrs['data-tone'] as AttackTone])} {...props}>
      {children}
    </span>
  ),
  'attack-summary': styled('text-sm text-fg-dim'),
  'attack-facts-heading': styled('mt-1 text-[11px] font-medium uppercase tracking-wide text-fg-faint'),
  'attack-facts': styled('grid gap-1 text-sm'),
  'attack-fact': styled('flex flex-wrap items-baseline justify-between gap-x-3'),
  'attack-fact-label': styled('inline-flex items-center gap-1 text-foreground'),
  'attack-fact-value': ({ attrs, props, children }) => (
    <dd
      className={cn(
        'ml-auto text-right font-mono text-xs',
        // A count with links under it takes its own line, so the two never wrap apart.
        attrs['data-records'] !== undefined && 'basis-full',
        TONE_TEXT[attrs['data-tone'] as AttackTone]
      )}
      {...props}
    >
      {children}
    </dd>
  ),
  'attack-fact-note': styled('basis-full text-xs text-fg-faint')
}

/** One "View the verdict" link per record a count is made of. */
function VerdictLinks({ ids }: { ids: readonly string[] }) {
  const [openId, setOpenId] = useState<string | null>(null)
  return (
    <div className="mt-0.5 flex flex-wrap justify-end gap-x-2 font-sans">
      {ids.map((id, index) => (
        <button
          className="text-accent underline underline-offset-2"
          key={id}
          onClick={() => setOpenId(id)}
          type="button"
        >
          {ids.length === 1 ? 'View the verdict' : `View verdict ${index + 1}`}
        </button>
      ))}
      {openId ? <VerdictRecordDialog capsuleId={openId} onOpenChange={(open) => setOpenId(open ? openId : null)} open /> : null}
    </div>
  )
}
