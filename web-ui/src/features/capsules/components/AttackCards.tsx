import { useState } from 'react'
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
  return (
    <section aria-label="Three ways a stranger could cheat you" className="grid gap-3 md:grid-cols-3">
      {cards.map((card) => (
        <Card
          className={cn(
            'flex flex-col gap-2 rounded-[var(--radius-lg)] border-border bg-panel p-4 shadow-none',
            card.tone === 'bad' && 'border-bad/40'
          )}
          data-attack={card.id}
          key={card.id}
        >
          <div className="flex items-center justify-between gap-2">
            <h3 className="type-panel-title text-foreground">{card.title}</h3>
            <span className="inline-flex items-center gap-1">
              <span className={cn('rounded-full border px-2 py-0.5 text-xs', TONE_BADGE[card.tone])}>{card.badge}</span>
              {card.badgeNote ? <InfoHover describes={card.badge} label={card.badgeNote} /> : null}
            </span>
          </div>
          <p className="text-sm text-fg-dim">{card.summary}</p>
          <p className="mt-1 text-[11px] font-medium uppercase tracking-wide text-fg-faint">Would show up as</p>
          <dl className="grid gap-1 text-sm">
            {card.rows.map((row) => (
              <div className="flex flex-wrap items-baseline justify-between gap-x-3" key={row.label}>
                <dt className="inline-flex items-center gap-1 text-foreground">
                  {row.label}
                  {row.tip ? <InfoHover describes={row.label} label={row.tip} /> : null}
                </dt>
                <dd
                  className={cn(
                    'ml-auto text-right font-mono text-xs',
                    // A count with links under it takes its own line, so the two never wrap apart.
                    row.recordIds && row.recordIds.length > 0 && 'basis-full',
                    TONE_TEXT[row.tone ?? 'muted']
                  )}
                >
                  {row.value}
                  {row.recordIds && row.recordIds.length > 0 ? <VerdictLinks ids={row.recordIds} /> : null}
                </dd>
                {row.note ? <p className="basis-full text-xs text-fg-faint">{row.note}</p> : null}
              </div>
            ))}
          </dl>
          {card.action ? (
            <button
              className="mt-auto self-start pt-1 text-sm text-accent underline underline-offset-2"
              onClick={() => onAction(card.action!.target)}
              type="button"
            >
              {card.action.label}
            </button>
          ) : null}
        </Card>
      ))}
    </section>
  )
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
