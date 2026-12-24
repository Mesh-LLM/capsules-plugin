// The side-by-side group card for a twin pair (v3 §5): it names what the pair
// is ("Same request, two machines"), shows the three parties (the two machines
// and the referee) and gives the verdict in one line each. The two real
// two-sided rows it brackets are passed as `children` -- already-rendered
// `ExchangeStreamRow`s -- and stay exactly as they are; only this card is new.
//
// OBSERVE-ONLY: a machine is never called wrong on this page's own say-so.
// Every verdict word comes from a ruling this node asked a referee for and
// holds sealed (`twin-bracket.ts` `askedVerdict`); the byte-for-byte line is
// the two sealed answer fingerprints compared, and says "pending" while one
// is missing. Nothing here is a score.
import { twinBracket } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, tipped, type PaneViews } from '@/features/capsules/components/ViewerTree'
import { useState } from 'react'
import ReactDiffViewer from 'react-diff-viewer-continued'
import { useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { StatusBadge } from '@/components/ui/StatusBadge'
import { cn } from '@/lib/cn'
import { fetchVerdictRecord } from '@/features/capsules/api/verdictClient'
import type { ExchangeLedgerRow } from '@/features/capsules/lib/exchange-ledger'
import { saveTextFile } from '@/features/capsules/lib/exchange-export'
import { formatExchangeTimestamp } from '@/features/capsules/lib/local-time'
import { InfoHover } from '@/features/capsules/components/InfoHover'
import { VerdictRecordDialog } from '@/features/capsules/components/VerdictRecordDialog'
import { HoverChip } from '@/features/capsules/components/HoverChip'
import { notAdjudicatedLine, twinRefereeRow } from '@/features/capsules/lib/referee-row'
import { TWIN_NO_VERDICT_TOOLTIP, TWIN_TOOLTIPS } from '@/features/capsules/lib/tooltip-copy'
import { TWIN_PAIR_SENTENCE, twinComparisonParametersLine, twinResponseTexts } from '@/features/capsules/lib/twin-bracket'
import { buildTwinGroupCard, cardId, type CardTone } from '@/features/capsules/lib/twin-group-card'

const diffViewerStyles = {
  diffContainer: {
    background: 'var(--color-panel)',
    border: '1px solid var(--color-border-soft)',
    borderRadius: 'var(--radius)',
    minWidth: '100%',
    width: '100%',
    fontSize: 'var(--density-type-caption)',
    color: 'var(--color-foreground)'
  },
  titleBlock: {
    background: 'var(--color-panel-strong)',
    color: 'var(--color-fg-dim)',
    borderBottom: '1px solid var(--color-border-soft)'
  }
}

const TONE: Record<CardTone, 'good' | 'bad' | 'muted'> = { good: 'good', bad: 'bad', muted: 'muted' }

/** The referee's signature, as the plugin checks it when this card asks for
 *  the verdict record. Mounted only when a verdict record exists. */
function SignaturePill({ capsuleId }: { capsuleId: string }) {
  const record = useQuery({
    queryKey: ['capsules', 'verdict-record', capsuleId],
    queryFn: () => fetchVerdictRecord(capsuleId),
    retry: false,
    staleTime: 60_000
  })
  if (record.isPending) return <StatusBadge size="caption" tone="muted">checking the signature…</StatusBadge>
  if (record.isError || !record.data) {
    return <StatusBadge size="caption" tone="muted">signature not checked</StatusBadge>
  }
  if (record.data.legacy) return <StatusBadge size="caption" tone="warn">legacy, unverified</StatusBadge>
  if (record.data.verify_ok) return <StatusBadge size="caption" tone="good">signature checks here</StatusBadge>
  // verify_ok is also false when the signature is fine but this node's log
  // does not record the verdict: only a reported signature error is a bad one.
  return record.data.signature_error ? (
    <StatusBadge size="caption" tone="bad">signature does not check</StatusBadge>
  ) : (
    <StatusBadge size="caption" tone="muted">not confirmed here</StatusBadge>
  )
}

const COLUMN_TEXT = 'text-xs text-fg-dim'

const BRACKET_VIEWS: PaneViews = {
  'bracket-head': styled('flex flex-col gap-2 border-b border-border-soft bg-panel-strong/60 px-3 py-2'),
  'bracket-title-row': styled('flex flex-wrap items-center justify-between gap-2'),
  'bracket-title': styled('type-caption inline-flex flex-wrap items-center font-medium text-fg-dim'),
  'bracket-name': styled('text-foreground'),
  'bracket-dot': styled('whitespace-pre'),
  'bracket-id': styled('font-mono'),
  'badge-group': styled('inline-flex items-center gap-1'),
  badge: ({ attrs, children }) => (
    <StatusBadge dot={attrs['data-dot'] === 'true'} size="caption" tone={attrs['data-tone'] as 'good' | 'bad' | 'muted'}>
      {children}
    </StatusBadge>
  ),
  'bracket-sentence': styled(COLUMN_TEXT),
  'bracket-columns': styled('grid grid-cols-1 gap-2 sm:grid-cols-3'),
  'bracket-column': styled('flex flex-col gap-1 rounded border border-border-soft px-2 py-1.5'),
  'bracket-column-label': styled('type-caption font-mono uppercase tracking-wide text-fg-faint'),
  'bracket-machine-id': styled('font-mono text-xs text-foreground'),
  'bracket-facts': styled(COLUMN_TEXT),
  'bracket-verdict-id': styled('font-mono'),
  'bracket-rows': styled('flex flex-col divide-y divide-border-soft'),
  'bracket-foot': styled('flex flex-col gap-1.5 border-t border-border-soft bg-panel-strong/40 px-3 py-2'),
  'bracket-compare': styled('type-caption inline-flex flex-wrap items-center gap-1 text-fg-dim'),
  'bracket-compare-text': tipped(styled('inline-flex')),
  'bracket-parameters': styled('type-caption inline-flex items-center gap-1 text-fg-faint'),
  'bracket-faint': styled('type-caption text-fg-faint')
}

export type TwinBracketProps = {
  bracketId: string
  rows: readonly ExchangeLedgerRow[]
  children: React.ReactNode
}

export function TwinBracket({ bracketId, rows, children }: TwinBracketProps) {
  const [compareOpen, setCompareOpen] = useState(false)
  const [verdictOpen, setVerdictOpen] = useState(false)
  const card = buildTwinGroupCard(rows)
  const parametersLine = twinComparisonParametersLine(rows)
  const [textA, textB] = twinResponseTexts(rows)
  const canCompare = textA !== null && textB !== null
  const notAdjudicated = notAdjudicatedLine(twinRefereeRow(rows)) ?? 'No ruling yet.'
  const { capsuleId } = card.referee

  const handleSave = () => {
    saveTextFile(
      `twin-bracket-${bracketId}.json`,
      JSON.stringify(
        rows.map((row) => row.raw),
        null,
        2
      ),
      'application/json'
    )
  }

  const badge = card.swapCaught
    ? { text: 'Contradicted by referee', tone: 'bad' as const, dot: true }
    : !card.referee.asked
      ? { text: 'not adjudicated', tone: 'muted' as const, explained: true }
      : null
  const short = bracketId.length > 12 ? `${bracketId.slice(0, 12)}…` : bracketId

  return (
    <ViewerTree
      node={twinBracket({
        label: `Twin comparison ${bracketId}`,
        testId: `twin-bracket-${bracketId}`,
        swapCaught: card.swapCaught,
        title: 'Same request, two machines',
        pairId: short,
        fullPairId: bracketId,
        time: {
          machine: rows[0]?.timestamp ?? null,
          text: formatExchangeTimestamp(rows[0]?.timestamp ?? null)
        },
        badge,
        sentence: [
          card.model ? `${card.model} asked for on both. ` : '',
          'A difference alone doesn’t show which machine is wrong, or that either is.'
        ],
        machines: card.machines.map((machine) => ({
          label: machine.label,
          id: cardId(machine.id),
          fullId: machine.id,
          facts: machine.facts,
          pill: machine.pill ? { text: machine.pill.text, tone: TONE[machine.pill.tone] } : null
        })),
        referee: card.referee.asked
          ? {
              label: 'Referee',
              asked: true,
              id: cardId(card.referee.id),
              fullId: card.referee.id,
              reran: 'Re-ran the request.',
              verdict: capsuleId
                ? { label: 'Verdict ', id: [capsuleId.slice(0, 12), '…'] }
                : { missing: 'Verdict id not recorded.' },
              hasRecord: capsuleId !== null
            }
          : { label: 'Referee', asked: false, text: notAdjudicated },
        compare: {
          state: card.answerState,
          text: card.compareLine,
          tip: { key: `twin:answer:${card.answerState}`, text: TWIN_TOOLTIPS[card.answerState] }
        },
        parameters: parametersLine,
        pairSentence: TWIN_PAIR_SENTENCE,
        footnote: card.referee.asked
          ? 'This verdict was asked for by you. It stays here and is never combined with other results.'
          : null
      })}
      views={{
        ...BRACKET_VIEWS,
        bracket: ({ attrs, props, children: parts }) => (
          <div
            className={cn('flex flex-col border-2', attrs['data-swap-caught'] ? 'border-bad/60' : 'border-[var(--color-accent)]/40')}
            {...props}
          >
            {parts}
          </div>
        ),
        'slot:header-info': () => <InfoHover census="twin:header" describes="the side-by-side check" label={TWIN_TOOLTIPS.header} />,
        'slot:badge-info': () => (
          <InfoHover census="twin:no_verdict" describes="the not adjudicated badge" label={TWIN_NO_VERDICT_TOOLTIP} />
        ),
        'slot:rows': () => children,
        'slot:signature': () => (capsuleId ? <SignaturePill capsuleId={capsuleId} /> : null),
        'slot:parameters-info': () => (
          <InfoHover census="twin:parameters" describes="the settings line" label={TWIN_TOOLTIPS.parameters} />
        ),
        'slot:actions': () => (
          <div className="flex flex-wrap items-center justify-end gap-1">
            {capsuleId ? (
              <Button onClick={() => setVerdictOpen(true)} size="sm" type="button" variant="outline">
                Open the verdict
              </Button>
            ) : null}
            {verdictOpen && capsuleId ? (
              <VerdictRecordDialog capsuleId={capsuleId} onOpenChange={setVerdictOpen} open={verdictOpen} />
            ) : null}
            <HoverChip
              census="twin:compare"
              label={canCompare ? TWIN_TOOLTIPS.compare : 'Neither side has answer text to compare yet.'}
            >
              <Button
                disabled={!canCompare}
                onClick={() => setCompareOpen((open) => !open)}
                size="sm"
                type="button"
                variant="outline"
              >
                {compareOpen ? 'Compare ▾' : 'Compare ▸'}
              </Button>
            </HoverChip>
            <HoverChip census="twin:save" label={TWIN_TOOLTIPS.save}>
              <Button onClick={handleSave} size="sm" type="button" variant="outline">
                Save both records
              </Button>
            </HoverChip>
          </div>
        ),
        'slot:diff': () =>
          compareOpen && canCompare ? (
            <div className="mt-1 overflow-hidden rounded border border-border-soft">
              <ReactDiffViewer
                leftTitle="First answer"
                newValue={textB ?? ''}
                oldValue={textA ?? ''}
                rightTitle="Second answer"
                splitView
                styles={diffViewerStyles}
              />
            </div>
          ) : null
      }}
    />
  )
}
