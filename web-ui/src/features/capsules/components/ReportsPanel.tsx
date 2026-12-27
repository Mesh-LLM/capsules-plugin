// The page's "Reports" group (Mesh-LLM/capsules-plugin#96, #339): the
// evidencebook-report skill's grades, in its own words. Grade 2, the node's
// sealed EvidenceBook report, says before it is pressed whether there is one
// (`settlement-report/status`); pressing checks the page against its seal and
// saves it only on a match, else says why in words and saves nothing. Grade 3
// saves the History page. Grade 1 is a line: the dashboard has no agent.
import { reportStatus } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled } from '@/features/capsules/components/ViewerTree'
import { useQuery } from '@tanstack/react-query'
import { useCallback, useState } from 'react'

import { Button } from '@/components/ui/button'
import {
  fetchServedHistory,
  fetchSettlementReport,
  fetchSettlementReportStatus
} from '@/features/capsules/api/client'
import { saveTextFile } from '@/features/capsules/lib/exchange-export'
import { historyPage, sealedSettlementPage } from '@/features/capsules/lib/saved-pages'
import {
  NARRATION_NEEDS_AGENT,
  SEALED_LABEL,
  STAMPED_LABEL,
  noReportNote,
  reportStatusLine,
  sealedNote
} from '@/features/capsules/lib/what-happened'

const BUTTON_CLASS =
  'ui-control h-8 gap-1.5 rounded-[var(--radius)] px-2.5 text-[length:var(--density-type-caption)]'

export function ReportsPanel() {
  const statusQuery = useQuery({
    queryKey: ['capsules', 'settlement-report-status'],
    queryFn: fetchSettlementReportStatus,
    staleTime: 60_000
  })
  // The key a saved History page names this node by ("History · signing key …").
  const keyQuery = useQuery({
    queryKey: ['capsules', 'node-signing-key'],
    queryFn: async () => (await fetchServedHistory()).nodeKeyId,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false
  })
  const statusLine = statusQuery.data ? reportStatusLine(statusQuery.data) : null
  const [saving, setSaving] = useState<'history' | 'settlement' | null>(null)
  const [note, setNote] = useState<string | null>(null)

  const save = useCallback(
    async (which: 'history' | 'settlement') => {
      setSaving(which)
      setNote(null)
      try {
        const savedAt = new Date().toISOString().replace(/\.\d+Z$/, 'Z')
        if (which === 'settlement') {
          const report = await fetchSettlementReport()
          if (report.kind === 'refused') {
            setNote(noReportNote(report.why))
            return
          }
          const page = sealedSettlementPage(report.page, savedAt)
          setNote(
            saveTextFile(page.fileName, page.html, 'text/html')
              ? sealedNote(report.sealedAt, report.date)
              : 'This browser could not save the page.'
          )
        } else {
          const served = await fetchServedHistory()
          const page = historyPage(served.replyText, savedAt, served)
          if (!saveTextFile(page.fileName, page.html, 'text/html')) setNote('This browser could not save the page.')
        }
      } catch (error) {
        setNote(`Could not save the page: ${error instanceof Error ? error.message : 'this node did not answer'}.`)
      } finally {
        setSaving(null)
        if (which === 'settlement') void statusQuery.refetch()
      }
    },
    [statusQuery]
  )

  const described = statusLine && statusLine !== note ? 'report-status-line' : undefined
  return (
    <>
    <ViewerTree
      node={reportStatus({
        heading: 'Reports',
        headingId: 'reports-heading',
        status: statusLine,
        note,
        unavailable: NARRATION_NEEDS_AGENT
      })}
      views={{
        reports: styled('flex flex-col gap-1.5'),
        'reports-bar': styled('flex flex-wrap items-center gap-2'),
        // Its own line below sm, so wrapped buttons start under the first button's left edge, not the label (#601).
        'reports-heading': styled('w-full text-xs font-medium text-fg-dim sm:w-auto'),
        // A refusal puts its detail on a second line.
        'reports-note': styled('whitespace-pre-line text-xs text-fg-faint'),
        'slot:buttons': () => (
          <>
            <Button
              aria-describedby={described}
              className={BUTTON_CLASS}
              disabled={saving !== null}
              onClick={() => void save('settlement')}
              size="sm"
              type="button"
              variant="outline"
            >
              {SEALED_LABEL}
            </Button>
            <Button
              className={BUTTON_CLASS}
              disabled={saving !== null}
              onClick={() => void save('history')}
              size="sm"
              type="button"
              variant="outline"
            >
              {STAMPED_LABEL}
            </Button>
          </>
        )
      }}
    />
    {keyQuery.data ? (
      <p className="text-xs text-fg-faint">
        This node’s signing key: <code>{keyQuery.data.slice(0, 12)}</code>
      </p>
    ) : null}
    </>
  )
}
