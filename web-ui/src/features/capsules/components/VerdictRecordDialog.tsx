// A referee's signed verdict record, opened from the twin bracket, a judged
// node's row, or the referee's own row. Shows the record as sealed and the
// plugin's check of its signature; the page never re-judges it.
import { verdictRecord } from '@action-state-group/capsule-viewer/panes'
import { ViewerTree, styled, type PaneViews } from '@/features/capsules/components/ViewerTree'
import * as DialogPrimitive from '@radix-ui/react-dialog'
import { useQuery } from '@tanstack/react-query'
import {
  SharedModal,
  SharedModalActionStrip,
  SharedModalBody,
  SharedModalContent,
  SharedModalDescription,
  SharedModalHeader,
  SharedModalTitle
} from '@/components/ui/SharedModal'
import { Button } from '@/components/ui/button'
import { fetchVerdictRecord } from '@/features/capsules/api/verdictClient'
import {
  shortId,
  marginVerdictLine,
  verdictRecordFacts,
  verdictSentence,
  verdictSignatureText
} from '@/features/capsules/lib/adjudication-view'

export type VerdictRecordDialogProps = {
  capsuleId: string
  open: boolean
  onOpenChange: (open: boolean) => void
}

const RECORD_VIEWS: PaneViews = { 'record-note': styled('text-fg-dim') }

export function VerdictRecordDialog({ capsuleId, open, onOpenChange }: VerdictRecordDialogProps) {
  const record = useQuery({
    queryKey: ['capsules', 'verdict-record', capsuleId],
    queryFn: () => fetchVerdictRecord(capsuleId),
    enabled: open,
    retry: false,
    staleTime: 60_000
  })
  const facts = record.data ? verdictRecordFacts(record.data) : null
  const margin = record.data ? marginVerdictLine(record.data) : null

  const body = [
    ...(record.isPending ? verdictRecord({ state: 'loading', text: 'Loading the record…' }) : []),
    ...(record.isError
      ? verdictRecord({
          state: 'unavailable',
          text: 'This node couldn’t load the verdict record, so nothing about it is checked here.'
        })
      : []),
    ...(record.data && facts
      ? verdictRecord({
          state: 'record',
          verdict: verdictSentence(facts.verdict, facts.notComparableBecause),
          margin,
          signature: verdictSignatureText(record.data),
          signedBy: record.data.signed_by_key_id
            ? ['Signed by key ', shortId(record.data.signed_by_key_id), '.']
            : null,
          answers:
            facts.halves.length > 0
              ? ['The answers it judged: ', facts.halves.map((id) => shortId(id)).join(' and '), '.']
              : null,
          refereeAnswer: facts.refereeCapsuleId
            ? ['The referee’s own answer: ', shortId(facts.refereeCapsuleId), '.']
            : null
        })
      : [])
  ]

  return (
    <SharedModal onOpenChange={onOpenChange} open={open}>
      <SharedModalContent aria-describedby="verdict-record-description" className="w-[min(560px,calc(100vw-2rem))]">
        <SharedModalHeader>
          <SharedModalTitle>The referee’s verdict</SharedModalTitle>
          <SharedModalDescription id="verdict-record-description">
            A referee’s signed record of its judgment, as it was sealed. Record {shortId(capsuleId)}.
          </SharedModalDescription>
        </SharedModalHeader>
        <SharedModalBody className="flex flex-col gap-2 text-sm">
          <ViewerTree node={body} views={RECORD_VIEWS} />
        </SharedModalBody>
        <SharedModalActionStrip>
          <DialogPrimitive.Close asChild>
            <Button className="ui-control" size="sm" type="button" variant="outline">
              Close
            </Button>
          </DialogPrimitive.Close>
        </SharedModalActionStrip>
      </SharedModalContent>
    </SharedModal>
  )
}
