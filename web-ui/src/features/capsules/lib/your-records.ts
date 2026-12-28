// The Evidence hero's status line, ported from the mesh-llm console fork's
// `lib/your-records.ts` (`heroStatusLine` + `plural`, unchanged), and the
// `Clean up records` dialog's words (below, unchanged). The `Your records`
// panel is not here; see VENDORED.md.
import type { RecordKey } from '@/features/capsules/lib/producer-signature'
import type {
  CleanupAction,
  CleanupResult,
  RecordsStatus,
  SharingSwitchKey,
  SharingSwitchState
} from '@/features/capsules/api/recordsClient'
import {
  SAMPLE_DATA_UNAVAILABLE,
  WITNESS_OFF,
  exchangeTextKeptNotice,
  exchangeTextStillHeldNotice
} from '@/features/capsules/lib/tooltip-copy'
import type { WitnessState } from '@/features/capsules/lib/integrity-view'
import { formatExchangeTimestamp } from '@/features/capsules/lib/local-time'

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`
}

export type HeroCounts = {
  records: number
  confirmed: number
  disagreements: number
  /** Where this node's checkpoints stand with a witness it doesn't run
   *  (`checkpointRegistration`). */
  witness: WitnessState
  /** The latest witnessed checkpoint's time (`latestWitnessed`), as
   *  recorded; `null` when none is reported. */
  witnessedAt?: string | null
  /** `receiptCheckLine`: a receipt held that does not count. */
  receiptCheck?: string | null
}

function witnessPhrase(state: WitnessState, witnessedAt: string | null, receiptCheck: string | null): string {
  // With no checkpoint held and checked, a receipt that is held is said,
  // never "no checkpoint held".
  if (receiptCheck && state !== 'latest' && state !== 'earlier') return receiptCheck
  const phrase = witnessStands(state, witnessedAt)
  return receiptCheck && state === 'earlier' ? `${phrase} · ${receiptCheck}` : phrase
}

function witnessStands(state: WitnessState, witnessedAt: string | null): string {
  switch (state) {
    // Sherlock2's ruling on #411: up to the latest checkpoint a witness
    // holds, by its time, so the header and each row's line agree.
    case 'latest':
    case 'earlier':
      if (witnessedAt) return `also held by a witness you don’t run, up to ${formatExchangeTimestamp(witnessedAt)}`
      return state === 'latest'
        ? 'also held by a witness you don’t run'
        : 'held by a witness you don’t run up to an earlier checkpoint'
    case 'pending':
      return 'no checkpoint held by a witness yet (witness on)'
    // Off is the default; the hero states the fact and doesn't comment on
    // the choice (the Integrity tile and Your records still say it).
    case 'off':
    case 'unknown':
      return 'no outside witness'
  }
}

/** "8 records · 3 saved as confirmed · 0 disagreements · no outside
 *  witness". The same counts the Integrity tiles show, from
 *  the same predicate, so the two can't disagree. */
export function heroStatusLine(counts: HeroCounts): string {
  return [
    plural(counts.records, 'record'),
    `${counts.confirmed} saved as confirmed`,
    plural(counts.disagreements, 'disagreement'),
    witnessPhrase(counts.witness, counts.witnessedAt ?? null, counts.receiptCheck ?? null)
  ].join(' · ')
}

/** Under the hero line when the node reports no checkpoint coverage (#591):
 *  the History page counts the entries its latest checkpoint covers
 *  (history-view-input.ts, `chain.entries`), not the records listed here. */
export const HISTORY_COUNT_NOTE =
  'The History page counts entries in this node’s sealed log, up to its latest checkpoint, not the records listed here, so the two numbers can differ.'

/** Under the hero line (#591): says what the entries History counts beyond
 *  the records are. The two figures come from the SAME latest
 *  checkpoint on the node's card: `covered_leaf_count` (every entry it
 *  covers, padding included; History's number) and `covered_record_count`
 *  (the records among them). Never the current row count: rows sealed after
 *  the checkpoint are not in History's number yet. Falls back to
 *  [`HISTORY_COUNT_NOTE`] when the card lacks either figure. */
export function historyCountNote(card: Record<string, unknown> | null | undefined): string {
  const leaves = card?.covered_leaf_count
  const records = card?.covered_record_count
  // `covered_record_count` leaves out unreadable lines as well as padding, so with
  // any unreadable line the difference is not known to be padding: say nothing more.
  const unreadable = card?.unparsable_line_count
  if (typeof leaves !== 'number' || typeof records !== 'number' || records > leaves) return HISTORY_COUNT_NOTE
  if (typeof unreadable === 'number' && unreadable > 0) return HISTORY_COUNT_NOTE
  const entries = plural(leaves, 'entry', 'entries')
  const head = `The History page counts ${entries} in this node’s sealed log, up to its latest checkpoint`
  const tail = 'Records sealed after that checkpoint are not in its number yet.'
  if (leaves === records) {
    return `${head}: ${leaves === 1 ? 'it is a record' : 'all of them are records'}. ${tail}`
  }
  const padding = leaves - records
  const filler = 'an empty filler entry the node adds so a checkpoint does not show exactly how many records it holds.'
  const fillers = 'empty filler entries the node adds so a checkpoint does not show exactly how many records it holds.'
  if (records === 0) {
    const only =
      padding === 1 ? `It is padding, not a record: ${filler}` : `None of them are records. All ${padding} are padding: ${fillers}`
    return `${head}. ${only} ${tail}`
  }
  const recordsPart = `${records} of them ${records === 1 ? 'is a record' : 'are records'}.`
  const paddingPart =
    padding === 1
      ? `The other one is padding: ${filler} It is not a record.`
      : `The other ${padding} are padding: ${fillers} They are not records.`
  return `${head}. ${recordsPart} ${paddingPart} ${tail}`
}

/** Under the hero line (#597): the hero counts `rows` records, but Peers and
 *  Requests list only the requests among them. Says how many are listed and
 *  how many are not and, when every one that is not is this node's own
 *  `disclosure_policy` record (the one kind read off a real node), what they
 *  are. `null` when the node reports none unlisted, or does not report it.
 *  Sherlock2's wording (Buzz, 2026-12-15). */
export function unlistedRecordsNote(
  card: Record<string, unknown> | null | undefined,
  rows: number
): string | null {
  const unlisted = card?.unlisted_records as { total?: unknown; reasons?: unknown } | undefined
  const missing = unlisted?.total
  if (typeof missing !== 'number' || missing <= 0 || missing > rows) return null
  const reasons = Array.isArray(unlisted?.reasons) ? (unlisted.reasons as { reason?: unknown }[]) : []
  const kinds = reasons.map((entry) => entry.reason)
  const head = `Peers and Requests list ${rows - missing} of these ${rows} records.`
  // At least one unlisted record is a request: never say they are all not
  // requests. Sherlock2's wording (Buzz, 2026-12-15); it names Requests only,
  // since Peers still counts a request with no key.
  if (kinds.some((kind) => kind === 'same_exchange' || kind === 'uncorrelated')) {
    const listed = `Requests has a row for ${rows - missing} of these ${rows} records.`
    return missing === 1
      ? `${listed} The other one has no row of its own: it is a second record of a request already listed, a request with nothing to match it by, or not a request.`
      : `${listed} The other ${missing} have no row of their own: each is a second record of a request already listed, a request with nothing to match it by, or not a request.`
  }
  if (kinds.length === 1 && kinds[0] === 'policy_version') {
    return missing === 1
      ? `${head} The other one records this node’s sharing settings, not a request.`
      : `${head} The other ${missing} record this node’s sharing settings, not requests.`
  }
  return missing === 1 ? `${head} The other one is not a request.` : `${head} The other ${missing} are not requests.`
}

/** Under the hero line (#597): receipt-check records the node sealed. The hero
 *  does not count them and no list shows them; History counts them once a
 *  checkpoint covers them. `audits` is every one in the log. `null` when none
 *  or not reported. Sherlock2's wording (Buzz, 2026-12-15). */
export function receiptCheckNote(card: Record<string, unknown> | null | undefined): string | null {
  const audits = card?.receipt_audit_count
  if (typeof audits !== 'number' || audits <= 0) return null
  return audits === 1
    ? 'This node’s log also holds 1 receipt-check record, not counted above or listed here. The History page counts it once a checkpoint covers it.'
    : `This node’s log also holds ${audits} receipt-check records, not counted above or listed here. The History page counts them once a checkpoint covers them.`
}

// ---------------------------------------------------------------------------
// Clean up records: exactly three options, each with its consequence
// ---------------------------------------------------------------------------

export type CleanupOption = { action: CleanupAction; title: string; consequence: string; button: string }

export const CLEANUP_OPTIONS: readonly CleanupOption[] = [
  {
    action: 'delete_stored_text',
    title: 'Delete stored prompt and answer text',
    consequence:
      'Your records keep their fingerprints and stay valid. You can no longer show anyone the words of those requests.',
    button: 'Delete stored text'
  },
  {
    action: 'rebuild_index',
    title: 'Rebuild the index',
    consequence:
      'Re-reads and re-checks every record, and rebuilds what this node uses to look them up. Nothing is lost.',
    button: 'Rebuild index'
  },
  {
    action: 'start_new_log',
    title: 'Start a new log',
    consequence:
      'Your current records are archived whole, and a new log begins the next time this node starts. Nodes that already hold your checkpoint will see a new log, and anything you already shared stays with them.',
    button: 'Start a new log'
  }
] as const

/** Said once in the dialog, because the question will be asked. */
export const NO_SINGLE_RECORD_DELETE =
  'Records can’t be edited or removed one at a time. Removing one would break the chain, and anyone checking it would see that.'

export const CLEANUP_IS_ON_THE_RECORD = 'Each cleanup seals a record of itself onto your log.'

/** Why the run button can't act right now, or null when it can. */
/** Why "Delete stored prompt and answer text" is off: the prompts pill
 *  already says they are not kept, so there is nothing to delete. */
export const NO_STORED_TEXT = 'No prompt or answer text is kept, so there is nothing to delete.'

export function cleanupBlockedReason(
  action: CleanupAction,
  { sample, status, confirmed }: { sample: boolean; status: RecordsStatus | null; confirmed: boolean }
): string | null {
  if (sample) return SAMPLE_DATA_UNAVAILABLE
  if (!status) return 'This node didn’t answer, so nothing can be cleaned up from here.'
  if (action === 'delete_stored_text' && status.stored_text_count === 0) return NO_STORED_TEXT
  if (action === 'start_new_log') {
    if (status.new_history_pending) return NEW_LOG_PENDING
    if (!confirmed) return 'Tick the box above to confirm.'
  }
  return null
}

export const START_NEW_LOG_CONFIRM = 'I understand my current records will be archived and a new log will begin.'

export function cleanupResultMessage(result: CleanupResult): string {
  switch (result.action) {
    case 'delete_stored_text':
      return result.sealed
        ? `Deleted the stored text of ${plural(result.deleted_count, 'record')}. Sealed as record ${result.sealed.record_number}.`
        : 'There was no stored text to delete, so nothing was sealed.'
    case 'rebuild_index':
      return `Checked ${plural(result.records_checked, 'record')}; the index is rebuilt. Sealed as record ${result.sealed.record_number}.`
    case 'start_new_log':
      return `Sealed as record ${result.sealed.record_number}, the last of this log. The new log begins the next time this node starts.`
  }
}

export const NEW_LOG_PENDING = 'A new log begins the next time this node starts.'

// ---------------------------------------------------------------------------
// What you share: the four switches, one "what leaves" sentence each
// ---------------------------------------------------------------------------

/** `Local only` is a claim that nothing is sent. It holds only when the
 *  node reports every sharing switch off; with the defaults your record goes
 *  to the other side, and without a status this view can't know. */
export function nothingIsShared(status: RecordsStatus | null): boolean {
  const sharing = status?.sharing
  if (!sharing) return false
  // The referee switch is not one of the four rows, but with it on a prompt
  // can leave this machine, so "Local only" needs it off too.
  const referee = (sharing as Partial<Record<string, SharingSwitchState>>).adjudicate_differing_twins
  // Corroboration answers any proven node's question and defaults to on, so
  // "Local only" needs it off too (a status without the switch is read as on).
  const corroboration = (sharing as Partial<Record<string, SharingSwitchState>>).exchange_corroboration
  return (
    corroboration?.value === 'off' &&
    sharing.record_at_completion?.value === 'off' &&
    sharing.history_segments?.value === 'off' &&
    sharing.adjudications?.value === 'off' &&
    !witnessIsSet(sharing.witness?.value) &&
    !sharing.witness?.restart_needed &&
    (referee === undefined || referee.value === 'off' || referee.value === null)
  )
}

export type SharingRow = {
  key: SharingSwitchKey
  label: string
  /** The setting in words, or null when this view doesn't have it. */
  state: string | null
  /** Where it was set: by the owner, or the default. */
  source: 'set' | 'default' | 'unreadable' | null
  whatLeaves: string
}

const SHARING_LABELS: Record<SharingSwitchKey, string> = {
  record_at_completion: 'Your record, when a request finishes',
  history_segments: 'Your log, when someone asks',
  adjudications: 'Verdicts you seal',
  witness: 'Witness'
}

const SHARING_ORDER: readonly SharingSwitchKey[] = [
  'record_at_completion',
  'history_segments',
  'adjudications',
  'witness'
]

function describeSwitch(key: SharingSwitchKey, current: SharingSwitchState): { state: string; whatLeaves: string } {
  const { value } = current
  switch (key) {
    case 'record_at_completion':
      return value === 'off'
        ? {
            state: 'off',
            whatLeaves: 'Nothing is sent when a request finishes. The other side can still ask for your record.'
          }
        : {
            state: 'to the other side',
            whatLeaves: 'Your signed record of a request goes to the other side of that request, and no one else.'
          }
    case 'history_segments': {
      const to: Record<string, string> = {
        counterparties: 'nodes you’ve dealt with',
        // Deprecated: read as counterparties, which it always behaved as.
        prospective: 'nodes you’ve dealt with',
        // Narrowed: read as counterparties (#532).
        peers: 'nodes you’ve dealt with'
      }
      if (value === 'off' || !value || !to[value]) {
        return { state: 'off', whatLeaves: 'No node can read your records back.' }
      }
      return {
        state: `to ${to[value]}`,
        whatLeaves: 'A node you’ve dealt with can read back your signed records of the requests between you, and no one else’s.'
      }
    }
    case 'adjudications':
      return value === 'off'
        ? { state: 'off', whatLeaves: 'Nothing is sent: verdicts you seal stay on this machine.' }
        : { state: 'to the node it’s about', whatLeaves: 'A verdict you seal goes to each node it is about.' }
    case 'witness': {
      const state = witnessIsSet(value) ? 'on' : 'off'
      // A changed list takes effect at the next restart: until then this
      // switch would claim something the running node does not do.
      if (current.restart_needed) return { state, whatLeaves: WITNESS_RESTART_SAVED }
      return witnessIsSet(value)
        ? { state, whatLeaves: `Your checkpoints, never records or text, go to ${witnessDisplay(value)}.` }
        : {
            state,
            whatLeaves: current.source === 'default' ? 'Nothing is sent: no witness named.' : `Nothing is sent: ${WITNESS_OFF}.`
          }
    }
  }
}

/** Whether the node names a witness. A node with none reports the value
 *  `off` (any letter case, as the plugin reads it), not an empty one (#590). */
export function witnessIsSet(value: string | null | undefined): value is string {
  const v = value?.trim()
  return !!v && v.toLowerCase() !== 'off'
}

/** A witness URL as it may be shown: scheme://host/path only. Credentials
 *  (`user:pass@`), the query and the fragment never reach the page, whatever
 *  the node reports. A value that isn't a URL is shown as given. */
export function witnessDisplay(value: string): string {
  try {
    const url = new URL(value)
    return `${url.protocol}//${url.host}${url.pathname === '/' ? '' : url.pathname}`
  } catch {
    return value
  }
}

/** The witness row while the saved list differs from the one the node started with. */
export const WITNESS_RESTART_SAVED =
  'The saved witness list takes effect when mesh-llm restarts; until then checkpoints go to the witnesses it started with.'

export const SHARING_NOT_SHOWN = 'Its setting isn’t shown here.'

/** The four rows. Without a status (sample data, or the node didn't answer),
 *  each row says what the switch governs and that its setting isn't shown. */
export function sharingRows(status: RecordsStatus | null): SharingRow[] {
  return SHARING_ORDER.map((key) => {
    const current = status?.sharing?.[key]
    if (!current) {
      return {
        key,
        label: SHARING_LABELS[key],
        state: null,
        source: null,
        whatLeaves: SHARING_NOT_SHOWN
      }
    }
    const described = describeSwitch(key, current)
    return { key, label: SHARING_LABELS[key], source: current.source, ...described }
  })
}

/** Each switch's hover: what it governs, whatever it's set to. */
export const SHARING_GOVERNS: Record<SharingSwitchKey, string> = {
  record_at_completion: 'Governs whether your signed record of a request goes to the other side when it finishes.',
  history_segments: 'Governs who may receive counts from your checkpoints when they ask.',
  adjudications: 'Governs whether a verdict you seal goes to the node it is about.',
  witness: 'Governs whether your checkpoints go to a witness you don’t run.'
}

// ---------------------------------------------------------------------------
// The Your records panel's facts
// ---------------------------------------------------------------------------

export function recordsLocationFact(status: RecordsStatus | null, sample: boolean): string {
  if (status) return status.records_path
  return sample ? 'Not shown on sample data.' : 'Not shown: this node didn’t say.'
}

/** The key History names this node by (its title reads "signing key <id>"), so
 *  a reader can match the two pages; `null` when the node did not say, so no
 *  line is drawn. Not the node id: that is the mesh id, a different value. */
export function signingKeyFact(status: RecordsStatus | null): string | null {
  return status?.signing_key_id ? status.signing_key_id : null
}

export function lastCheckpointFact(coveredRecords: number | null, noLaterThan: string | null): string {
  if (coveredRecords === null || coveredRecords === 0) return 'No checkpoint yet.'
  const covers = `Covers ${plural(coveredRecords, 'record')}`
  return noLaterThan ? `${covers}, made no later than ${noLaterThan}.` : `${covers}.`
}

/** The page's notice while this node keeps exchange text, or `null` when it
 *  doesn't (or the plugin can't say). */
export type ExchangeTextNotice = { text: string; offerDelete: boolean }

/** The page's notice about kept exchange text: while this node keeps it;
 *  and, once keeping is off, for as long as kept text is still on disk (with
 *  the way to delete it now). `null` when there is nothing to say, or the
 *  plugin can't say. */
export function exchangeTextNotice(status: RecordsStatus | null | undefined): ExchangeTextNotice | null {
  const text = status?.exchange_text
  if (!status || !text) return null
  if (text.kept) return { text: exchangeTextKeptNotice(text.retention_days), offerDelete: false }
  if (status.stored_text_count > 0) {
    return { text: exchangeTextStillHeldNotice(status.stored_text_count, text.retention_days), offerDelete: true }
  }
  return null
}

/** One line per ML-DSA key this node holds: its algorithm and the ids its records
 *  carry as `key_id` (the SHA-256 thumbprint, and for ML-DSA-87 the SHA-384 one
 *  too, joined by "or"). Says which keys are held, never
 *  which one signs new records: a node that switched back to Ed25519 keeps its
 *  ML-DSA key on disk. */
export function recordKeyFacts(keys: readonly RecordKey[]): string[] {
  return keys.map((key) => `${key.alg} ${key.key_ids.join(' or ')}`.trim())
}
