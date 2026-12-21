// The two-sided Ledger row's right-cell state.
// Eight states -- v3 §2's table enumerates six ("closed"/
// "contradicted"/refused/absent/asked/not-asked), plus `open_not_held`
// (finding 1: a peer-asserted
// capsule id with no bytes fetched yet is its own honest state, not a fast
// path into `closed`) and `open_not_given` (a non-digest correlation marker
// is nothing fetchable, not a fetch waiting to happen).
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import type { CapsuleRecord } from '@/features/capsules/api/types'
import { isDigestShaped } from '@/features/capsules/lib/canonical'
import { formatExchangeTimestamp } from '@/features/capsules/lib/local-time'
import { keysFingerprint, type NodeKeys } from '@/features/capsules/lib/producer-signature'
import {
  CLOSED_CELL_TOOLTIPS,
  confirmedWords,
  ROW_STATE_TOOLTIPS,
  ROW_STATE_TOOLTIPS_SERVED,
  type WeightsStanding
} from '@/features/capsules/lib/tooltip-copy'
import type { PeerRecomputeState } from '@/features/capsules/lib/recompute-identity'

export type RightCellStateKind =
  | 'closed' // artifact, agrees
  | 'contradicted' // artifact, disagrees
  | 'open_refused' // signed_refusal
  | 'open_absent' // recorded_absence
  | 'open_asked' // unanswered
  | 'open_not_held' // peer id known (digest-shaped, fetchable), bytes not fetched
  | 'open_not_given' // peer asserted only a non-digest correlation marker: nothing fetchable
  | 'open_not_asked' // not asked

export type RightCellState = {
  kind: RightCellStateKind
  /** The date carried by the underlying signed statement/ask, when the row
   *  data actually carries one -- never invented when it doesn't. */
  date: string | null
  /** A contradicted row whose record of theirs doesn't produce the id it
   *  claims: it failed, rather than recording something different. */
  altered?: true
  /** A closed row: how their record's model weights stand against ours. */
  weights?: WeightsStanding
}

// Wire vocabulary from v3 §2's "evidence" column. The evidence-request
// carrier that would populate this is still unwired end-to-end as of this
// batch (capsule-emit-mesh's `evidence_responder.py` docstring: "Carrier
// wiring is out of scope here ... not yet reachable over the wire") -- this
// mapping exists so the UI is forward-compatible the moment it is.
const EVIDENCE_OUTCOME_TO_KIND: Record<string, RightCellStateKind> = {
  // This node's door refused the half the provider pushed: signed with its
  // key, it named another server or other model weights than our record.
  claims_refused: 'contradicted',
  signed_refusal: 'open_refused',
  recorded_absence: 'open_absent',
  unanswered: 'open_asked',
  not_asked: 'open_not_asked'
}

/** The state the pane's own evidence outcome names (a door-checked claims
 *  refusal, their signed refusal or "no record", an unanswered ask), or
 *  `null` when the row carries none. */
export function paneOutcomeState(row: PaneCRow): RightCellState | null {
  const outcome = row.theirs.evidence_outcome
  const kind = outcome ? EVIDENCE_OUTCOME_TO_KIND[outcome] : undefined
  return kind ? { kind, date: row.theirs.evidence_outcome_date ?? null } : null
}

/**
 * Derives the right-cell state from a Pane C row (`deriveRightCellState`,
 * below the helpers).
 *
 * If the row carries `theirs.evidence_outcome` (one of the four
 * evidence-request outcomes above), that value wins outright. A row with no
 * counterparty recorded at all (`theirs.state === 'absent'`) is
 * `open_not_asked`.
 *
 * Otherwise CLOSED/CONTRADICTED come from ONE predicate (`recordVerdict`),
 * whichever way the counterparty's bytes arrived:
 *   - a live `mesh_ledger_fetch` this browser ran (`theirsRecompute`), or
 *   - the half the peer PUSHED, correlated by the pane from our own citing
 *     record (`pushedHalfRecompute`: the held body, the door's signature
 *     verdict, and the `capsule_id` check done before the pane query
 *     resolved).
 * A record whose body demonstrably does not produce its `capsule_id` is
 * CONTRADICTED (the ratified bilateral-retention-decay-property: both
 * present, disagreeing). Otherwise only a VERIFIED record gives a verdict:
 * its body produces its `capsule_id` and its signature holds under the key
 * this node has for the peer. CLOSED also needs both `effect` digests equal
 * to ours (§6.2/L-G) and the check that it came from the other party
 * (`providerMatches`, provisional, on a row this node asked; on a row it
 * served, its signature under the requester's announced key, #412). CONTRADICTED: a verified provider record whose digests differ
 * from ours, or that names other model weights than it served us under
 * (`modelSwapped`). A PUSHED record from a node that did not serve the
 * exchange is never CONTRADICTED (any peer can push). Anything else -- not
 * checked yet, unsigned, a missing digest, a different or unnamed provider
 * -- stays OPEN (`open_not_held`): never a verdict we did
 * not check. How this combines with asks and the pane's own claims is
 * `row-evidence.ts`.
 *
 * With no evidence at all, a digest-shaped peer id is `open_not_held` (known,
 * fetchable) and a non-digest correlation marker is `open_not_given`
 * (**L-C: the right cell never renders a state we inferred**).
 */
/** Reads a dotted-path string field off a loosely-typed record, `null` when
 *  the path doesn't resolve to a non-empty string -- same discipline as
 *  `security-checks-view.ts`'s own `recordString`. */
function recordString(record: Record<string, unknown> | null | undefined, path: readonly string[]): string | null {
  let cursor: unknown = record
  for (const key of path) {
    if (typeof cursor !== 'object' || cursor === null) return null
    cursor = (cursor as Record<string, unknown>)[key]
  }
  return typeof cursor === 'string' && cursor.length > 0 ? cursor : null
}

/** §6.2/L-G: CLOSED's "cites your half by digest" claim, checked for real.
 *  `ours` must actually be a digest (never `unavailable`/`not a digest`
 *  read as a coincidental string match), and the peer's own fetched record
 *  must carry that exact value at the same path -- absent on either side
 *  reads as "does not cite", never a fabricated match. */
function digestFieldCitesOurs(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null,
  path: readonly string[]
): boolean {
  const ours = recordString(localRecord, path)
  if (!ours || !isDigestShaped(ours)) return false
  return recordString(peerRecord, path) === ours
}

/** Both halves of §6.2/L-G's digest citation -- request AND response. */
function digestsCiteOurHalf(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null
): boolean {
  return (
    digestFieldCitesOurs(localRecord, peerRecord, ['effect', 'request_digest']) &&
    digestFieldCitesOurs(localRecord, peerRecord, ['effect', 'response_digest'])
  )
}

const DIGEST_FIELDS = [
  ['effect', 'request_digest'],
  ['effect', 'response_digest']
] as const

/** Both halves carry a real digest for the same field and they differ: the
 *  two sides are on record disagreeing about this exchange. A field missing
 *  on either side is never read as disagreement. */
function digestsDisagree(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null
): boolean {
  return DIGEST_FIELDS.some((path) => {
    const ours = recordString(localRecord, path)
    const theirs = recordString(peerRecord, path)
    return !!ours && !!theirs && isDigestShaped(ours) && isDigestShaped(theirs) && ours !== theirs
  })
}

/** Every weights file digest a record names: the producer's
 *  `compute_attestation.weights_digest.digest` and the host's
 *  `serving_provenance.model.weights_digest`. Both are the loaded file's SHA-256. */
export function weightsClaims(record: Record<string, unknown> | null | undefined): Set<string> {
  const claims = new Set<string>()
  const add = (value: string | null) => {
    const v = value?.trim().toLowerCase()
    if (v && /^[0-9a-f]{64}$/.test(v)) claims.add(v)
  }
  add(recordString(record, ['model_attestation', 'compute_attestation', 'weights_digest', 'digest']))
  add(recordString(record, ['model_attestation', 'compute_attestation', 'x-mesh-poc-v1', 'serving_provenance', 'model', 'weights_digest']))
  return claims
}

/** The `sha256-<hex>` inside `model_attestation.model_id`. mesh-llm's
 *  `local-gguf/sha256-<source identity>` is the file's own SHA-256 only for a
 *  single local file (a Hugging Face GGUF hashes its repository, revision and
 *  files), so it names the model, not the weights file. */
export function modelIdDigest(record: Record<string, unknown> | null | undefined): string | null {
  const modelId = recordString(record, ['model_attestation', 'model_id'])
  return modelId?.toLowerCase().match(/sha256[-:]([0-9a-f]{64})/)?.[1] ?? null
}

/** The provider's half names a different model than the one it served us
 *  under: its own weights claims disagree with each other, or they or its
 *  model id disagree with our record's. Weights are held to weights and ids
 *  to ids; only a half naming no model id is held, by its weights, to the id
 *  we asked for. Names alone never count (aliases). */
function modelSwapped(localRecord: CapsuleRecord | null | undefined, peerRecord: Record<string, unknown> | null): boolean {
  const local = localRecord as Record<string, unknown> | null | undefined
  const theirs = weightsClaims(peerRecord)
  if (theirs.size > 1) return true
  const disagree = (asked: Set<string>, claimed: Set<string>) =>
    asked.size > 0 && claimed.size > 0 && ![...claimed].some((w) => asked.has(w))
  const askedWeights = weightsClaims(local)
  if (disagree(askedWeights, theirs)) return true
  const askedId = modelIdDigest(local)
  const askedIds = new Set(askedId ? [askedId] : [])
  const theirId = modelIdDigest(peerRecord)
  if (theirId) return disagree(askedIds, new Set([theirId]))
  return askedWeights.size === 0 && disagree(askedIds, theirs)
}

const SERVED_BY_PATH = ['model_attestation', 'compute_attestation', 'x-mesh-poc-v1', 'serving_provenance', 'served_by_node_id'] as const

/** "Obtained from the provider" on a row this node ASKED: both halves name
 *  the same serving node.
 *
 *  PROVISIONAL -- check (i). The rule is `received_from == served_by`, but the
 *  citing record's `received_from` is the plugin's endpoint id, not a mesh
 *  node id, and the host cannot yet supply the sender's node id. Until the
 *  peer ANNOUNCEMENT's key -> node join lands, this compares the node the
 *  provider-signed body names as its server (its own signature, verified at
 *  the door against the announced key for `received_from`) with the node OUR
 *  record says served us. When the announcement join lands, replace this with
 *  check (ii): the announced node id for the signing key must equal our
 *  `served_by_node_id`. */
function providerMatches(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null
): boolean {
  const ours = recordString(localRecord, SERVED_BY_PATH)
  const theirs = recordString(peerRecord, SERVED_BY_PATH)
  return !!ours && ours !== 'unknown' && ours === theirs
}

/** On a row this node SERVED, the key the requester announced: the plugin
 *  reads it, for the node our own record names as requester
 *  (`requesting_party`, from the connection's authenticated node id), from
 *  the host's announcements (`peer_keys::key_bound_to`), on the `mine` cell.
 *  `null` binding: the row is not a served one. */
export type ServedBinding = { requesterKeyId: string | null; mlDsaKeys?: readonly string[] }

/** The binding THE gate needs for a row whose `mine` cell is this node's
 *  served record, or `null` when this node did not serve the exchange. */
export function servedBinding(mine: PaneCRow['mine'] | null | undefined): ServedBinding | null {
  if (mine?.role !== 'served') return null
  const key = mine.requester_key_id
  const mlDsaKeys = Array.isArray(mine.requester_ml_dsa_keys)
    ? mine.requester_ml_dsa_keys.filter((k): k is string => typeof k === 'string' && k.length > 0)
    : []
  return { requesterKeyId: typeof key === 'string' && key.length > 0 ? key.toLowerCase() : null, mlDsaKeys }
}

/** The keys a served row's requester is known by, for a producer-signature check. */
export function servedNodeKeys(served: ServedBinding): NodeKeys {
  return { ed25519: served.requesterKeyId, mlDsa: served.mlDsaKeys ?? [] }
}

/** On a SERVED row, the record is from the node this node served only when it
 *  names this node as server AND its producer signature holds under the key
 *  that requesting node announced (#412). The signature is checked here,
 *  whichever way the record arrived: a fetched record's own check uses the
 *  key its sender's reply supplies, which proves nothing about who that is.
 *  No key announced: never from them. */
function fromServedRequester(
  localRecord: CapsuleRecord | null | undefined,
  evidence: PeerRecomputeState,
  served: ServedBinding
): boolean {
  // `servedSignature` was settled before this ran, wherever the record came
  // in (`pushed-half-recompute.ts`, a live fetch, an ask): it is `verified`
  // only for a signature under the requester's key. Missing: never from them.
  // A verdict reached under other keys than the requester is bound to now (a
  // refreshed row that lost or changed its binding) counts for nothing.
  if (!evidence.peerRecord || evidence.servedSignature !== 'verified') return false
  if (evidence.servedKeys !== keysFingerprint(servedNodeKeys(served))) return false
  return providerMatches(localRecord, evidence.peerRecord)
}

/** Which side names model weights, for a record `modelSwapped` let through.
 *  `matched` only when each names exactly one, which is then the same one. Our
 *  record can name two that disagree; theirs can't (`modelSwapped`). */
export function weightsStanding(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null
): WeightsStanding {
  const ours = weightsClaims(localRecord as Record<string, unknown> | null | undefined).size
  const theirs = weightsClaims(peerRecord).size
  if (ours > 1) return 'yours_differ'
  if (ours && theirs) return 'matched'
  if (ours) return 'their_record'
  return theirs ? 'your_record' : 'neither'
}

/** Both records name a server and they name different ones: the case
 *  `providerMatches` fails on that a row can call "names another node". It
 *  also fails when either record names none, or says `unknown` (the
 *  default for a missing identity), which is not that (#388). */
export function namesAnotherProvider(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null
): boolean {
  const ours = recordString(localRecord, SERVED_BY_PATH)
  const theirs = recordString(peerRecord, SERVED_BY_PATH)
  return !!ours && ours !== 'unknown' && !!theirs && theirs !== 'unknown' && ours !== theirs
}

/** Why a record of theirs on a SERVED row is not from the node this node
 *  served (`other_provider`), in the terms the row can state (#388, #412):
 *  it names another server, it names none, or it names this node but isn't
 *  signed with the key the requesting node announced (or none was). */
export function servedOtherProviderReason(
  localRecord: CapsuleRecord | null | undefined,
  peerRecord: Record<string, unknown> | null
): 'another_server' | 'no_server' | 'not_their_key' {
  if (namesAnotherProvider(localRecord, peerRecord)) return 'another_server'
  return providerMatches(localRecord, peerRecord) ? 'not_their_key' : 'no_server'
}

/** The counterparty half the pane correlated from OUR citing record, as the
 *  same evidence shape a live fetch produces -- the held body, the door's
 *  signature verdict, and the in-browser `capsule_id` recompute
 *  (`pushed-half-recompute.ts`). `null` when the row carries no pushed body. */
export function pushedHalfRecompute(row: PaneCRow): PeerRecomputeState | null {
  const theirs = row.theirs
  const served = servedBinding(row.mine)
  if (!theirs.record || theirs.signature_ok === undefined) return null
  return {
    status: 'found',
    idMatch: theirs.id_match ?? null,
    signatureOk: theirs.signature_ok === true,
    servedSignature: theirs.requester_signature,
    servedKeys: served ? keysFingerprint(servedNodeKeys(served)) : undefined,
    peerRecord: theirs.record,
    fetch: () => {}
  }
}

/** A record of theirs is evidence only when it is VERIFIED: its contents
 *  produce its id, and its signature holds under the key this node has for
 *  them. Anything less -- unsigned, a bad signature, an id that doesn't match,
 *  a check that didn't run -- proves nothing either way. */
export function isVerifiedRecord(evidence: PeerRecomputeState): boolean {
  return evidence.idMatch === true && evidence.signatureOk === true
}

/** What a verified record of theirs says about OUR record, or why it says
 *  nothing: it is not from the node that served this exchange, or it names
 *  neither our request and answer nor different ones. */
export type RecordVerdict =
  | { kind: 'closed'; weights: WeightsStanding }
  /** `altered`: its contents don't produce the id it claims. */
  | { kind: 'contradicted'; why: 'altered' | 'differs' }
  | { kind: 'no_verdict'; why: 'not_verified' | 'other_provider' | 'other_exchange' }

/** Where a record of theirs came from. Any peer can push one, so a pushed
 *  record from a node that didn't serve the exchange says nothing about it;
 *  a fetched or asked one came from the node this browser asked. */
export type RecordSource = 'fetched' | 'pushed' | 'asked'

/** THE gate.
 *  - A completed check showing the record's contents don't produce the id it
 *    claims is CONTRADICTED (`altered`): the other side handed over an
 *    altered record, the "both present, disagreeing" case of the ratified
 *    bilateral-retention-decay-property (agent-action-capsule @7f8a78d8).
 *    A pushed record from a node that didn't serve the exchange is the one
 *    exception: anyone can push, so it says nothing.
 *  - Otherwise only a verified record (`isVerifiedRecord`: id matches, and
 *    the signature holds under the key this node has for them) gives a
 *    verdict. CLOSED iff it came from the other party (`providerMatches` on
 *    a row this node asked; on a row it served, `fromServedRequester`: its
 *    signature holds under the requester's announced key) and
 *    both digests equal ours; CONTRADICTED (`differs`) iff it came from the
 *    provider and its digests differ from ours, or it names other model
 *    weights (`modelSwapped`).
 *  - An id check that didn't run, or a bad signature over a matching id, is
 *    no verdict. */
export function recordVerdict(
  evidence: PeerRecomputeState,
  localRecord: CapsuleRecord | null | undefined,
  source: RecordSource,
  served: ServedBinding | null
): RecordVerdict {
  if (evidence.idMatch === null) return { kind: 'no_verdict', why: 'not_verified' }
  const fromProvider = served
    ? fromServedRequester(localRecord, evidence, served)
    : providerMatches(localRecord, evidence.peerRecord)
  if (source === 'pushed' && !fromProvider) return { kind: 'no_verdict', why: 'other_provider' }
  if (evidence.idMatch === false) return { kind: 'contradicted', why: 'altered' }
  if (!isVerifiedRecord(evidence)) return { kind: 'no_verdict', why: 'not_verified' }
  if (!fromProvider) return { kind: 'no_verdict', why: 'other_provider' }
  if (digestsDisagree(localRecord, evidence.peerRecord)) return { kind: 'contradicted', why: 'differs' }
  // Matching digests prove the two sides saw the same bytes, not which model
  // made them: a provider record naming other weights is never CLOSED.
  if (modelSwapped(localRecord, evidence.peerRecord)) return { kind: 'contradicted', why: 'differs' }
  if (digestsCiteOurHalf(localRecord, evidence.peerRecord)) {
    return { kind: 'closed', weights: weightsStanding(localRecord, evidence.peerRecord) }
  }
  return { kind: 'no_verdict', why: 'other_exchange' }
}

function counterpartyHalfState(
  evidence: PeerRecomputeState,
  localRecord: CapsuleRecord | null | undefined,
  source: RecordSource,
  served: ServedBinding | null
): Pick<RightCellState, 'kind' | 'altered' | 'weights'> {
  const verdict = recordVerdict(evidence, localRecord, source, served)
  if (verdict.kind === 'no_verdict') return { kind: 'open_not_held' }
  const altered = verdict.kind === 'contradicted' && verdict.why === 'altered'
  return {
    kind: verdict.kind,
    ...(altered ? { altered: true as const } : {}),
    ...(verdict.kind === 'closed' ? { weights: verdict.weights } : {})
  }
}

/** A real sealed capsule id is 64 lower-hex (`capsule-emit-mesh`
 *  capsule-evidence `DIGEST_LEN`); the self-minted per-response marker
 *  `capsule-<response.id>` (e.g. `capsule-chatcmpl-…`) is not. Only a
 *  digest-shaped id can be fetched and closed against real bytes, so a
 *  non-digest peer assertion must render "not given" with nothing to fetch,
 *  never "known but not fetched" (a fetch that can only fail). Mirrors the
 *  host's `capsule_id_is_digest_shaped` (openai-frontend). */
export function capsuleIdIsDigestShaped(id: string | null | undefined): boolean {
  return typeof id === 'string' && /^[0-9a-f]{64}$/.test(id)
}

export function deriveRightCellState(
  row: PaneCRow,
  theirsRecompute?: PeerRecomputeState,
  localRecord?: CapsuleRecord | null
): RightCellState {
  const outcome = row.theirs.evidence_outcome
  const mappedKind = outcome ? EVIDENCE_OUTCOME_TO_KIND[outcome] : undefined
  if (mappedKind) {
    return { kind: mappedKind, date: row.theirs.evidence_outcome_date ?? null }
  }

  // `theirs.state === 'absent'` means no counterparty is recorded for this
  // row at all -- structurally, `peerFetchJoinKey` (`recompute-identity.
  // ts`) never produces a join key for such a row, so no real fetch could
  // have happened against it. Checked before `theirsRecompute` so this fact
  // always wins, even over a `theirsRecompute` object a caller passed in
  // that no longer matches this row (a stale prop during a re-render, a
  // test double) -- the row's own recorded state is the ground truth.
  if (row.theirs.state === 'absent') {
    return { kind: 'open_not_asked', date: null }
  }

  // One code path for both sources: a live fetch this browser ran wins; else
  // the pushed half the pane correlated from our citing record. Our half is
  // the caller's record when supplied, else the body the pane sent with the
  // pair.
  const fetchedHalf = theirsRecompute?.status === 'found' ? theirsRecompute : null
  const evidence = fetchedHalf ?? pushedHalfRecompute(row)
  if (evidence) {
    const ours = localRecord ?? (row.mine.record as CapsuleRecord | undefined) ?? null
    return {
      ...counterpartyHalfState(evidence, ours, fetchedHalf ? 'fetched' : 'pushed', servedBinding(row.mine)),
      date: null
    }
  }

  // No confirmed fetch yet. A peer id is "known but not fetched" (fetchable)
  // ONLY when it is digest-shaped; a self-minted correlation marker
  // (`capsule-chatcmpl-…`) is not fetchable, so the honest state is "not
  // given", not a fetch waiting to happen that can only fail.
  if (!capsuleIdIsDigestShaped(row.theirs.capsule_id)) {
    return { kind: 'open_not_given', date: null }
  }

  return { kind: 'open_not_held', date: null }
}

/** A full RFC 3339 timestamp, zone included (`Z` or `±hh:mm`): the only form
 *  that names one instant. */
const RFC3339_WITH_ZONE = /^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/

/** The instant a full RFC 3339 time with a zone names, or `null` for any
 *  other form, or one that names no real instant (month 99): only such
 *  times are compared. */
export function fullTimeInstant(date: string | null | undefined): number | null {
  if (!date || !RFC3339_WITH_ZONE.test(date)) return null
  const at = Date.parse(date)
  return Number.isFinite(at) ? at : null
}

/** A statement's or ask's date: a full RFC 3339 time in the viewer's own time
 *  zone, never a raw stamp. Any other form (no zone, a bare date, garbage) is
 *  shown as the row carries it: guessing its zone would invent a time. */
function dateOrFallback(date: string | null): string {
  if (!date) return 'date unavailable'
  return fullTimeInstant(date) !== null ? formatExchangeTimestamp(date) : date
}

// ---------------------------------------------------------------------------
// Bracket strip (mesh-evidence-tab-double-entry-design-2026-09-23 §7, redrawn
// per the 2026-09-26 UX review §3). The row carries no leading glyph: the
// right cell already states the exchange in a sentence, so a second, unlabelled
// glyph was one more thing to decode. The strip is a pure derivation from the
// SAME row + state the badge renders -- never a new predicate.
// ---------------------------------------------------------------------------

/** One side of the strip: a dot and the word that says what it means. */
export type BracketSide = { glyph: '●' | '○'; word: string }

/** UX §3: the strip is drawn without notation -- two dots under two labels,
 *  `Yours ● sealed` and `Theirs ○ not received`, joined by a line only when
 *  both records are held. The word carries the meaning, so no glyph legend is
 *  needed. */
export type BracketStrip = { yours: BracketSide; joined: boolean; theirs: BracketSide }

function theirSide(kind: RightCellStateKind): BracketSide {
  switch (kind) {
    case 'closed':
      return { glyph: '●', word: 'confirmed' }
    case 'contradicted':
      return { glyph: '●', word: 'disagrees' }
    case 'open_refused':
      return { glyph: '○', word: 'declined' }
    case 'open_absent':
      return { glyph: '○', word: 'they have no record' }
    case 'open_asked':
      return { glyph: '○', word: 'asked, no reply yet' }
    case 'open_not_held':
    case 'open_not_given':
    case 'open_not_asked':
      return { glyph: '○', word: 'not received' }
    default: {
      const exhaustiveCheck: never = kind
      return exhaustiveCheck
    }
  }
}

export function bracketStrip(row: PaneCRow, state: RightCellState): BracketStrip {
  // Ours is sealed whenever our half is held; `mine.state === 'absent'` is the
  // received-without-a-commitment row shape.
  const yours: BracketSide =
    row.mine.state === 'absent' ? { glyph: '○', word: 'not held' } : { glyph: '●', word: 'sealed' }
  const theirs = theirSide(state.kind)
  return { yours, joined: yours.glyph === '●' && theirs.glyph === '●', theirs }
}

export function bracketStripText(strip: BracketStrip): string {
  const link = strip.joined ? ' —— ' : '   '
  return `Yours ${strip.yours.glyph} ${strip.yours.word}${link}Theirs ${strip.theirs.glyph} ${strip.theirs.word}`
}

/** D4(d): the CLOSED right column as
 *  compact per-property cells -- their id · signature ✓ · request digest = ·
 *  response digest =. Rendered ONLY when the ONE gate already returned
 *  `closed`, i.e. each cell restates a fact the gate's own inputs
 *  established (`signatureOk === true`, both digests cite our half) -- no
 *  second predicate, no re-derivation. */
export type ClosedPropertyCell = { key: keyof typeof CLOSED_CELL_TOOLTIPS; label: string; tooltip: string }

/** The CLOSED row's per-property cells, each with its own one-sentence (i). */
export function closedPropertyCellItems(row: PaneCRow): ClosedPropertyCell[] {
  const theirId = row.theirs.capsule_id
  return [
    {
      key: 'their_id',
      label: theirId ? `their id ${theirId.slice(0, 12)}…` : 'their id —',
      tooltip: CLOSED_CELL_TOOLTIPS.their_id
    },
    { key: 'signature', label: 'signature ✓', tooltip: CLOSED_CELL_TOOLTIPS.signature },
    { key: 'request', label: 'request =', tooltip: CLOSED_CELL_TOOLTIPS.request },
    { key: 'response', label: 'response =', tooltip: CLOSED_CELL_TOOLTIPS.response }
  ]
}

export function closedPropertyCells(row: PaneCRow): string[] {
  return closedPropertyCellItems(row).map((cell) => cell.label)
}

/** The right cell's rendered sentence (UX §3: the state as a sentence).
 *  Every OPEN variant reads as a presence fact, never a problem (L-A) -- only
 *  `contradicted` names an alarm word (`differs`). */
export function rightCellText(state: RightCellState): string {
  switch (state.kind) {
    case 'closed':
      return confirmedWords(state.weights, (same) =>
        state.weights && state.weights !== 'matched' ? `✓ They recorded ${same}.` : `✓ They recorded ${same}`
      )
    case 'contradicted':
      // A record that doesn't produce its own id is not the one they sealed:
      // nothing was compared, so no disagreement is claimed.
      return state.altered
        ? '✗ Their copy isn’t the record they sealed: it doesn’t match its own id'
        : '✗ Their record disagrees with yours'
    case 'open_refused':
      return `They declined, and signed the refusal — ${dateOrFallback(state.date)}`
    case 'open_absent':
      return `They say they have no record of this — ${dateOrFallback(state.date)}`
    case 'open_asked':
      return `Asked ${dateOrFallback(state.date)}. No verified reply yet.`
    case 'open_not_held':
    case 'open_not_given':
    case 'open_not_asked':
      return 'Their record hasn’t arrived yet.'
    default: {
      const exhaustiveCheck: never = state.kind
      return exhaustiveCheck
    }
  }
}

/** The fuller story behind a state's terse cell -- moved off the face and
 *  behind the (i). Each states what the terse cell means and what evidence
 *  backs it (or honestly, what is missing), never a score. The CLOSED and
 *  not-held cases are the ones Item 4 calls out; the rest carry the same
 *  discipline so every state's (i) has an honest sentence. */
export function rightCellDetail(state: RightCellState, roleTag?: string): string {
  if (state.kind === 'closed') return (roleTag === 'SERVED' ? ROW_STATE_TOOLTIPS_SERVED : ROW_STATE_TOOLTIPS).closed(state.weights)
  if (roleTag === 'SERVED' && (state.kind === 'open_not_held' || state.kind === 'open_not_given')) {
    return ROW_STATE_TOOLTIPS_SERVED[state.kind]
  }
  return ROW_STATE_TOOLTIPS[state.kind]
}

/** The row's state label, one plain word or phrase per state, with "in
 *  their log" on a CLOSED row once our
 *  records cite their inclusion proof for it (§7.6b). No number: their
 *  checkpoint's leaf count includes their padding, so it is never a count of
 *  their records. */
export function rowStatusLabel(state: RightCellState, inTheirLog: object | null | undefined): string {
  const label = rightCellStatusLabel(state)
  return state.kind === 'closed' && inTheirLog ? `${label} · in their log` : label
}

export function rightCellStatusLabel(state: RightCellState): string {
  switch (state.kind) {
    case 'closed':
      return 'Confirmed'
    case 'contradicted':
      return 'Disagree'
    case 'open_refused':
      return 'Declined'
    case 'open_absent':
      return 'They have no record'
    case 'open_asked':
      return 'Asked, no reply'
    case 'open_not_held':
    case 'open_not_given':
    case 'open_not_asked':
      return 'Waiting for theirs'
    default: {
      const exhaustiveCheck: never = state.kind
      return exhaustiveCheck
    }
  }
}

/** The state's own action beside the row's two asks: `Compare` on a row
 *  whose two records disagree (it opens the checks at their record). Every
 *  other state has none: the asks (`rowAskControls`) are the row's actions,
 *  and no control is shown that has nothing to do. */
export function rightCellAction(state: RightCellState): string | null {
  return state.kind === 'contradicted' ? 'Compare' : null
}

/** The two states that wait on a counterparty to ask: a row in one of them
 *  with no recorded counterparty says which truth holds instead
 *  (`ExchangeStreamRow`'s gated cell text). */
const ASK_ACTION_KINDS: ReadonlySet<RightCellStateKind> = new Set(['open_not_asked', 'open_asked'])

export function isAskAction(kind: RightCellStateKind): boolean {
  return ASK_ACTION_KINDS.has(kind)
}

/** L-B: "Only CONTRADICTED gets alarm styling. It is the one state where
 *  two signed records disagree. Everything else is a presence fact." This
 *  predicate is also what enforces L-A ("an open row is never styled as a
 *  problem") -- every OPEN kind returns `false` here, same as `closed`. */
export function isAlarmState(state: RightCellState): boolean {
  return state.kind === 'contradicted'
}

/** The ledger's state toolbar filter values (v3 §2a: "useful filters are
 *  states, not qualities: open / closed / contradicted / asked-no-reply /
 *  twins only"). `twins` isn't a right-cell state at all -- it's whether a
 *  row belongs to a twin bracket, which callers derive separately (see
 *  `exchange-pages.ts`; no bracket data exists until B6). */
export type LedgerStateFilterValue = 'open' | 'closed' | 'contradicted' | 'asked_no_reply'

export const LEDGER_STATE_FILTER_VALUES: readonly LedgerStateFilterValue[] = [
  'closed',
  'contradicted',
  'asked_no_reply',
  'open'
]

/** Buckets the seven right-cell states into the toolbar's state filter
 *  values: `open_asked` (a real ask, no reply yet) gets its own
 *  `asked_no_reply` bucket, and the four "we hold no reply/no fetch at all"
 *  states collapse into the broader `open` bucket. */
export function ledgerStateFilterValue(state: RightCellState): LedgerStateFilterValue {
  switch (state.kind) {
    case 'closed':
      return 'closed'
    case 'contradicted':
      return 'contradicted'
    case 'open_asked':
      return 'asked_no_reply'
    case 'open_refused':
    case 'open_absent':
    case 'open_not_held':
    case 'open_not_given':
    case 'open_not_asked':
      return 'open'
    default: {
      const exhaustiveCheck: never = state.kind
      return exhaustiveCheck
    }
  }
}
