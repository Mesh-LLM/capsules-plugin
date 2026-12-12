// The one line this plugin adds under a chat answer and in a Logs request:
// whether this node sealed that exchange, with a link to the record.
import { useEffect, useState } from 'react'
import type { MeshPluginUiContributionSubject, MeshPluginUiHost } from '@/plugin-host/host-contract'
import type { PaneCRow } from '@/features/capsules/api/sidecarTypes'
import { chatLine, fetchRows, lookupPath, recordPath, type LookupResult } from '@/features/capsules/lib/evidence-lookup'

type State =
  | { kind: 'loading' }
  | { kind: 'done'; result: LookupResult; row: PaneCRow | undefined; missed: boolean }
  | { kind: 'none' }

export function EvidenceChip({ host, subject }: { host: MeshPluginUiHost; subject: MeshPluginUiContributionSubject }) {
  const path = lookupPath(subject)
  const [state, setState] = useState<State>(path ? { kind: 'loading' } : { kind: 'none' })

  useEffect(() => {
    if (!path) return
    let live = true
    host.network
      .fetchPlugin(path)
      .then(async (response) => {
        // A plugin without the route (older) or any failure: say nothing.
        if (!response.ok) throw new Error(String(response.status))
        return (await response.json()) as LookupResult
      })
      .then(async (result) => {
        // The row's own money, when this node has any for it; a failure here
        // leaves the plain line.
        // Requests with the same digests share a key, and the page suffixes
        // the later ones: the record this node sealed for the one asked about
        // picks the row, and the link goes to that row's own key.
        // With a capsule id the row must be that record's own: a cached list
        // that lacks it is read again, and a miss (an unreadable list
        // included) shows nothing: the shared key could open another request.
        const own = (list: readonly PaneCRow[]) =>
          result.found && result.capsule_id
            ? list.find((candidate) => candidate.mine?.capsule_id === result.capsule_id)
            : undefined
        let row: PaneCRow | undefined
        // No row is the record asked about (or none could be read): another
        // request with the same digests would be opened by the shared key.
        let missed = false
        if (result.found && result.exchange_key) {
          let rows = await fetchRows(host)
          if (result.capsule_id && !own(rows)) rows = await fetchRows(host, true)
          row = result.capsule_id ? own(rows) : rows.find((candidate) => candidate.exchange_key === result.exchange_key)
          missed = Boolean(result.capsule_id) && !row
        }
        return live && setState({ kind: 'done', result, row, missed })
      })
      .catch(() => live && setState({ kind: 'none' }))
    return () => {
      live = false
    }
  }, [host, path])

  if (state.kind !== 'done') return null
  const to = recordPath(
    state.result.found && state.row ? { ...state.result, exchange_key: state.row.exchange_key } : state.result
  )
  // A miss is not shown: a miss does not mean this node sealed nothing. For an
  // exchange this node served itself, the host gives the plugin no client
  // nonce and a different exchange id from the one the chat and Logs views
  // hold, so the record is there and still cannot be matched.
  if (!state.result.found || !to) return null
  // The record asked about is not among the rows: nothing to link.
  if (state.missed) return null
  const style = { fontSize: '12px', color: 'var(--color-fg-dim, inherit)' }
  const line = chatLine(state.row)
  return (
    <>
      <a
        data-testid="evidence-chip"
        href={to}
        onClick={(event) => {
          event.preventDefault()
          host.navigation.navigateTo(to)
        }}
        style={{ ...style, textDecoration: 'underline' }}
      >
        {line.text}
      </a>
      {line.warning ? (
        <span
          data-testid="evidence-chip-over-cap"
          role="alert"
          style={{
            ...style,
            color: 'var(--color-destructive, inherit)',
            fontWeight: 600
          }}
        >
          {line.warning}
        </span>
      ) : null}
    </>
  )
}
