// The "see in Logs" note on a request row (`SeeInLogsLink`).
import { SEE_IN_LOGS_NOT_ON_THIS_PAGE } from '@/features/capsules/lib/tooltip-copy'

/** Whether a row key is a host request id, the one thing a Logs row carries:
 *  not a `digest:` local alias, nor the shared id (the SHA-256 of the client
 *  nonce, 64 hex). `open in Logs` must never link on either. */
function isRealExchangeId(exchangeKey: string): boolean {
  return !exchangeKey.startsWith('digest:') && !/^[0-9a-f]{64}$/.test(exchangeKey)
}

/** "see in Logs" from an exchange row. Opening Logs at one exchange
 *  needs a host hook this page doesn't have yet (Logs carrying the exchange
 *  id), so the row says so in plain text; nothing shows for a row keyed by
 *  anything but a request id. */
export function SeeInLogsLink({ exchangeKey }: { exchangeKey: string }) {
  if (!isRealExchangeId(exchangeKey)) return null
  return (
    <span className="text-fg-faint" data-see-in-logs="plain">
      {SEE_IN_LOGS_NOT_ON_THIS_PAGE}
    </span>
  )
}
