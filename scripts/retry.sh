#!/usr/bin/env bash
# retry.sh COMMAND...: up to three tries, 60 s and then 180 s apart, for a
# download a release host fails for minutes at a time: curl's own retries
# are spent within seconds of each other. The caller still checks what it got,
# and bounds each try (curl --max-time 180): three tries and both pauses then
# take at most 13 minutes, inside the vLLM step's 20.
set -euo pipefail
# shellcheck disable=SC2086  # a list of seconds, split on purpose
for pause in ${RETRY_PAUSES:-60 180}; do
  "$@" && exit 0
  echo "retry.sh: $1 failed; trying again in ${pause}s" >&2
  sleep "$pause"
done
exec "$@"
